// SPDX-License-Identifier: AGPL-3.0-only

//! WebRTC-direct: a browser reaches a node with no signaling at all.
//!
//! The browser knows the address and the DTLS fingerprint of the node (a
//! [`Reach`](fileos_id::reach::Reach) string in fileos.app, or a record it
//! has checked). It makes the answer of the node itself, with
//! `ice-ufrag` = `ice-pwd` = a new random string that starts with
//! [`UFRAG_PREFIX`], the node's fingerprint and the node's address as the
//! only candidate. Its first STUN check has `USERNAME = <that string>:<its
//! own ufrag>` and is signed with that string as the password. So the node
//! learns all it needs from that first packet: it makes an ICE-lite `Rtc`
//! with those credentials. An ICE-lite end sends no checks, so it never
//! needs the browser's password. No SDP is changed by hand.
//!
//! The browser checks the node's fingerprint in DTLS. The node cannot know
//! the browser's certificate first, so it takes any; the browser then
//! proves who it is with the hello on CONTROL, bound to the fingerprint that
//! DTLS saw (see [`hello`](crate::hello)). Sessions that have not said hello
//! have limits ([`ConnPolicy::max_direct`](crate::ConnPolicy::max_direct)
//! and [`ConnPolicy::max_unadmitted`](crate::ConnPolicy::max_unadmitted)),
//! so a flood of STUN packets cannot fill memory.
//!
//! That first packet needs no way back, so its address can be a lie, and
//! a flood of them costs one packet each. ICE-lite sends no checks, so ICE
//! never shows that the browser gets the packets sent to its address. DTLS
//! does: the node sends a cookie (`HelloVerifyRequest` in DTLS 1.2), and
//! goes on only when the browser sends it back. That costs one round trip,
//! and it also keeps a false address from getting the large first flight of
//! the node, again and again. A session whose cookie came back stays until
//! its own time runs out. At the limit, a new session takes the place of an
//! old one whose cookie did not come back: first one where DTLS read no
//! `ClientHello`, then the oldest.
//!
//! So a flood of single checks does not push out a browser after its
//! `ClientHello` (one round trip after its first check), and nothing that
//! the flood sends pushes it out after its cookie came back (two round
//! trips). In the time before that, a flood of more sessions than
//! [`ConnPolicy::max_direct`](crate::ConnPolicy::max_direct) in each round
//! trip, each with a real `ClientHello`, can still push it out: no end can
//! tell a browser from a false address before a packet came back. A session
//! with no DTLS after
//! [`ConnPolicy::direct_dtls`](crate::ConnPolicy::direct_dtls) closes. A
//! direct session never takes the address pair of a line made by
//! signaling, or of a session with DTLS.
//!
//! The browser is the DTLS client and opens the SCTP association; the node
//! is the DTLS server. Both make the four fixed channels, negotiated out of
//! band.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use fileos_id::fingerprint::is_ufrag;
use ring::hmac;
use str0m::channel::ChannelId;
use str0m::ice::StunMessage;
use str0m::net::TcpType;
use str0m::{Candidate, IceCreds, Rtc, RtcConfig};

use crate::peer::{FIXED, fixed_config, shield};

/// Only a STUN user name that starts with this makes a new session.
pub const UFRAG_PREFIX: &str = "fileos+";

/// The fewest characters of the node's user name in a session: the prefix
/// and at least 15 random characters (about 90 bits).
pub const MIN_UFRAG: usize = 22;

/// The most characters of the node's user name in a session.
pub const MAX_UFRAG: usize = 64;

/// The fingerprint str0m wants before DTLS. It is not checked: the node
/// takes any browser certificate, and reads the real one after DTLS.
const ANY_FINGERPRINT: &str = "sha-256 FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF";

/// The group of addresses that one sender has: an IPv4 address, or the /56
/// of an IPv6 address. A home or a server is given a /56 or a /64, so a
/// sender gets no more groups by taking more addresses of its own network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Source(IpAddr);

impl Source {
    pub(crate) fn of(addr: SocketAddr) -> Self {
        match addr.ip().to_canonical() {
            IpAddr::V6(ip) => {
                let bits = u128::from(ip) & !(u128::MAX >> 56);
                Self(IpAddr::V6(Ipv6Addr::from(bits)))
            }
            v4 @ IpAddr::V4(_) => Self(v4),
        }
    }
}

/// If `bytes` is the first STUN check of a new WebRTC-direct session, the
/// user names of the node and of the browser.
///
/// The check must be a binding request with a good user name, signed with
/// the node's user name as the password (as the browser does).
pub(crate) fn session(bytes: &[u8]) -> Option<(String, String)> {
    let message = StunMessage::parse(bytes).ok()?;
    if !message.is_binding_request() {
        return None;
    }
    let (ours, theirs) = message.split_username()?;
    if !ours.starts_with(UFRAG_PREFIX)
        || !(MIN_UFRAG..=MAX_UFRAG).contains(&ours.len())
        || !is_ufrag(ours)
        || !is_ufrag(theirs)
    {
        return None;
    }
    if !message.verify(ours.as_bytes(), sha1_hmac) {
        return None;
    }
    Some((ours.to_owned(), theirs.to_owned()))
}

fn sha1_hmac(key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in payloads {
        ctx.update(p);
    }
    let mut out = [0; 20];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// The ICE-lite `Rtc` of a new session: our user name and password are
/// `ours`, the browser's user name is `theirs`, and the browser was seen at
/// `from` (on our address `local`).
pub(crate) fn rtc(
    config: RtcConfig,
    now: Instant,
    ours: &str,
    theirs: &str,
    local: SocketAddr,
    from: SocketAddr,
    tcp: bool,
) -> Result<Rtc, String> {
    shield(|| {
        let mut rtc = config
            .set_ice_lite(true)
            .set_dtls_server_cookie(true)
            .set_fingerprint_verification(false)
            .build(now);
        let ours_candidate = if tcp {
            Candidate::builder()
                .tcp()
                .host(local)
                .tcptype(TcpType::Passive)
                .build()
        } else {
            Candidate::host(local, "udp")
        }
        .map_err(|e| e.to_string())?;
        rtc.add_local_candidate(ours_candidate);
        if !tcp {
            rtc.add_remote_candidate(Candidate::host(from, "udp").map_err(|e| e.to_string())?);
        }
        let mut api = rtc.direct_api();
        api.set_remote_fingerprint(ANY_FINGERPRINT.parse()?);
        api.set_local_ice_credentials(IceCreds {
            ufrag: ours.to_owned(),
            pass: ours.to_owned(),
        });
        // An ICE-lite end sends no checks, so the browser's password is
        // never used.
        api.set_remote_ice_credentials(IceCreds {
            ufrag: theirs.to_owned(),
            pass: "not-used-not-used-not-used".into(),
        });
        api.set_ice_controlling(false);
        api.start_dtls(false).map_err(|e| e.to_string())?;
        api.start_sctp(false).map_err(|e| e.to_string())?;
        let _channels: Vec<ChannelId> = FIXED
            .iter()
            .map(|(id, label)| api.create_data_channel(fixed_config(*id, label)))
            .collect();
        Ok(rtc)
    })?
}
