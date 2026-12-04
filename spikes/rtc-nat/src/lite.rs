// SPDX-License-Identifier: AGPL-3.0-only

//! An ICE-lite node that browsers reach with no signaling at all
//! ("WebRTC-direct", as in libp2p).
//!
//! The browser knows the address and the DTLS fingerprint of this node (from
//! a QR code, a link, or a record it has checked). It makes the answer SDP
//! itself, with ice-ufrag = ice-pwd = a random string it picks. Its first STUN
//! check carries `USERNAME = <that string>:<browser ufrag>`, and is signed
//! with that string as the password. So this node learns everything it needs
//! from that first packet. The browser checks our fingerprint in DTLS; we do
//! not know the browser's certificate, so we take any (the person signs in
//! inside the channel later).

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::json;
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::ice::StunMessage;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceCreds, Input, Output, Rtc};

use crate::nat::Impair;
use crate::peer::MAX_DATAGRAM;
use crate::{cert, proof, seed_for};

/// Only ufrags that start with this make a new session.
pub const UFRAG_PREFIX: &str = "fileos+";
/// A limit, so a flood of STUN packets cannot fill memory.
const MAX_SESSIONS: usize = 64;

struct Lite {
    rtc: Rtc,
    cid: ChannelId,
    t0: Instant,
    next: Instant,
    open: bool,
}

pub fn run(listen: SocketAddr, name: &str, loss: f64, delay: Duration) -> Result<(), String> {
    let seed = seed_for(name);
    let cert = cert::dtls_cert(&seed);
    let fp = cert::fingerprint(&cert);
    let sock = UdpSocket::bind(listen).map_err(|e| e.to_string())?;
    let local = sock.local_addr().map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({"ev": "ready", "local": local.to_string(), "fingerprint": proof::colon_hex(&fp)})
    );
    let mut impair_in = Impair::new(loss, Duration::ZERO, Duration::ZERO, 7);
    let mut impair_out = Impair::new(loss, Duration::ZERO, Duration::ZERO, 11);
    let mut peers: HashMap<SocketAddr, Lite> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    // A delay line for what we send (incoming delay is not modelled here).
    let mut late: Vec<(Instant, SocketAddr, Vec<u8>)> = Vec::new();
    loop {
        let now = Instant::now();
        let mut wake = now + Duration::from_millis(50);
        for p in peers.values() {
            wake = wake.min(p.next);
        }
        for (t, _, _) in &late {
            wake = wake.min(*t);
        }
        let wait = wake
            .saturating_duration_since(now)
            .max(Duration::from_micros(200));
        sock.set_read_timeout(Some(wait))
            .map_err(|e| e.to_string())?;
        let got = sock.recv_from(&mut buf).ok();
        let now = Instant::now();
        if let Some((n, from)) = got
            && n <= MAX_DATAGRAM
            && impair_in.decide(now).is_some()
        {
            let data = &buf[..n];
            if !peers.contains_key(&from)
                && peers.len() < MAX_SESSIONS
                && let Some(p) = new_session(&cert, local, from, data, now)
            {
                println!("{}", json!({"ev": "session", "from": from.to_string()}));
                peers.insert(from, p);
            }
            if let Some(p) = peers.get_mut(&from)
                && let Ok(r) = Receive::new(Protocol::Udp, from, local, data)
            {
                let _ = p.rtc.handle_input(Input::Receive(now, r));
            }
        }
        for p in peers.values_mut() {
            if now >= p.next {
                let _ = p.rtc.handle_input(Input::Timeout(now));
            }
        }
        // Drain every peer.
        let mut gone = Vec::new();
        for (addr, p) in peers.iter_mut() {
            loop {
                match p.rtc.poll_output() {
                    Ok(Output::Timeout(t)) => {
                        p.next = t;
                        break;
                    }
                    Ok(Output::Transmit(t)) => {
                        if let Some(at) = impair_out.decide(now) {
                            late.push((at + delay, t.destination, t.contents.to_vec()));
                        }
                    }
                    Ok(Output::Event(Event::ChannelOpen(id, label))) => {
                        p.open = true;
                        let rfp = p
                            .rtc
                            .direct_api()
                            .remote_dtls_fingerprint()
                            .map(|f| f.to_string());
                        println!(
                            "{}",
                            json!({"ev": "open", "from": addr.to_string(), "label": label, "id": format!("{id:?}"),
                            "ms": (now - p.t0).as_secs_f64() * 1000.0, "browser_fp": rfp})
                        );
                    }
                    Ok(Output::Event(Event::ChannelData(d))) => {
                        if let Some(mut ch) = p.rtc.channel(d.id) {
                            let _ = ch.write(d.binary, &d.data);
                        }
                    }
                    Ok(Output::Event(Event::Closed)) | Err(_) => {
                        gone.push(*addr);
                        break;
                    }
                    Ok(Output::Event(Event::IceConnectionStateChange(s))) => {
                        println!(
                            "{}",
                            json!({"ev": "ice", "from": addr.to_string(), "state": format!("{s:?}")})
                        );
                    }
                    Ok(_) => {}
                }
            }
            let _ = p.cid;
        }
        for a in gone {
            println!("{}", json!({"ev": "closed", "from": a.to_string()}));
            peers.remove(&a);
        }
        late.sort_by_key(|(t, _, _)| *t);
        while late.first().is_some_and(|(t, _, _)| *t <= now) {
            let (_, to, bytes) = late.remove(0);
            if to.ip() == local.ip() {
                let _ = sock.send_to(&bytes, to);
            }
        }
    }
}

fn new_session(
    cert: &str0m::config::DtlsCert,
    local: SocketAddr,
    from: SocketAddr,
    data: &[u8],
    now: Instant,
) -> Option<Lite> {
    let msg = StunMessage::parse(data).ok()?;
    if !msg.is_binding_request() {
        return None;
    }
    let (ours, theirs) = msg.split_username()?;
    if !ours.starts_with(UFRAG_PREFIX) || ours.len() < 22 || ours.len() > 64 {
        return None;
    }
    let mut rtc = Rtc::builder()
        .set_crypto_provider(crate::provider::provider())
        .set_dtls_cert(cert.clone())
        .set_ice_lite(true)
        // We cannot know the browser's certificate before it connects.
        .set_fingerprint_verification(false)
        .clear_codecs()
        .build(now);
    rtc.add_local_candidate(Candidate::host(local, "udp").ok()?);
    rtc.add_remote_candidate(Candidate::host(from, "udp").ok()?);
    let mut api = rtc.direct_api();
    // str0m wants some remote fingerprint before DTLS; it is not checked.
    api.set_remote_fingerprint(
        "sha-256 FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF:FF"
            .parse()
            .ok()?,
    );
    api.set_local_ice_credentials(IceCreds {
        ufrag: ours.to_string(),
        pass: ours.to_string(),
    });
    // We send no checks (ICE-lite), so the browser's password is not needed.
    api.set_remote_ice_credentials(IceCreds {
        ufrag: theirs.to_string(),
        pass: "unused-unused-unused-unused".into(),
    });
    api.set_ice_controlling(false);
    api.start_dtls(false).ok()?;
    api.start_sctp(false).ok()?;
    let cid = api.create_data_channel(ChannelConfig {
        label: "fileos".into(),
        ordered: true,
        reliability: Reliability::Reliable,
        negotiated: Some(0),
        protocol: String::new(),
    });
    Some(Lite {
        rtc,
        cid,
        t0: now,
        next: now,
        open: false,
    })
}
