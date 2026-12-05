// SPDX-License-Identifier: AGPL-3.0-only

//! The policy of lines: who may connect, when a line is dead, and the
//! limits of every queue.
//!
//! ICE in str0m (the `is` crate) has no "failed" state: a line where no
//! packet comes stays in "checking" or "disconnected" for ever. And SCTP in
//! str0m never gives up on a message that it sends again and again. So
//! fileOS decides when a line is dead, here. [`ConnPolicy`] is a plain value
//! with defaults; a node that needs other numbers (a rendezvous for many
//! people, a small NAS) makes its own.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fileos_wire::{CONTROL, MAX_FRAME, SIGNAL, TREE};
use str0m::IceConnectionState;
use str0m::channel::ChannelConfig;
use str0m::config::ChannelPriority;

use crate::dtls::DtlsVersion;

/// The priority of the channels that carry small messages that must not
/// wait: CONTROL, TREE and SIGNAL ("extra high" in RFC 8832).
pub const HIGH: u16 = 1024;
/// The priority of the other channels: CONTENT and exchanges ("normal").
pub const NORMAL: u16 = 256;

/// The policy of the lines of one [`Conns`](crate::Conns).
#[derive(Clone)]
pub struct ConnPolicy {
    /// Lines may come from ends with no node key (browsers): offers with no
    /// fingerprint proof, and WebRTC-direct sessions. They give
    /// `Connected { node: None }`. Such a line gets in only with a hello
    /// that the upper layer lets in (a device key that it knows, or a
    /// sign-in session), or with `anonymous`.
    pub unknown_peers: bool,
    /// A hello with no proof ("nobody yet") lets the line in. A rendezvous
    /// lets such lines in; an authority does not.
    pub anonymous: bool,
    /// Take WebRTC-direct sessions (ICE-lite, no signaling) on the local
    /// candidates. Needs `unknown_peers`.
    pub direct: bool,
    /// A line that has not found a way through ICE after this long is
    /// closed.
    pub checking: Duration,
    /// A line that ICE says is disconnected for this long is closed.
    pub disconnected: Duration,
    /// A line with ICE up but no DTLS this long after it is closed.
    pub dtls: Duration,
    /// A WebRTC-direct session with no DTLS this long after its first STUN
    /// check is closed. It is shorter than `checking`: a browser starts
    /// DTLS at once, and a session costs its sender only one packet.
    pub direct_dtls: Duration,
    /// A line that is not let in (a hello taken) this long after DTLS is up
    /// is closed with `close::TOO_SLOW`.
    pub hello: Duration,
    /// How long a line that this end closes may take to send its
    /// `Control::Close` before the WebRTC stack closes.
    pub close_linger: Duration,
    /// How long the fingerprint proofs in offers and answers are good for.
    pub proof_lifetime: Duration,
    /// How many times SCTP sends a message again before it closes the line.
    pub sctp_max_retransmissions: Option<u32>,
    /// How many times SCTP sends its INIT again before it gives up.
    pub sctp_max_init_retransmits: Option<u32>,
    /// Bytes that may wait to be sent, or wait for an acknowledgement, on one
    /// line, over all its channels.
    pub send_buffer: usize,
    /// The part of `send_buffer` that only CONTROL, TREE and SIGNAL may use,
    /// so that bulk on CONTENT and exchanges does not hold them back.
    pub priority_reserve: usize,
    /// The SCTP receive window of one line: the most bytes that the other end
    /// may send ahead of what this end has read.
    pub receive_window: usize,
    /// The largest message that may come in on a channel.
    pub max_message: u32,
    /// The most channels opened in band (exchanges) on one line at a time.
    pub max_exchanges: usize,
    /// The most lines.
    pub max_lines: usize,
    /// The most lines from other ends that are not let in yet. New offers
    /// and WebRTC-direct sessions are refused past it.
    pub max_unadmitted: usize,
    /// The most WebRTC-direct sessions that are not let in yet. When there
    /// are this many, a new session takes the place of one that has not
    /// shown a way back (see [`direct`](crate::direct)); it is refused only
    /// when all of them have (their DTLS cookie came back, or DTLS is up).
    pub max_direct: usize,
    /// The most WebRTC-direct sessions of one address (an IPv4 address, or a
    /// /56 of IPv6) that showed a way back and are not let in yet. When one
    /// more shows a way back, the oldest of them goes (see
    /// [`direct`](crate::direct)). Without it, one sender with a real
    /// address could fill [`Self::max_direct`].
    pub max_direct_per_source: usize,
    /// Bytes that may come on other channels than CONTROL before the line is
    /// let in. They are held and given after `admit`. A line that sends more
    /// is closed with `close::PROTOCOL`.
    pub held_before_admit: usize,
    /// The most ICE candidates kept for lines that do not exist yet.
    pub max_pending_signals: usize,
    /// The weight of each channel in the fair queue of SCTP.
    pub priority: Arc<dyn ChannelPriority>,
    /// The DTLS version.
    pub dtls_version: DtlsVersion,
}

impl fmt::Debug for ConnPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnPolicy")
            .field("unknown_peers", &self.unknown_peers)
            .field("anonymous", &self.anonymous)
            .field("direct", &self.direct)
            .field("checking", &self.checking)
            .field("disconnected", &self.disconnected)
            .field("dtls", &self.dtls)
            .field("direct_dtls", &self.direct_dtls)
            .field("hello", &self.hello)
            .field("send_buffer", &self.send_buffer)
            .field("receive_window", &self.receive_window)
            .field("max_lines", &self.max_lines)
            .field("max_unadmitted", &self.max_unadmitted)
            .finish_non_exhaustive()
    }
}

impl Default for ConnPolicy {
    /// The policy of an authority: only nodes and devices it knows, no
    /// anonymous lines, no WebRTC-direct. Browsers (with no node key) may
    /// make a line by signaling, but get in only when the upper layer lets
    /// in their hello: a device key from pairing or sign-in.
    fn default() -> Self {
        Self {
            unknown_peers: true,
            anonymous: false,
            direct: false,
            checking: Duration::from_secs(30),
            disconnected: Duration::from_secs(30),
            dtls: Duration::from_secs(15),
            direct_dtls: Duration::from_secs(10),
            hello: Duration::from_secs(10),
            close_linger: Duration::from_secs(2),
            proof_lifetime: Duration::from_mins(10),
            // The defaults of dcsctp: with its back-off, about five minutes
            // of no answer. ICE finds most dead lines first.
            sctp_max_retransmissions: Some(10),
            sctp_max_init_retransmits: Some(8),
            send_buffer: 1024 * 1024,
            priority_reserve: 64 * 1024,
            receive_window: 2 * 1024 * 1024,
            max_message: MAX_FRAME as u32,
            max_exchanges: 256,
            max_lines: 512,
            max_unadmitted: 64,
            max_direct: 32,
            max_direct_per_source: 4,
            held_before_admit: 256 * 1024,
            max_pending_signals: 64,
            priority: Arc::new(FixedChannelsFirst),
            dtls_version: DtlsVersion::default(),
        }
    }
}

impl ConnPolicy {
    /// The policy of a rendezvous: browsers with no key may connect, also
    /// with WebRTC-direct, and may stay anonymous.
    pub fn rendezvous() -> Self {
        Self {
            unknown_peers: true,
            anonymous: true,
            direct: true,
            ..Self::default()
        }
    }

    /// Says why the line is dead now, or `None` while it may live.
    pub(crate) fn dead(&self, times: &Times, now: Instant) -> Option<&'static str> {
        if !times.dtls {
            if times.direct && now >= times.started + self.direct_dtls {
                return Some("the WebRTC-direct session had no DTLS in time");
            }
            match times.ice_up {
                None if now >= times.started + self.checking => {
                    return Some("ICE found no way through in time");
                }
                Some(up) if now >= up + self.dtls => return Some("DTLS did not connect in time"),
                _ => {}
            }
        }
        if times.ice == IceConnectionState::Disconnected
            && times.ice_up.is_some()
            && now >= times.ice_since + self.disconnected
        {
            return Some("ICE was disconnected for too long");
        }
        None
    }

    /// The next time [`Self::dead`] may say something new.
    pub(crate) fn next_check(&self, times: &Times) -> Option<Instant> {
        let mut next = None::<Instant>;
        let mut at = |t: Instant| next = Some(next.map_or(t, |n| n.min(t)));
        if !times.dtls {
            if times.direct {
                at(times.started + self.direct_dtls);
            }
            match times.ice_up {
                None => at(times.started + self.checking),
                Some(up) => at(up + self.dtls),
            }
        }
        if times.ice == IceConnectionState::Disconnected && times.ice_up.is_some() {
            at(times.ice_since + self.disconnected);
        }
        next
    }
}

/// What the dead-line policy looks at for one line.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Times {
    /// When the line was made.
    pub started: Instant,
    /// The ICE state now, and since when.
    pub ice: IceConnectionState,
    pub ice_since: Instant,
    /// When ICE was first connected.
    pub ice_up: Option<Instant>,
    /// DTLS is connected.
    pub dtls: bool,
    /// A WebRTC-direct session.
    pub direct: bool,
}

impl Times {
    pub(crate) fn new(now: Instant, direct: bool) -> Self {
        Self {
            started: now,
            ice: IceConnectionState::New,
            ice_since: now,
            ice_up: None,
            dtls: false,
            direct,
        }
    }

    pub(crate) fn ice(&mut self, state: IceConnectionState, now: Instant) {
        if state != self.ice {
            self.ice = state;
            self.ice_since = now;
        }
        if state.is_connected() && self.ice_up.is_none() {
            self.ice_up = Some(now);
        }
    }
}

/// The default channel priority: CONTROL, TREE and SIGNAL above CONTENT and
/// exchanges.
///
/// A channel that the other end opens in band gets [`NORMAL`], whatever
/// priority it asks for, so it cannot put itself in front of this end's
/// small messages.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedChannelsFirst;

impl ChannelPriority for FixedChannelsFirst {
    fn priority(&self, config: &ChannelConfig, _local: bool) -> u16 {
        match config.negotiated {
            Some(CONTROL | TREE | SIGNAL) => HIGH,
            _ => NORMAL,
        }
    }
}
