// SPDX-License-Identifier: AGPL-3.0-only

//! [`Conns`]: the WebRTC lines of a node, on shared sockets, sans-IO.
//!
//! The caller owns the sockets and the clock. It gives every datagram to
//! [`Conns::datagram`], calls [`Conns::timeout`] at
//! [`Conns::next_timeout`], and after every call takes everything from
//! [`Conns::poll`]: packets to send, and what happened on the lines.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use fileos_core::{Error, Hash, PublicKey, SecretKey};
use fileos_id::fingerprint::FingerprintProof;
use fileos_id::reach::{Candidate, CandidateKind};
use fileos_id::rendezvous::SignalPayload;
use fileos_wire::{Kind, Proof};
use ring::rand::{SecureRandom as _, SystemRandom};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::net::TcpType;
use str0m::{IceCreds, Rtc, RtcConfig};

use crate::direct;
use crate::dtls::{DtlsIdentity, DtlsVersion};
use crate::peer::{Ctx, FIXED, Peer, Setup, Shown, fixed_config, shield};
use crate::policy::ConnPolicy;

/// A line: the same number as the `Link` of `fileos-net`.
pub type Link = u64;

/// Datagrams larger than this are dropped before str0m sees them. No
/// WebRTC end sends one (the MTU is about 1200 bytes), and a very large one
/// made str0m panic in litep2p.
pub const MAX_DATAGRAM: usize = 2000;

/// The most local candidates.
const MAX_LOCALS: usize = 32;

/// The most addresses kept for one line in the map of routes.
const MAX_ROUTES: usize = 16;

/// What happened, for the caller.
#[derive(Debug)]
#[non_exhaustive]
pub enum Out {
    /// Send these bytes from the local address `from` to `to`. With `tcp`,
    /// on the TCP connection to `to` (in a RFC 4571 frame).
    Transmit {
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: Vec<u8>,
    },
    /// ICE and DTLS are up. `node` is the node that the other end proved in
    /// signaling, or `None` (a browser). `local` and `remote` are the DTLS
    /// fingerprints of the two ends: what the hello is bound to.
    Connected {
        link: Link,
        node: Option<PublicKey>,
        local: [u8; 32],
        remote: [u8; 32],
    },
    /// The other end proved a key in its hello, bound to this line. Call
    /// [`Conns::admit`] only for a key that is already known (a node of the
    /// authority, a device from pairing or sign-in), else
    /// [`Conns::refuse`].
    Hello {
        link: Link,
        kind: Kind,
        key: PublicKey,
    },
    /// The other end sent a session proof: `fileos-auth` checks it over
    /// `to_check`. Then call [`Conns::admit`] or [`Conns::refuse`].
    HelloSession {
        link: Link,
        proof: Proof,
        to_check: Vec<u8>,
    },
    /// The other end said hello with no proof, and the policy let it in.
    /// What it sent on other channels before comes up right after this.
    Anonymous { link: Link },
    /// A message on a channel.
    Data {
        link: Link,
        channel: u16,
        bytes: Vec<u8>,
    },
    /// An exchange channel is open: one that the other end opened, or one
    /// from [`Conns::open_exchange`].
    Opened { link: Link, channel: u16 },
    /// An exchange channel closed.
    ChannelClosed { link: Link, channel: u16 },
    /// A send on `channel` was refused for lack of room, and the line has
    /// room for it again: send again. It comes once for each refused
    /// channel, when the whole line has at most half of its limit waiting.
    Writable { link: Link, channel: u16 },
    /// The line is over. Nothing more comes for it.
    Closed { link: Link, why: Why },
    /// Send this to the node `to` through signaling (a new local
    /// candidate for a line that is still connecting).
    Signal {
        to: Option<PublicKey>,
        payload: SignalPayload,
    },
}

/// Why a line closed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// This end closed it: [`Conns::close`], [`Conns::refuse`] or a rule of
    /// the hello. The code is from `fileos_wire::close`; the other end got
    /// it in a `Control::Close`.
    Local { code: u16, reason: String },
    /// The other end sent `Control::Close`.
    Remote { code: u16, reason: String },
    /// The dead-line policy found the line dead.
    Dead(&'static str),
    /// The WebRTC stack ended it: DTLS or SCTP closed, an error (such as a
    /// fingerprint that does not match), or a panic.
    Stack(String),
    /// A newer line on the same address pair took its place. All datagrams
    /// of one address pair go to one line, so the old line cannot work any
    /// more. This is what happens when the other end started again on the
    /// same port and made a new line.
    Replaced { by: Link },
    /// A WebRTC-direct session gave its place to a newer one: it had not
    /// shown a way back (its DTLS cookie did not come back), at
    /// [`ConnPolicy::max_direct`]; or it was the oldest of its address, at
    /// [`ConnPolicy::max_direct_per_source`].
    Evicted,
    /// DTLS of a WebRTC-direct session went to more than one address before
    /// its cookie came back, so no one can say which address it is at.
    Unclear,
}

/// Numbers about the lines, for tests and for the logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Lines now.
    pub lines: usize,
    /// Lines that are not let in yet.
    pub unadmitted: usize,
    /// WebRTC-direct sessions that are not let in yet.
    pub direct_unadmitted: usize,
    /// Bytes held for lines that are not let in yet.
    pub held_bytes: usize,
    /// ICE candidates kept for lines that do not exist yet.
    pub pending_signals: usize,
    /// Datagrams dropped because they were too large.
    pub oversized: u64,
    /// Datagrams that no line took.
    pub unrouted: u64,
    /// Offers and sessions refused by a limit.
    pub refused: u64,
    /// WebRTC-direct sessions that had not shown a way back and gave their
    /// place to newer ones.
    pub evicted: u64,
    /// Lines that a newer line on the same address pair took the place of.
    pub replaced: u64,
}

/// Random bytes: from the system, or from a seed in tests.
#[derive(Debug)]
pub(crate) enum Random {
    System(SystemRandom),
    Seeded { seed: u64, count: u64 },
}

impl Random {
    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        match self {
            Self::System(system) => {
                let mut out = [0; 32];
                // ring's system random source does not fail on the systems
                // fileOS runs on; a zero challenge would still be safe to
                // send, only easy to guess.
                let _ = system.fill(&mut out);
                out
            }
            Self::Seeded { seed, count } => {
                *count += 1;
                let mut input = [0u8; 16];
                input[..8].copy_from_slice(&seed.to_le_bytes());
                input[8..].copy_from_slice(&count.to_le_bytes());
                Hash::of(&input).0
            }
        }
    }

    /// ICE credentials like str0m's: 16 and 22 of `[A-Za-z0-9]`.
    fn ice_creds(&mut self) -> IceCreds {
        const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut text = |n: usize| {
            let bytes = self.bytes32();
            bytes[..n]
                .iter()
                .map(|b| CHARS[usize::from(*b) % CHARS.len()] as char)
                .collect::<String>()
        };
        IceCreds {
            ufrag: text(16),
            pass: text(22),
        }
    }
}

/// An ICE candidate that came before its line.
#[derive(Debug)]
struct Pending {
    node: PublicKey,
    line: String,
    until: Instant,
}

/// The WebRTC lines of a node.
#[derive(Debug)]
pub struct Conns {
    identity: DtlsIdentity,
    key: SecretKey,
    policy: ConnPolicy,
    peers: BTreeMap<Link, Peer>,
    /// Where datagrams from an address went before: (from, to, tcp).
    routes: BTreeMap<(SocketAddr, SocketAddr, bool), Link>,
    locals: Vec<Candidate>,
    pending: Vec<Pending>,
    out: VecDeque<Out>,
    next_link: Link,
    random: Random,
    seed: Option<u64>,
    /// An instant and the time in milliseconds since 1970 at it.
    clock: (Instant, u64),
    last_now: Instant,
    stats: Stats,
}

impl Conns {
    /// The lines of the node with this DTLS identity and node key. The
    /// caller gives the time: `now`, and `unix_ms`, the wall clock at `now`
    /// in milliseconds since 1970. Fingerprint proofs need the wall clock:
    /// the proofs of this node expire by it, and those of other ends are
    /// checked against it.
    pub fn new(
        identity: DtlsIdentity,
        key: SecretKey,
        now: Instant,
        unix_ms: u64,
        policy: ConnPolicy,
    ) -> Self {
        Self {
            identity,
            key,
            policy,
            peers: BTreeMap::new(),
            routes: BTreeMap::new(),
            locals: Vec::new(),
            pending: Vec::new(),
            out: VecDeque::new(),
            next_link: 1,
            random: Random::System(SystemRandom::new()),
            seed: None,
            clock: (now, unix_ms),
            last_now: now,
            stats: Stats::default(),
        }
    }

    /// Says that the wall clock shows `unix_ms` (milliseconds since 1970) at
    /// `now`: for when the caller sees that the wall clock moved.
    pub fn set_unix_time(&mut self, now: Instant, unix_ms: u64) {
        self.clock = (now, unix_ms);
    }

    /// Makes every random value come from `seed`, so that a test gives the
    /// same run each time: the challenges and ICE credentials of this end,
    /// dimpl's random values, and dcsctp's and ICE's (the random source of
    /// this thread). Not ring's ECDHE keys and ECDSA signatures.
    ///
    /// ONLY for tests and simulations: keys made from a seed can be guessed.
    #[doc(hidden)]
    pub fn dangerously_seed(&mut self, seed: u64) {
        self.seed = Some(seed);
        self.random = Random::Seeded { seed, count: 0 };
        dcsctp::seed_thread_rng(seed);
    }

    /// The policy of the lines.
    pub fn policy(&self) -> &ConnPolicy {
        &self.policy
    }

    /// The DTLS fingerprint of this node.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.identity.fingerprint()
    }

    pub fn stats(&self) -> Stats {
        let mut stats = self.stats;
        stats.lines = self.peers.len();
        stats.unadmitted = self.peers.values().filter(|p| !p.gate.admitted()).count();
        stats.direct_unadmitted = self
            .peers
            .values()
            .filter(|p| matches!(p.setup, Setup::Direct) && !p.gate.admitted())
            .count();
        stats.held_bytes = self.peers.values().map(|p| p.gate.held_bytes()).sum();
        stats.pending_signals = self.pending.len();
        stats
    }

    /// The next thing that happened, or `None`. Take them all after every
    /// call.
    pub fn poll(&mut self) -> Option<Out> {
        self.out.pop_front()
    }

    /// When to call [`Self::timeout`].
    pub fn next_timeout(&self) -> Instant {
        let mut at = self.last_now + Duration::from_secs(3600);
        for peer in self.peers.values() {
            at = at.min(peer.wake(&self.policy));
        }
        for pending in &self.pending {
            at = at.min(pending.until);
        }
        at
    }

    fn unix(&self, now: Instant) -> u64 {
        let (at, unix) = self.clock;
        if now >= at {
            unix + (now - at).as_millis() as u64
        } else {
            unix.saturating_sub((at - now).as_millis() as u64)
        }
    }

    fn tick(&mut self, now: Instant) {
        self.last_now = self.last_now.max(now);
    }

    /// Runs `f` on one line with the context it needs, then takes the line
    /// away if it is over.
    fn on_peer<R>(
        &mut self,
        link: Link,
        f: impl FnOnce(&mut Peer, &mut Ctx<'_>) -> R,
    ) -> Option<R> {
        let peer = self.peers.get_mut(&link)?;
        let mut ctx = Ctx {
            key: &self.key,
            policy: &self.policy,
            random: &mut self.random,
            out: &mut self.out,
        };
        let r = f(peer, &mut ctx);
        if peer.is_gone() {
            self.peers.remove(&link);
            self.routes.retain(|_, l| *l != link);
        }
        Some(r)
    }

    /// The config of a new `Rtc`.
    fn config(&mut self, link: Link) -> RtcConfig {
        let policy = &self.policy;
        let mut config = Rtc::builder()
            .set_dtls_cert(self.identity.dimpl_certificate())
            .set_dtls_version(match policy.dtls_version {
                DtlsVersion::Dtls12 => str0m::config::DtlsVersion::Dtls12,
                DtlsVersion::Dtls13 => str0m::config::DtlsVersion::Dtls13,
                DtlsVersion::Auto => str0m::config::DtlsVersion::Auto,
            })
            .set_sctp_max_buffered_amount(policy.send_buffer)
            .set_sctp_max_message_size(policy.max_message)
            .set_sctp_receive_window(policy.receive_window)
            .set_sctp_max_retransmissions(policy.sctp_max_retransmissions)
            .set_sctp_max_init_retransmits(policy.sctp_max_init_retransmits)
            .set_channel_priority(std::sync::Arc::clone(&policy.priority));
        if let Some(seed) = self.seed {
            config = config
                .dangerously_set_dtls_rng_seed(seed ^ link.rotate_left(32))
                .set_local_ice_credentials(self.random.ice_creds());
        }
        config
    }

    /// The str0m candidate for a local candidate.
    fn local_candidate(&self, c: &Candidate) -> Option<str0m::Candidate> {
        // A server reflexive candidate is sent from a host address of the
        // same family and transport (its base).
        let base = self
            .locals
            .iter()
            .find(|l| {
                l.kind == CandidateKind::Host
                    && l.tcp == c.tcp
                    && l.addr.is_ipv4() == c.addr.is_ipv4()
            })
            .map_or(c.addr, |l| l.addr);
        let built = if c.tcp {
            let b = str0m::Candidate::builder().tcp();
            match c.kind {
                CandidateKind::Host | CandidateKind::Prflx => b.host(c.addr),
                CandidateKind::Srflx => b.server_reflexive(c.addr, base),
                CandidateKind::Relay => b.relayed(c.addr, c.addr),
            }
            .tcptype(TcpType::Passive)
            .build()
        } else {
            let b = str0m::Candidate::builder().udp();
            match c.kind {
                CandidateKind::Host | CandidateKind::Prflx => b.host(c.addr),
                CandidateKind::Srflx => b.server_reflexive(c.addr, base),
                CandidateKind::Relay => b.relayed(c.addr, c.addr),
            }
            .build()
        };
        built.ok()
    }

    /// A new `Rtc` with the local candidates, or an error.
    fn new_rtc(&mut self, link: Link, now: Instant) -> Result<Rtc, Error> {
        let config = self.config(link);
        let candidates: Vec<str0m::Candidate> = self
            .locals
            .iter()
            .filter_map(|c| self.local_candidate(c))
            .collect();
        shield(move || {
            let mut rtc = config.build(now);
            for c in candidates {
                rtc.add_local_candidate(c);
            }
            rtc
        })
        .map_err(Error::internal)
    }

    fn proof(&self, ufrag: String, now: Instant) -> Result<FingerprintProof, Error> {
        let expires = self.unix(now) + self.policy.proof_lifetime.as_millis() as u64;
        FingerprintProof::sign(&self.key, self.fingerprint(), Some(ufrag), expires)
    }

    fn take_link(&mut self) -> Link {
        let link = self.next_link;
        self.next_link += 1;
        link
    }

    /// Says if a line from another end may come now.
    fn has_room(&self, direct: bool) -> bool {
        let stats = self.stats();
        stats.lines < self.policy.max_lines
            && stats.unadmitted < self.policy.max_unadmitted
            && (!direct || stats.direct_unadmitted < self.policy.max_direct)
    }

    /// Says if a line from another end may come now, and counts a refusal.
    fn room_for_incoming(&mut self, direct: bool) -> bool {
        let room = self.has_room(direct);
        if !room {
            self.stats.refused += 1;
        }
        room
    }

    /// Makes room for a new WebRTC-direct session: a session that has not
    /// shown a way back goes. A session is made from one STUN packet that
    /// needs no way back, so its sender can lie about its address; if the
    /// newest were refused, a few such packets would keep every browser
    /// out. A session whose DTLS cookie came back, or with DTLS up, has
    /// shown that it gets packets back, so it stays. Of the others, one
    /// where DTLS read no `ClientHello` goes first (a browser sends its own
    /// one round trip after its first check), then the oldest.
    fn evict_direct(&mut self) -> bool {
        let victim = self
            .peers
            .values()
            .filter(|p| {
                matches!(p.setup, Setup::Direct)
                    && p.is_open()
                    && !p.gate.admitted()
                    && !p.times.dtls
                    && p.shown < Shown::WayBack
            })
            .min_by_key(|p| (p.shown, p.times.started, p.link))
            .map(|p| p.link);
        let Some(victim) = victim else {
            return false;
        };
        self.stats.evicted += 1;
        self.on_peer(victim, |peer, ctx| peer.fail(Why::Evicted, ctx));
        true
    }

    /// The WebRTC-direct session `link` just showed a way back to its
    /// address. When that address has more than
    /// [`ConnPolicy::max_direct_per_source`] such sessions that are not let
    /// in, the oldest of them goes: one sender with a real address cannot
    /// fill [`ConnPolicy::max_direct`] with sessions that never say hello.
    fn limit_source(&mut self, link: Link) {
        let Some(source) = self.peers.get(&link).and_then(|p| p.source) else {
            return;
        };
        let same: Vec<(Instant, Link)> = self
            .peers
            .values()
            .filter(|p| {
                matches!(p.setup, Setup::Direct)
                    && p.is_open()
                    && !p.gate.admitted()
                    && p.source == Some(source)
            })
            .map(|p| (p.times.started, p.link))
            .collect();
        if same.len() <= self.policy.max_direct_per_source {
            return;
        }
        let Some(&(_, victim)) = same.iter().min() else {
            return;
        };
        self.stats.evicted += 1;
        self.on_peer(victim, |peer, ctx| peer.fail(Why::Evicted, ctx));
    }

    /// Starts a line to `node`. Gives the line and the offer to send to
    /// that node through signaling. The offer has the proof of this node's
    /// fingerprint, bound to the ICE user name of the offer.
    ///
    /// # Errors
    ///
    /// When there are [`ConnPolicy::max_lines`] lines, or str0m fails.
    pub fn connect(
        &mut self,
        now: Instant,
        node: PublicKey,
    ) -> Result<(Link, SignalPayload), Error> {
        self.tick(now);
        if self.peers.len() >= self.policy.max_lines {
            return Err(Error::unavailable("too many lines".into()));
        }
        let link = self.take_link();
        let mut rtc = self.new_rtc(link, now)?;
        let (sdp, pending, ufrag) = shield(|| {
            let mut api = rtc.sdp_api();
            for (id, label) in FIXED {
                api.add_channel_with_config(fixed_config(id, label));
            }
            let (offer, pending) = api.apply()?;
            let ufrag = rtc.direct_api().local_ice_credentials().ufrag;
            Some((offer.to_sdp_string(), pending, ufrag))
        })
        .map_err(Error::internal)?
        .ok_or_else(|| Error::internal("str0m made no offer".into()))?;
        let proof = self.proof(ufrag, now)?;
        let local = self.fingerprint();
        self.peers.insert(
            link,
            Peer::new(
                link,
                rtc,
                Some(node),
                Setup::Offer(Some(pending)),
                local,
                now,
            ),
        );
        self.apply_pending(now, node);
        self.on_peer(link, |peer, ctx| peer.drain(now, ctx));
        Ok((
            link,
            SignalPayload::Offer {
                sdp,
                proof: Some(proof),
            },
        ))
    }

    /// A signal from another end. `from` is the node it came from, when
    /// signaling knows it.
    ///
    /// An offer or an answer is checked before str0m sees it: its
    /// fingerprint proof must be good now and go with the SDP, an answer
    /// must be of the node this end asked, and the proof must be of `from`.
    /// An offer with no proof (a browser) is taken only when the policy
    /// takes unknown peers. Gives the answer to send back to an offer.
    ///
    /// # Errors
    ///
    /// When the signal is refused: a proof that does not check, an answer
    /// that no line asked for, an offer past a limit, or SDP that str0m
    /// cannot read.
    pub fn on_signal(
        &mut self,
        now: Instant,
        from: Option<PublicKey>,
        payload: SignalPayload,
    ) -> Result<Option<SignalPayload>, Error> {
        self.tick(now);
        let proved = payload.check(self.unix(now))?;
        if let (Some(from), Some(proved)) = (from, proved)
            && from != proved
        {
            return Err(Error::denied(
                "the fingerprint proof is of another node than the sender".into(),
            ));
        }
        match payload {
            SignalPayload::Offer { sdp, .. } => self.on_offer(now, proved, &sdp).map(Some),
            SignalPayload::Answer { sdp, .. } => {
                let node =
                    proved.ok_or_else(|| Error::invalid("an answer with no proof".into()))?;
                self.on_answer(now, node, &sdp).map(|()| None)
            }
            SignalPayload::Candidate(line) => self.on_candidate(now, from, &line).map(|()| None),
            // STUN and TURN servers are for the caller, which gathers the
            // candidates.
            SignalPayload::Ice { .. } => Ok(None),
        }
    }

    fn on_offer(
        &mut self,
        now: Instant,
        node: Option<PublicKey>,
        sdp: &str,
    ) -> Result<SignalPayload, Error> {
        if node.is_none() && !self.policy.unknown_peers {
            return Err(Error::denied(
                "an offer with no fingerprint proof: this node takes lines of nodes only".into(),
            ));
        }
        if !self.room_for_incoming(false) {
            return Err(Error::unavailable(
                "too many lines that are not let in".into(),
            ));
        }
        let offer = SdpOffer::from_sdp_string(sdp)
            .map_err(|e| Error::invalid(format!("an offer that cannot be read: {e}")))?;
        let link = self.take_link();
        let mut rtc = self.new_rtc(link, now)?;
        let (answer, ufrag) = shield(|| {
            let answer = rtc.sdp_api().accept_offer(offer)?;
            let mut api = rtc.direct_api();
            for (id, label) in FIXED {
                api.create_data_channel(fixed_config(id, label));
            }
            let ufrag = api.local_ice_credentials().ufrag;
            Ok::<_, str0m::RtcError>((answer.to_sdp_string(), ufrag))
        })
        .map_err(Error::internal)?
        .map_err(|e| Error::invalid(format!("str0m refused the offer: {e}")))?;
        let proof = self.proof(ufrag, now)?;
        let local = self.fingerprint();
        self.peers
            .insert(link, Peer::new(link, rtc, node, Setup::Answer, local, now));
        if let Some(node) = node {
            self.apply_pending(now, node);
        }
        self.on_peer(link, |peer, ctx| peer.kick(now, ctx));
        Ok(SignalPayload::Answer { sdp: answer, proof })
    }

    fn on_answer(&mut self, now: Instant, node: PublicKey, sdp: &str) -> Result<(), Error> {
        let link = self
            .peers
            .values()
            .rev()
            .find(|p| p.node == Some(node) && matches!(p.setup, Setup::Offer(Some(_))))
            .map(|p| p.link)
            .ok_or_else(|| Error::denied("an answer from a node that no line asked".into()))?;
        let answer = SdpAnswer::from_sdp_string(sdp)
            .map_err(|e| Error::invalid(format!("an answer that cannot be read: {e}")))?;
        let result = self.on_peer(link, |peer, ctx| {
            let Setup::Offer(pending) = &mut peer.setup else {
                return Err("no offer".to_owned());
            };
            let Some(pending) = pending.take() else {
                return Err("no offer".to_owned());
            };
            match peer.with_rtc(now, ctx, |rtc| rtc.sdp_api().accept_answer(pending, answer)) {
                Some(Ok(())) => {
                    peer.kick(now, ctx);
                    Ok(())
                }
                Some(Err(e)) => {
                    let why = format!("str0m refused the answer: {e}");
                    peer.end(crate::Why::Stack(why.clone()), ctx);
                    Err(why)
                }
                None => Err("the line is closed".to_owned()),
            }
        });
        match result {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(Error::invalid(e)),
            None => Err(Error::not_found("the line is closed".into())),
        }
    }

    fn on_candidate(
        &mut self,
        now: Instant,
        from: Option<PublicKey>,
        line: &str,
    ) -> Result<(), Error> {
        let line = line.trim();
        if line.is_empty() {
            // The end of the candidates: nothing to do.
            return Ok(());
        }
        let Some(node) = from else {
            return Err(Error::invalid(
                "a candidate with no node: browsers put theirs in the offer".into(),
            ));
        };
        let text = line.strip_prefix("a=").unwrap_or(line);
        str0m::Candidate::from_sdp_string(text)
            .map_err(|e| Error::invalid(format!("not an ICE candidate: {e}")))?;
        let link = self
            .peers
            .values()
            .rev()
            .find(|p| p.node == Some(node) && !p.is_connected() && p.is_open())
            .map(|p| p.link);
        match link {
            Some(link) => {
                self.add_remote(now, link, text);
                Ok(())
            }
            None if self.pending.len() < self.policy.max_pending_signals => {
                self.pending.push(Pending {
                    node,
                    line: text.to_owned(),
                    until: now + self.policy.checking,
                });
                Ok(())
            }
            None => {
                self.stats.refused += 1;
                Err(Error::unavailable(
                    "too many candidates wait for a line".into(),
                ))
            }
        }
    }

    fn add_remote(&mut self, now: Instant, link: Link, line: &str) {
        let Ok(candidate) = str0m::Candidate::from_sdp_string(line) else {
            return;
        };
        self.on_peer(link, |peer, ctx| {
            peer.with_rtc(now, ctx, |rtc| rtc.add_remote_candidate(candidate));
        });
    }

    /// Gives the candidates that came before the line of `node`.
    fn apply_pending(&mut self, now: Instant, node: PublicKey) {
        let Some(link) = self
            .peers
            .values()
            .rev()
            .find(|p| p.node == Some(node))
            .map(|p| p.link)
        else {
            return;
        };
        let (mine, rest): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.node == node);
        self.pending = rest;
        for pending in mine {
            self.add_remote(now, link, &pending.line);
        }
    }

    /// A new local candidate: a host address, one that STUN found, or one
    /// on a TURN relay. New lines get it, and lines that are still
    /// connecting get it too: for those to a node, it goes out as
    /// [`Out::Signal`]. Gives the candidate as an SDP line, as str0m took
    /// it (nothing when str0m refused it).
    pub fn add_local(&mut self, candidate: Candidate) -> Vec<String> {
        if self.locals.contains(&candidate) || self.locals.len() >= MAX_LOCALS {
            return Vec::new();
        }
        self.locals.push(candidate);
        let Some(c) = self.local_candidate(&candidate) else {
            self.locals.pop();
            return Vec::new();
        };
        let line = c.to_sdp_string();
        let now = self.last_now;
        let links: Vec<Link> = self
            .peers
            .values()
            .filter(|p| p.is_open() && !p.is_connected() && !matches!(p.setup, Setup::Direct))
            .map(|p| p.link)
            .collect();
        for link in links {
            let c = c.clone();
            let added = self
                .on_peer(link, |peer, ctx| {
                    let added = peer
                        .with_rtc(now, ctx, |rtc| {
                            rtc.add_local_candidate(c)
                                .map(str0m::Candidate::to_sdp_string)
                        })
                        .flatten();
                    added.zip(peer.node)
                })
                .flatten();
            if let Some((line, node)) = added {
                self.out.push_back(Out::Signal {
                    to: Some(node),
                    payload: SignalPayload::Candidate(line),
                });
            }
        }
        vec![line]
    }

    /// A datagram that came from `from` to the local address `to` (with
    /// `tcp`, one packet out of its RFC 4571 frame on a TCP connection).
    pub fn datagram(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: &[u8],
    ) {
        self.tick(now);
        if bytes.len() > MAX_DATAGRAM {
            self.stats.oversized += 1;
            return;
        }
        let stun = bytes.first().is_some_and(|b| *b < 2);
        let route = (from, to, tcp);
        let routed = self.routes.get(&route).copied();
        // STUN goes to the line whose ICE credentials it has, never by its
        // address alone: when the other end starts again on the same port
        // and makes a new line, the old line would take the checks of the
        // new one (str0m's `accepts` takes everything from the nominated
        // address first).
        let mut by_credentials = false;
        let mut link = if stun {
            let mut takes = |p: &mut Peer| match p.accepts_stun(now, from, to, tcp, bytes) {
                Some(yes) => {
                    by_credentials = yes;
                    yes
                }
                None => p.accepts(now, from, to, tcp, bytes),
            };
            routed
                .filter(|l| self.peers.get_mut(l).is_some_and(&mut takes))
                .or_else(|| {
                    self.peers
                        .values_mut()
                        .find_map(|p| takes(p).then_some(p.link))
                })
        } else {
            // Other packets first go to the line that took datagrams from
            // this address before: the first DTLS packet may come before
            // str0m knows the address as nominated, and `accepts` would say
            // no (spike S1, finding 3).
            routed.or_else(|| {
                self.peers
                    .values_mut()
                    .find_map(|p| p.accepts(now, from, to, tcp, bytes).then_some(p.link))
            })
        };
        if link.is_none() && stun && self.policy.direct && self.policy.unknown_peers {
            link = self.new_direct(now, from, to, tcp, bytes);
            by_credentials = link.is_some();
        }
        let Some(link) = link else {
            self.stats.unrouted += 1;
            return;
        };
        // A line has a few addresses (one for each candidate pair), so a
        // peer that sends from very many addresses does not grow the map.
        if routed.is_none() && self.routes.values().filter(|l| **l == link).count() < MAX_ROUTES {
            self.routes.insert(route, link);
        }
        let proved = self.on_peer(link, |peer, ctx| {
            peer.receive(now, from, to, tcp, bytes, ctx)
        });
        if proved == Some(true) {
            self.limit_source(link);
        }
        if let Some(old) = routed
            && old != link
            && by_credentials
        {
            self.move_route(route, old, link);
        }
    }

    /// STUN with the credentials of the line `new` came on the address pair
    /// `route` of the line `old`. When `new` may take the pair, the
    /// datagrams of the pair go to it now. When `old` has no other pair, it
    /// cannot work any more, and it closes with [`Why::Replaced`].
    ///
    /// Taking a pair closes a line, so only the end of `old` itself may do
    /// it, and STUN alone is not enough: its source address can be a lie,
    /// and anyone with a line to this node knows the ICE credentials of
    /// that line. So a line made by signaling takes the pair only when:
    ///
    /// - it is of the same node as `old` (both proved that node key in
    ///   signaling): such as the node that started again on the same port
    ///   and made a new line. A line of another key, or of no key (a
    ///   browser), never takes the pair of a line that it is not.
    /// - ICE of `new` checked the address: a check of this end to the
    ///   source address of the pair got its response, which only the end at
    ///   that address sees. One STUN packet with a false source address,
    ///   which a relay of the signals could make, is not enough.
    ///
    /// The new line's own STUN goes to it by its credentials, so its ICE
    /// works on the pair before this, and the pair moves before DTLS starts
    /// on it.
    ///
    /// A WebRTC-direct session is made by anyone who sends one packet, from
    /// an address that may be a lie, and an ICE-lite end checks nothing. So
    /// a session takes the pair only from another direct session that has
    /// not shown a way back (no DTLS, and its DTLS cookie did not come
    /// back): never from a line made by signaling or from a session that
    /// works.
    fn move_route(&mut self, route: (SocketAddr, SocketAddr, bool), old: Link, new: Link) {
        let Some(peer) = self.peers.get(&new) else {
            return;
        };
        let old_peer = self.peers.get(&old);
        let may = if matches!(peer.setup, Setup::Direct) {
            old_peer.is_none_or(|p| {
                matches!(p.setup, Setup::Direct) && !p.times.dtls && p.shown < Shown::WayBack
            })
        } else {
            let same_node = old_peer.is_none_or(|p| p.node.is_some() && p.node == peer.node);
            same_node && peer.node.is_some() && peer.ice_checked(route.0)
        };
        if !may {
            return;
        }
        self.routes.insert(route, new);
        if !self.routes.values().any(|l| *l == old) && self.peers.contains_key(&old) {
            self.stats.replaced += 1;
            self.on_peer(old, |peer, ctx| peer.fail(Why::Replaced { by: new }, ctx));
        }
    }

    fn new_direct(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: &[u8],
    ) -> Option<Link> {
        let (ours, theirs) = direct::session(bytes)?;
        if !self.has_room(true) {
            self.evict_direct();
        }
        if !self.room_for_incoming(true) {
            return None;
        }
        let link = self.take_link();
        let config = self.config(link);
        let rtc = direct::rtc(config, now, &ours, &theirs, to, from, tcp).ok()?;
        let local = self.fingerprint();
        self.peers
            .insert(link, Peer::new(link, rtc, None, Setup::Direct, local, now));
        Some(link)
    }

    /// Time went on to `now`.
    pub fn timeout(&mut self, now: Instant) {
        self.tick(now);
        let links: Vec<Link> = self
            .peers
            .values()
            .filter(|p| p.wake(&self.policy) <= now)
            .map(|p| p.link)
            .collect();
        for link in links {
            self.on_peer(link, |peer, ctx| peer.timeout(now, ctx));
        }
        self.pending.retain(|p| p.until > now);
    }

    /// Lets the line in, after [`Out::Hello`] or [`Out::HelloSession`]:
    /// this end sends `Welcome`, and what the other end sent on other
    /// channels goes up. False when no hello waits on that line.
    pub fn admit(&mut self, link: Link) -> bool {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| peer.admit(now, ctx))
            .unwrap_or(false)
    }

    /// Does not let the line in: it closes with `code` (from
    /// `fileos_wire::close`, such as `DENIED`).
    pub fn refuse(&mut self, link: Link, code: u16) {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| {
            peer.close(now, code, "this end does not let the line in".into(), ctx);
        });
    }

    /// Closes the line, with `close::DONE`.
    pub fn close(&mut self, link: Link) {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| {
            peer.close(now, fileos_wire::close::DONE, String::new(), ctx);
        });
    }

    /// Sends one message on a channel of the line. False when the line is
    /// not let in, the channel is not open, it is CONTROL (this crate
    /// speaks on it), or the send buffer is full: then wait for
    /// [`Out::Writable`].
    pub fn send(&mut self, link: Link, channel: u16, bytes: &[u8]) -> bool {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| peer.send(now, channel, bytes, ctx))
            .unwrap_or(false)
    }

    /// Opens an exchange on the line, in band, with the label `exchange`.
    /// Gives its channel; [`Out::Opened`] says when it is open. `None` when
    /// the line is not let in or has [`ConnPolicy::max_exchanges`].
    pub fn open_exchange(&mut self, link: Link) -> Option<u16> {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| peer.open_exchange(now, ctx))
            .flatten()
    }

    /// Closes an exchange channel. False when it is not open.
    pub fn close_channel(&mut self, link: Link, channel: u16) -> bool {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| peer.close_channel(now, channel, ctx))
            .unwrap_or(false)
    }

    /// Makes str0m panic inside the line, as a test of the shield around
    /// every str0m call: the line closes, and no other.
    #[doc(hidden)]
    pub fn dangerously_panic_in_str0m(&mut self, link: Link) {
        let now = self.last_now;
        self.on_peer(link, |peer, ctx| peer.panic_in_str0m(now, ctx));
    }
}
