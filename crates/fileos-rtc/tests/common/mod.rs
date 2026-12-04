// SPDX-License-Identifier: AGPL-3.0-only

//! A small world for the tests: nodes with a `Conns`, "browsers" that are
//! plain str0m peers (as a page with `RTCPeerConnection` would be), and a
//! network in memory with virtual time.

#![allow(dead_code, reason = "each test file uses a part of this module")]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use fileos_core::{PublicKey, SecretKey};
use fileos_id::fingerprint::{FingerprintProof, to_sdp};
use fileos_id::reach::{Candidate, CandidateKind};
use fileos_id::rendezvous::SignalPayload;
use fileos_rtc::dtls::DtlsIdentity;
use fileos_rtc::{ConnPolicy, Conns, Link, Out};
use fileos_wire::{CONTENT, CONTROL, Control, Line, Proof, SIGNAL, TREE};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Event, IceCreds, Input, Output, Rtc};

/// The wall clock of every test world: 2026-12-05.
pub const UNIX: u64 = 1_796_428_800_000;

pub const FIXED: [u16; 4] = [CONTROL, TREE, CONTENT, SIGNAL];

/// Making a DTLS certificate takes a little time; tests share a few.
pub fn identity(n: usize) -> DtlsIdentity {
    static IDS: OnceLock<Vec<DtlsIdentity>> = OnceLock::new();
    IDS.get_or_init(|| (0..4).map(|_| DtlsIdentity::make().unwrap()).collect())[n].clone()
}

pub fn key(n: u8) -> SecretKey {
    SecretKey::from_seed(&[n; 32])
}

pub fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4000))
}

/// One packet on the way.
#[derive(Clone, Debug)]
pub struct Packet {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub tcp: bool,
    pub bytes: Vec<u8>,
}

/// A fileOS node.
#[derive(Debug)]
pub struct Node {
    pub conns: Conns,
    pub key: SecretKey,
    pub addr: SocketAddr,
    /// Keys that the upper layer knows: their hellos are let in at once.
    pub known: Vec<PublicKey>,
    /// Everything but packets, with the time.
    pub log: Vec<(Duration, Out)>,
}

impl Node {
    pub fn new(n: u8, identity: DtlsIdentity, policy: ConnPolicy, now: Instant) -> Self {
        let key = key(n);
        let mut conns = Conns::new(identity, key.clone(), now, UNIX, policy);
        let addr = addr(n);
        conns.add_local(Candidate {
            kind: CandidateKind::Host,
            addr,
            tcp: false,
        });
        Self {
            conns,
            key,
            addr,
            known: Vec::new(),
            log: Vec::new(),
        }
    }

    pub fn connected(&self) -> Vec<(Link, Option<PublicKey>)> {
        self.log
            .iter()
            .filter_map(|(_, o)| match o {
                Out::Connected { link, node, .. } => Some((*link, *node)),
                _ => None,
            })
            .collect()
    }

    pub fn closed(&self, link: Link) -> Option<&fileos_rtc::Why> {
        self.log.iter().find_map(|(_, o)| match o {
            Out::Closed { link: l, why } if *l == link => Some(why),
            _ => None,
        })
    }

    /// The bytes that came on a channel of a line, in order.
    pub fn got(&self, link: Link, channel: u16) -> Vec<u8> {
        let mut all = Vec::new();
        for (_, o) in &self.log {
            if let Out::Data {
                link: l,
                channel: c,
                bytes,
            } = o
                && *l == link
                && *c == channel
            {
                all.extend_from_slice(bytes);
            }
        }
        all
    }

    pub fn hellos(&self) -> Vec<(Link, PublicKey)> {
        self.log
            .iter()
            .filter_map(|(_, o)| match o {
                Out::Hello { link, key, .. } => Some((*link, *key)),
                _ => None,
            })
            .collect()
    }
}

/// A browser: a plain str0m peer that does what a page of fileos.app does.
#[derive(Debug)]
pub struct Browser {
    pub rtc: Rtc,
    pub addr: SocketAddr,
    pub fingerprint: [u8; 32],
    pub node_fingerprint: Option<[u8; 32]>,
    pending: Option<SdpPendingOffer>,
    pub streams: BTreeMap<u16, ChannelId>,
    pub next: Instant,
    pub connected: bool,
    pub closed: bool,
    /// The device key it says hello with, when a challenge comes.
    pub device: Option<SecretKey>,
    /// Say hello with no proof when a challenge comes.
    pub anonymous: bool,
    /// The challenges of the node, newest last.
    pub challenges: Vec<[u8; 32]>,
    /// CONTROL messages from the node.
    pub control: Vec<Control>,
    /// Data on other channels: (channel, bytes).
    pub data: Vec<(u16, Vec<u8>)>,
}

impl Browser {
    pub fn new(n: u8, now: Instant) -> Self {
        let rtc = Rtc::builder().build(now);
        Self::with_rtc(rtc, n, now)
    }

    /// A browser with only an active ICE-TCP candidate (port 9, RFC 6544).
    pub fn tcp(n: u8, now: Instant) -> Self {
        let mut rtc = Rtc::builder().build(now);
        let addr = SocketAddr::from(([10, 0, 0, n], 9));
        rtc.add_local_candidate(
            str0m::Candidate::builder()
                .tcp()
                .host(addr)
                .tcptype(str0m::net::TcpType::Active)
                .build()
                .unwrap(),
        );
        Self::with_candidate(rtc, addr, now)
    }

    /// A browser at an address of the test's choice: such as many on the
    /// ports of one address.
    pub fn at(addr: SocketAddr, now: Instant) -> Self {
        let mut rtc = Rtc::builder().build(now);
        rtc.add_local_candidate(str0m::Candidate::host(addr, "udp").unwrap());
        Self::with_candidate(rtc, addr, now)
    }

    fn with_rtc(mut rtc: Rtc, n: u8, now: Instant) -> Self {
        let addr = addr(n);
        rtc.add_local_candidate(str0m::Candidate::host(addr, "udp").unwrap());
        Self::with_candidate(rtc, addr, now)
    }

    fn with_candidate(mut rtc: Rtc, addr: SocketAddr, now: Instant) -> Self {
        let fingerprint: [u8; 32] = rtc
            .direct_api()
            .local_dtls_fingerprint()
            .bytes
            .clone()
            .try_into()
            .unwrap();
        Self {
            rtc,
            addr,
            fingerprint,
            node_fingerprint: None,
            pending: None,
            streams: BTreeMap::new(),
            next: now,
            connected: false,
            closed: false,
            device: None,
            anonymous: false,
            challenges: Vec::new(),
            control: Vec::new(),
            data: Vec::new(),
        }
    }

    /// A browser offer with the four fixed channels, and no proof.
    pub fn offer(&mut self) -> SignalPayload {
        let mut api = self.rtc.sdp_api();
        for id in FIXED {
            api.add_channel_with_config(fixed(id));
        }
        let (offer, pending) = api.apply().unwrap();
        self.pending = Some(pending);
        SignalPayload::Offer {
            sdp: offer.to_sdp_string(),
            proof: None,
        }
    }

    /// Answers an offer as a plain WebRTC end would (with the four fixed
    /// channels). Gives the SDP of the answer.
    pub fn answer(&mut self, now: Instant, offer: &str) -> String {
        let offer = str0m::change::SdpOffer::from_sdp_string(offer).unwrap();
        let answer = self.rtc.sdp_api().accept_offer(offer).unwrap();
        let mut api = self.rtc.direct_api();
        for id in FIXED {
            api.create_data_channel(fixed(id));
        }
        self.rtc.handle_input(Input::Timeout(now)).unwrap();
        answer.to_sdp_string()
    }

    /// The ICE user name of this end.
    pub fn ufrag(&mut self) -> String {
        self.rtc.direct_api().local_ice_credentials().ufrag
    }

    /// Takes the node's answer, after the page checked its proof.
    pub fn accept(&mut self, now: Instant, answer: &SignalPayload, node: PublicKey) {
        let SignalPayload::Answer { sdp, proof } = answer else {
            panic!("not an answer");
        };
        assert_eq!(answer.check(UNIX).unwrap(), Some(node));
        self.node_fingerprint = Some(proof.sha256);
        let answer = SdpAnswer::from_sdp_string(sdp).unwrap();
        self.rtc
            .sdp_api()
            .accept_answer(self.pending.take().unwrap(), answer)
            .unwrap();
        self.rtc.handle_input(Input::Timeout(now)).unwrap();
    }

    /// WebRTC-direct: the browser knows the node's address and fingerprint,
    /// and makes the node's side of the session itself, with a user name
    /// and password `fileos+<random>`.
    pub fn direct(&mut self, now: Instant, node: SocketAddr, fingerprint: [u8; 32], ufrag: &str) {
        self.node_fingerprint = Some(fingerprint);
        let mut api = self.rtc.direct_api();
        api.set_ice_controlling(true);
        api.set_remote_ice_credentials(IceCreds {
            ufrag: ufrag.into(),
            pass: ufrag.into(),
        });
        api.set_remote_fingerprint(to_sdp(&fingerprint).parse().unwrap());
        api.start_dtls(true).unwrap();
        api.start_sctp(true).unwrap();
        for id in FIXED {
            api.create_data_channel(fixed(id));
        }
        self.rtc
            .add_remote_candidate(str0m::Candidate::host(node, "udp").unwrap());
        self.rtc.handle_input(Input::Timeout(now)).unwrap();
    }

    /// The line as this end sees it.
    pub fn line(&self) -> Line {
        Line {
            local: self.fingerprint,
            remote: self.node_fingerprint.unwrap(),
        }
    }

    pub fn send(&mut self, channel: u16, bytes: &[u8]) -> bool {
        let Some(&id) = self.streams.get(&channel) else {
            return false;
        };
        self.rtc
            .channel(id)
            .is_some_and(|mut ch| ch.write(true, bytes).unwrap_or(false))
    }

    pub fn send_control(&mut self, message: &Control) -> bool {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        self.send(CONTROL, &bytes)
    }

    /// The hello of the device over the newest challenge.
    pub fn device_hello(&self, device: &SecretKey) -> Control {
        let challenge = self.challenges.last().expect("a challenge came");
        Control::Hello(Some(Proof::device(device, &self.line(), challenge)))
    }

    fn input(&mut self, input: Input<'_>) {
        if self.closed {
            return;
        }
        if self.rtc.handle_input(input).is_err() && !self.rtc.is_alive() {
            self.closed = true;
        }
    }

    /// Drains str0m; gives the packets.
    fn drain(&mut self) -> Vec<Packet> {
        let mut out = Vec::new();
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next = t;
                    return out;
                }
                Ok(Output::Transmit(t)) => out.push(Packet {
                    from: t.source,
                    to: t.destination,
                    tcp: t.proto == Protocol::Tcp,
                    bytes: t.contents.to_vec(),
                }),
                Ok(Output::Event(e)) => self.event(e),
                Err(_) => {
                    self.closed = true;
                    return out;
                }
            }
        }
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::Connected => self.connected = true,
            Event::ChannelOpen(id, _) => {
                let stream = self
                    .rtc
                    .direct_api()
                    .sctp_stream_id_by_channel_id(id)
                    .unwrap();
                self.streams.insert(stream, id);
                if stream == CONTROL {
                    // A page sends its own challenge too.
                    self.send_control(&Control::Challenge([0x77; 32]));
                }
            }
            Event::ChannelData(d) => {
                let stream = self
                    .rtc
                    .direct_api()
                    .sctp_stream_id_by_channel_id(d.id)
                    .unwrap();
                if stream == CONTROL {
                    let message = Control::decode(&d.data).unwrap();
                    if let Control::Challenge(c) = &message {
                        self.challenges.push(*c);
                        if self.challenges.len() == 1 {
                            if let Some(device) = self.device.clone() {
                                let hello = self.device_hello(&device);
                                self.send_control(&hello);
                            } else if self.anonymous {
                                self.send_control(&Control::Hello(None));
                            }
                        }
                    }
                    self.control.push(message);
                } else {
                    self.data.push((stream, d.data));
                }
            }
            Event::Closed => self.closed = true,
            _ => {}
        }
    }

    pub fn got_close(&self) -> Option<u16> {
        self.control.iter().find_map(|c| match c {
            Control::Close { code, .. } => Some(*code),
            _ => None,
        })
    }

    pub fn welcomed(&self) -> bool {
        self.control.iter().any(|c| matches!(c, Control::Welcome))
    }
}

pub fn fixed(id: u16) -> ChannelConfig {
    ChannelConfig {
        label: format!("fixed-{id}"),
        negotiated: Some(id),
        ..ChannelConfig::default()
    }
}

/// One end of the world.
#[derive(Debug)]
pub enum End {
    Node(Box<Node>),
    Browser(Box<Browser>),
}

/// A bottleneck on the way from one address.
#[derive(Clone, Copy, Debug)]
pub struct Bottleneck {
    /// Bytes per second.
    pub rate: u64,
    /// The longest wait in its queue.
    pub queue: Duration,
}

/// The world: ends, and the packets on the way between them.
pub struct World {
    pub start: Instant,
    pub now: Instant,
    /// One-way delay of every packet.
    pub delay: Duration,
    pub ends: Vec<End>,
    /// Bottlenecks on the packets sent from an address.
    pub bottlenecks: HashMap<SocketAddr, Bottleneck>,
    busy: HashMap<SocketAddr, Instant>,
    /// Packets for which this is true are lost.
    pub drop: Box<dyn FnMut(&Packet) -> bool>,
    queue: BTreeMap<(Instant, u64), Packet>,
    seq: u64,
    pub sent: u64,
    pub lost: u64,
    /// Packets sent on TCP.
    pub tcp: u64,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("World")
            .field("ends", &self.ends.len())
            .finish_non_exhaustive()
    }
}

impl World {
    pub fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            now: start,
            delay: Duration::from_millis(10),
            ends: Vec::new(),
            bottlenecks: HashMap::new(),
            busy: HashMap::new(),
            drop: Box::new(|_| false),
            queue: BTreeMap::new(),
            seq: 0,
            sent: 0,
            lost: 0,
            tcp: 0,
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    pub fn add_node(&mut self, n: u8, identity: DtlsIdentity, policy: ConnPolicy) -> usize {
        let node = Node::new(n, identity, policy, self.now);
        self.ends.push(End::Node(Box::new(node)));
        self.ends.len() - 1
    }

    pub fn add_browser(&mut self, n: u8) -> usize {
        self.ends
            .push(End::Browser(Box::new(Browser::new(n, self.now))));
        self.ends.len() - 1
    }

    pub fn add_browser_at(&mut self, addr: SocketAddr) -> usize {
        self.ends
            .push(End::Browser(Box::new(Browser::at(addr, self.now))));
        self.ends.len() - 1
    }

    pub fn node(&mut self, i: usize) -> &mut Node {
        match &mut self.ends[i] {
            End::Node(n) => n,
            End::Browser(_) => panic!("not a node"),
        }
    }

    pub fn browser(&mut self, i: usize) -> &mut Browser {
        match &mut self.ends[i] {
            End::Browser(b) => b,
            End::Node(_) => panic!("not a browser"),
        }
    }

    /// Puts a packet on the way.
    pub fn put(&mut self, packet: Packet) {
        self.sent += 1;
        self.tcp += u64::from(packet.tcp);
        if (self.drop)(&packet) {
            self.lost += 1;
            return;
        }
        let mut leave = self.now;
        if let Some(b) = self.bottlenecks.get(&packet.from) {
            let busy = self.busy.entry(packet.from).or_insert(self.now);
            let start = (*busy).max(self.now);
            if start - self.now > b.queue {
                self.lost += 1;
                return;
            }
            let wire =
                Duration::from_nanos((packet.bytes.len() as u64 + 60) * 1_000_000_000 / b.rate);
            *busy = start + wire;
            leave = *busy;
        }
        self.seq += 1;
        self.queue.insert((leave + self.delay, self.seq), packet);
    }

    /// Takes everything the ends have to say, and puts their packets on
    /// the way.
    pub fn flush(&mut self) {
        loop {
            let mut packets = Vec::new();
            let elapsed = self.elapsed();
            for end in &mut self.ends {
                match end {
                    End::Node(node) => {
                        while let Some(out) = node.conns.poll() {
                            match out {
                                Out::Transmit {
                                    from,
                                    to,
                                    tcp,
                                    bytes,
                                } => packets.push(Packet {
                                    from,
                                    to,
                                    tcp,
                                    bytes,
                                }),
                                Out::Hello { link, kind, key } if node.known.contains(&key) => {
                                    node.log.push((elapsed, Out::Hello { link, kind, key }));
                                    assert!(node.conns.admit(link));
                                }
                                other => node.log.push((elapsed, other)),
                            }
                        }
                    }
                    End::Browser(b) => packets.extend(b.drain()),
                }
            }
            if packets.is_empty() {
                return;
            }
            for p in packets {
                self.put(p);
            }
        }
    }

    fn deliver(&mut self, packet: Packet) {
        let now = self.now;
        for end in &mut self.ends {
            match end {
                End::Node(node) if node.addr == packet.to => {
                    node.conns
                        .datagram(now, packet.from, packet.to, packet.tcp, &packet.bytes);
                    return;
                }
                End::Browser(b) if b.addr == packet.to => {
                    let proto = if packet.tcp {
                        Protocol::Tcp
                    } else {
                        Protocol::Udp
                    };
                    if let Ok(r) = Receive::new(proto, packet.from, packet.to, &packet.bytes) {
                        b.input(Input::Receive(now, r));
                    }
                    return;
                }
                _ => {}
            }
        }
    }

    /// The next time something happens.
    fn next(&self) -> Instant {
        let mut at = self
            .queue
            .keys()
            .next()
            .map_or(self.now + Duration::from_secs(3600), |k| k.0);
        for end in &self.ends {
            at = at.min(match end {
                End::Node(n) => n.conns.next_timeout(),
                End::Browser(b) if !b.closed => b.next,
                End::Browser(_) => at,
            });
        }
        at.max(self.now)
    }

    /// One step of time: to the next packet or timeout, at most to `limit`.
    pub fn step(&mut self, limit: Instant) {
        self.flush();
        let next = self.next().min(limit);
        self.now = next;
        while let Some(entry) = self.queue.first_entry() {
            if entry.key().0 > self.now {
                break;
            }
            let packet = entry.remove();
            self.deliver(packet);
            self.flush();
        }
        let now = self.now;
        for end in &mut self.ends {
            match end {
                End::Node(n) => {
                    if n.conns.next_timeout() <= now {
                        n.conns.timeout(now);
                    }
                }
                End::Browser(b) => {
                    if b.next <= now {
                        b.input(Input::Timeout(now));
                    }
                }
            }
        }
        self.flush();
    }

    /// Runs until `done` says so, or `limit` of time passed. Gives whether
    /// `done` said so.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.now + limit;
        loop {
            self.flush();
            if done(self) {
                return true;
            }
            if self.now >= end {
                return false;
            }
            self.step(end);
        }
    }

    /// Runs for a time.
    pub fn run_for(&mut self, time: Duration) {
        self.run_until(time, |_| false);
    }
}

/// Two nodes connect through signaling (the test carries the signals) and
/// let each other in. Gives the world, the two node indexes and the line of
/// each.
pub fn two_nodes(policy: ConnPolicy) -> (World, usize, usize, Link, Link) {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), policy.clone());
    let b = w.add_node(2, identity(1), policy);
    let (ka, kb) = (key(1).public(), key(2).public());
    w.node(a).known.push(kb);
    w.node(b).known.push(ka);
    let now = w.now;
    let (la, offer) = w.node(a).conns.connect(now, kb).unwrap();
    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    assert!(
        w.node(a)
            .conns
            .on_signal(now, Some(kb), answer)
            .unwrap()
            .is_none()
    );
    let ok = w.run_until(Duration::from_secs(10), |w| {
        admitted(w.node(a)) && admitted(w.node(b))
    });
    assert!(ok, "the two nodes connect and let each other in");
    let lb = w.node(b).connected()[0].0;
    (w, a, b, la, lb)
}

/// The node let in a line (a known key said hello).
pub fn admitted(node: &Node) -> bool {
    node.log
        .iter()
        .any(|(_, o)| matches!(o, Out::Hello { .. } | Out::Anonymous { .. }))
}

/// A browser connects to a node with signaling, as a page does.
pub fn browser_by_signaling(w: &mut World, node: usize, browser: usize) -> Link {
    let now = w.now;
    let before = w.node(node).connected().len();
    let offer = w.browser(browser).offer();
    let answer = w
        .node(node)
        .conns
        .on_signal(now, None, offer)
        .unwrap()
        .unwrap();
    let node_key = w.node(node).key.public();
    w.browser(browser).accept(now, &answer, node_key);
    let ok = w.run_until(Duration::from_secs(10), |w| {
        w.node(node).connected().len() > before
    });
    assert!(ok, "the browser connects");
    w.node(node).connected().last().unwrap().0
}

pub fn ufrag(n: u8) -> String {
    format!("fileos+{}", format!("{n:02}").repeat(10))
}

/// Proofs for the tests of forged answers.
pub fn forge(proof: &FingerprintProof) -> FingerprintProof {
    let mut bad = proof.clone();
    bad.sig.0[0] ^= 1;
    bad
}

fn sha1_hmac(key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut ctx = ring::hmac::Context::with_key(&key);
    for p in payloads {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().unwrap()
}

/// A STUN binding request with the user name `<ours>:abcd`, signed with
/// `password`: the first check of a browser in WebRTC-direct (where the
/// password is `ours`), or a check made by someone who read an SDP.
pub fn check(ours: &str, password: &str) -> Vec<u8> {
    check_from(ours, "abcd", password)
}

/// A STUN binding request with the user name `<ours>:<theirs>`, signed
/// with `password`: a check as the other end of a line sends it. It
/// nominates the pair (USE-CANDIDATE), as the checks of a browser in
/// WebRTC-direct do, so the node sends its answers there.
pub fn check_from(ours: &str, theirs: &str, password: &str) -> Vec<u8> {
    check_with_priority(ours, theirs, password, 100)
}

/// [`check_from`] with the ICE priority of the sender's candidate.
pub fn check_with_priority(ours: &str, theirs: &str, password: &str, priority: u32) -> Vec<u8> {
    use str0m::ice::{StunMessage, TransId};
    let username = format!("{ours}:{theirs}");
    let message = StunMessage::binding_request(&username, TransId::new(), true, 7, priority, true);
    let mut buf = vec![0; 1500];
    let n = message
        .to_bytes(Some(password.as_bytes()), &mut buf, sha1_hmac)
        .unwrap();
    buf.truncate(n);
    buf
}

/// The `a=ice-ufrag` and `a=ice-pwd` of an SDP.
pub fn ice_creds(sdp: &str) -> (String, String) {
    let find = |key: &str| {
        sdp.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .unwrap()
            .to_owned()
    };
    (find("a=ice-ufrag:"), find("a=ice-pwd:"))
}
