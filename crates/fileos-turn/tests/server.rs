// SPDX-License-Identifier: AGPL-3.0-only

//! Tests of the TURN server, the binding server, the codec and the TCP
//! framer, on virtual time.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use fileos_turn::binding::{self, BindingServer};
use fileos_turn::codec::{
    self, Attr, ChannelData, Class, Family, Message, UDP, Writer, kind, method,
};
use fileos_turn::creds::{self, Creds, NONCE_SLOT_MS};
use fileos_turn::demux::{Kind, demux};
use fileos_turn::policy::{self, RelayPolicy};
use fileos_turn::server::{CHANNEL_MS, PERMISSION_MS};
use fileos_turn::tcp::{FrameError, Framer};
use fileos_turn::{SocketId, Transport, TurnOut, TurnServer};

const T0: u64 = 1_800_000_000_000;
const SECRET: [u8; 32] = [7; 32];
const REALM: &str = "fileos.test";
const FAMILY: u32 = 0x0a0b_0c0d;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn server_addr() -> SocketAddr {
    addr("192.0.2.1:3478")
}

/// A small deterministic random source (splitmix64).
#[derive(Debug, Clone)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next() as u8;
        }
    }
}

/// The server and what is around it: relay sockets and the clock.
struct World {
    server: TurnServer,
    rng: Rng,
    now: u64,
    next_port: u16,
    relays: BTreeMap<SocketId, SocketAddr>,
    fail_sockets: bool,
    // The server's address clients send to, and the IPs of new relays.
    to: SocketAddr,
    relay_v4: IpAddr,
    relay_v6: IpAddr,
}

impl World {
    fn new(policy: RelayPolicy) -> World {
        World::seeded(policy, 1)
    }

    fn seeded(policy: RelayPolicy, seed: u64) -> World {
        World {
            server: TurnServer::new(SECRET, REALM.to_owned(), policy),
            rng: Rng(seed),
            now: T0,
            next_port: 50_000,
            relays: BTreeMap::new(),
            fail_sockets: false,
            to: server_addr(),
            relay_v4: "203.0.113.7".parse().unwrap(),
            relay_v6: "2001:db8::7".parse().unwrap(),
        }
    }

    // Takes all outputs, and opens the relay sockets the server asks for.
    fn drain(&mut self) -> Vec<TurnOut> {
        let mut all = Vec::new();
        while let Some(o) = self.server.poll() {
            match &o {
                TurnOut::AllocateSocket { id, family } => {
                    let a = if self.fail_sockets {
                        None
                    } else {
                        let ip = match family {
                            Family::V4 => self.relay_v4,
                            Family::V6 => self.relay_v6,
                        };
                        self.next_port += 1;
                        let a = SocketAddr::new(ip, self.next_port);
                        self.relays.insert(*id, a);
                        Some(a)
                    };
                    self.server.allocated(self.now, *id, a);
                }
                TurnOut::FreeSocket { id } => {
                    self.relays.remove(id);
                }
                TurnOut::Transmit { .. } => {}
            }
            all.push(o);
        }
        all
    }

    fn datagram(&mut self, from: SocketAddr, transport: Transport, bytes: &[u8]) -> Vec<TurnOut> {
        let mut rng = self.rng.clone();
        let mut fill = |b: &mut [u8]| rng.fill(b);
        self.server
            .datagram(self.now, from, self.to, transport, bytes, &mut fill);
        self.rng = rng;
        self.drain()
    }

    fn relayed(&mut self, id: SocketId, peer: SocketAddr, bytes: &[u8]) -> Vec<TurnOut> {
        self.server.relayed(id, peer, bytes, self.now);
        self.drain()
    }

    fn advance(&mut self, ms: u64) -> Vec<TurnOut> {
        self.now += ms;
        self.server.timeout(self.now);
        self.drain()
    }
}

/// What went to a client: the bytes of every Transmit to it.
fn to_client(outs: &[TurnOut], client: SocketAddr) -> Vec<Vec<u8>> {
    outs.iter()
        .filter_map(|o| match o {
            TurnOut::Transmit { to, bytes, .. } if *to == client => Some(bytes.clone()),
            _ => None,
        })
        .collect()
}

/// What went to peers: (from, to, bytes).
fn to_peers(outs: &[TurnOut], client: SocketAddr) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
    outs.iter()
        .filter_map(|o| match o {
            TurnOut::Transmit {
                from,
                to,
                bytes,
                transport,
            } if *to != client => {
                assert_eq!(*transport, Transport::Udp);
                Some((*from, *to, bytes.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Checks that nothing came out.
fn nothing(outs: &[TurnOut], what: &str) {
    assert_eq!(outs.len(), 0, "{what}: {outs:?}");
}

fn one(answers: &[Vec<u8>]) -> Message<'_> {
    assert_eq!(answers.len(), 1, "one answer");
    Message::parse(&answers[0]).unwrap()
}

/// A TURN client, made by hand from the codec.
struct Client {
    from: SocketAddr,
    transport: Transport,
    creds: Creds,
    nonce: Option<String>,
    tx: u32,
    socket: Option<SocketId>,
    relayed: Option<SocketAddr>,
}

impl Client {
    fn new(from: &str, transport: Transport) -> Client {
        Client::with_creds(
            from,
            transport,
            creds::mint(&SECRET, FAMILY, 1, T0 / 1000 + 86_400),
        )
    }

    fn with_creds(from: &str, transport: Transport, creds: Creds) -> Client {
        Client {
            from: addr(from),
            transport,
            creds,
            nonce: None,
            tx: 0,
            socket: None,
            relayed: None,
        }
    }

    fn key(&self) -> [u8; 16] {
        codec::long_term_key(&self.creds.username, REALM, &self.creds.password)
    }

    fn transaction(&mut self) -> [u8; 12] {
        self.tx += 1;
        let mut t = [0x5a; 12];
        t[..4].copy_from_slice(&self.tx.to_be_bytes());
        t[4..8].copy_from_slice(&self.from.port().to_be_bytes().repeat(2));
        t
    }

    /// A request, with the credentials when there is a nonce.
    fn request(&mut self, m: u16, attrs: &[Attr<'_>]) -> Vec<u8> {
        let t = self.transaction();
        let mut w = Writer::new(m, Class::Request, t);
        for a in attrs {
            w.add(a);
        }
        match self.nonce.clone() {
            Some(nonce) => {
                w.add(&Attr::Username(&self.creds.username))
                    .add(&Attr::Realm(REALM))
                    .add(&Attr::Nonce(&nonce));
                w.finish(Some(&self.key()), false)
            }
            None => w.finish(None, false),
        }
    }

    fn send_indication(&mut self, peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        let t = self.transaction();
        let mut w = Writer::new(method::SEND, Class::Indication, t);
        w.add(&Attr::XorPeerAddress(peer)).add(&Attr::Data(data));
        w.finish(None, false)
    }

    /// Sends a request; on 401 or 438 takes the nonce and sends it again.
    fn call(&mut self, world: &mut World, m: u16, attrs: &[Attr<'_>]) -> (Vec<TurnOut>, Vec<u8>) {
        for _ in 0..3 {
            let bytes = self.request(m, attrs);
            let outs = world.datagram(self.from, self.transport, &bytes);
            let answers = to_client(&outs, self.from);
            let answer = answers.last().expect("an answer").clone();
            let msg = Message::parse(&answer).unwrap();
            if msg.class == Class::Error && matches!(msg.error_code(), Some(401 | 438)) {
                let nonce = msg.nonce().expect("a nonce").to_owned();
                if self.nonce.as_deref() != Some(&nonce) {
                    self.nonce = Some(nonce);
                    continue;
                }
            }
            return (outs, answer);
        }
        panic!("no answer after three tries");
    }

    fn allocate(&mut self, world: &mut World) -> SocketAddr {
        let (outs, answer) = self.call(world, method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
        let m = Message::parse(&answer).unwrap();
        assert_eq!(m.class, Class::Success, "{:?}", m.error_code());
        assert!(m.check_integrity(&self.key()));
        let relayed = m
            .attrs
            .iter()
            .find_map(|a| match a {
                Attr::XorRelayedAddress(r) => Some(*r),
                _ => None,
            })
            .unwrap();
        let socket = outs
            .iter()
            .find_map(|o| match o {
                TurnOut::AllocateSocket { id, .. } => Some(*id),
                _ => None,
            })
            .unwrap();
        self.socket = Some(socket);
        self.relayed = Some(relayed);
        relayed
    }

    fn permit(&mut self, world: &mut World, peer: SocketAddr) -> Message<'static> {
        let (_, answer) = self.call(
            world,
            method::CREATE_PERMISSION,
            &[Attr::XorPeerAddress(peer)],
        );
        Message::parse(answer.leak()).unwrap()
    }

    fn bind(&mut self, world: &mut World, number: u16, peer: SocketAddr) -> Message<'static> {
        let (_, answer) = self.call(
            world,
            method::CHANNEL_BIND,
            &[Attr::ChannelNumber(number), Attr::XorPeerAddress(peer)],
        );
        Message::parse(answer.leak()).unwrap()
    }
}

#[test]
fn binding_answers_have_the_xor_mapped_address() {
    for from in ["198.51.100.20:61000", "[2001:db8:1::5]:61000"] {
        let from = addr(from);
        let mut w = Writer::new(method::BINDING, Class::Request, [3; 12]);
        let req = {
            w.add(&Attr::Software("test"));
            w.finish(None, true)
        };
        let answer = binding::answer(from, &req).unwrap();
        let m = Message::parse(&answer).unwrap();
        assert_eq!((m.method, m.class), (method::BINDING, Class::Success));
        assert_eq!(m.transaction, [3; 12]);
        assert_eq!(
            m.get(kind::XOR_MAPPED_ADDRESS),
            Some(&Attr::XorMappedAddress(from))
        );
        assert!(m.has_fingerprint());

        // The TURN server answers Binding requests too (Chrome sends one
        // before its Allocate on UDP).
        let mut world = World::new(RelayPolicy::default());
        let answers = to_client(&world.datagram(from, Transport::Udp, &req), from);
        assert_eq!(
            one(&answers).get(kind::XOR_MAPPED_ADDRESS),
            Some(&Attr::XorMappedAddress(from))
        );
    }
    // Not a request: no answer.
    let ind = Writer::new(method::BINDING, Class::Indication, [1; 12]).finish(None, false);
    assert!(binding::answer(addr("198.51.100.20:1"), &ind).is_none());
    // An unknown comprehension-required attribute: 420.
    let mut w = Writer::new(method::BINDING, Class::Request, [4; 12]);
    w.add(&Attr::Other {
        kind: 0x0024,
        value: &[1, 2, 3, 4],
    });
    let answer = binding::answer(addr("198.51.100.20:1"), &w.finish(None, false)).unwrap();
    let m = Message::parse(&answer).unwrap();
    assert_eq!(m.error_code(), Some(420));
    assert_eq!(
        m.get(kind::UNKNOWN_ATTRIBUTES),
        Some(&Attr::UnknownAttributes(vec![0x0024]))
    );
}

#[test]
fn binding_answers_have_a_limit_per_source() {
    let mut s = BindingServer::new(10, 20, 4);
    let req = Writer::new(method::BINDING, Class::Request, [1; 12]).finish(None, false);
    let count = |s: &mut BindingServer, now: u64, from: &str, n: usize| {
        (0..n)
            .filter(|_| s.answer(now, addr(from), &req).is_some())
            .count()
    };
    assert_eq!(count(&mut s, T0, "198.51.100.1:1000", 100), 20);
    // Another port of the same address shares the bucket.
    assert_eq!(count(&mut s, T0, "198.51.100.1:2000", 10), 0);
    // Another address has its own.
    assert_eq!(count(&mut s, T0, "198.51.100.2:1000", 100), 20);
    // One /64 of IPv6 is one source.
    assert_eq!(count(&mut s, T0, "[2001:db8:5:6::1]:1", 15), 15);
    assert_eq!(count(&mut s, T0, "[2001:db8:5:6::2]:1", 15), 5);
    // The bucket fills at 10 a second.
    assert_eq!(count(&mut s, T0 + 1000, "198.51.100.1:1000", 100), 10);
    // At most 4 sources are kept; a fifth busy one gets nothing while
    // the others are busy.
    assert_eq!(count(&mut s, T0 + 1000, "198.51.100.3:1", 30), 20);
    assert_eq!(count(&mut s, T0 + 1000, "198.51.100.4:1", 5), 0);
    // When they have calmed down, there is room again.
    assert_eq!(count(&mut s, T0 + 10_000, "198.51.100.4:1", 5), 5);
}

#[test]
fn demux_by_the_first_byte() {
    for b in 0..=255u8 {
        let want = match b {
            0..=3 => Kind::Stun,
            20..=63 => Kind::Dtls,
            64..=79 => Kind::ChannelData,
            _ => Kind::Other,
        };
        assert_eq!(demux(b), want, "{b}");
    }
    // What real packets start with.
    assert_eq!(demux(0x00), Kind::Stun); // a Binding request
    assert_eq!(demux(0x01), Kind::Stun); // a success response
    assert_eq!(demux(22), Kind::Dtls); // a DTLS handshake
    assert_eq!(demux(23), Kind::Dtls); // DTLS application data
    assert_eq!(demux(0x40), Kind::ChannelData); // channel 0x4000
    assert_eq!(demux(0x4F), Kind::ChannelData); // channel 0x4FFF
    assert_eq!(demux(0x80), Kind::Other); // RTP
    assert_eq!(demux(16), Kind::Other); // ZRTP
}

#[test]
fn a_message_with_a_bad_fingerprint_or_integrity_is_dropped() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.30:40000", Transport::Udp);
    // Get a nonce.
    let first = c.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
    let answers = to_client(&world.datagram(c.from, c.transport, &first), c.from);
    c.nonce = Some(one(&answers).nonce().unwrap().to_owned());

    // A good request with FINGERPRINT, then broken in three ways.
    let good = {
        let t = c.transaction();
        let mut w = Writer::new(method::ALLOCATE, Class::Request, t);
        let nonce = c.nonce.clone().unwrap();
        w.add(&Attr::RequestedTransport(UDP))
            .add(&Attr::Username(&c.creds.username))
            .add(&Attr::Realm(REALM))
            .add(&Attr::Nonce(&nonce));
        w.finish(Some(&c.key()), true)
    };
    let n = good.len();

    // A bad FINGERPRINT: the codec refuses it, and the server says nothing.
    let mut bad = good.clone();
    bad[n - 1] ^= 1;
    assert_eq!(Message::parse(&bad).unwrap_err(), codec::Error::Fingerprint);
    nothing(&world.datagram(c.from, c.transport, &bad), "");

    // A changed byte in the body: FINGERPRINT no longer fits.
    let mut bad = good.clone();
    bad[25] ^= 0x20;
    Message::parse(&bad).unwrap_err();
    nothing(&world.datagram(c.from, c.transport, &bad), "");

    // A bad MESSAGE-INTEGRITY with a good FINGERPRINT: no allocation,
    // only a 401 challenge.
    let mut bad = good[..n - 8].to_vec();
    bad[n - 9] ^= 1;
    let len = (bad.len() - codec::HEADER + 8) as u16;
    bad[2..4].copy_from_slice(&len.to_be_bytes());
    let f = codec::fingerprint(&bad);
    bad.extend_from_slice(&[0x80, 0x28, 0, 4]);
    bad.extend_from_slice(&f.to_be_bytes());
    let m = Message::parse(&bad).unwrap();
    assert!(!m.check_integrity(&c.key()));
    let outs = world.datagram(c.from, c.transport, &bad);
    assert!(
        !outs
            .iter()
            .any(|o| matches!(o, TurnOut::AllocateSocket { .. }))
    );
    let answers = to_client(&outs, c.from);
    assert_eq!(one(&answers).error_code(), Some(401));
    assert_eq!(world.server.allocation_count(), 0);

    // The good one works.
    let answers = to_client(&world.datagram(c.from, c.transport, &good), c.from);
    assert_eq!(one(&answers).class, Class::Success);
    assert_eq!(world.server.allocation_count(), 1);
}

#[test]
fn an_allocation_needs_good_rest_credentials_and_old_ones_are_refused() {
    let mut world = World::new(RelayPolicy::default());
    let expiry = T0 / 1000 + 300;
    let good = creds::mint(&SECRET, FAMILY, 1, expiry);
    let refused = |world: &mut World, from: &str, creds: Creds| {
        let mut c = Client::with_creds(from, Transport::Udp, creds);
        let (outs, answer) = c.call(world, method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
        assert!(
            !outs
                .iter()
                .any(|o| matches!(o, TurnOut::AllocateSocket { .. }))
        );
        let m = Message::parse(&answer).unwrap();
        assert_eq!(m.error_code(), Some(401));
        // A 401 has no MESSAGE-INTEGRITY: the client's key is not trusted.
        assert!(!m.has_integrity());
        assert_eq!(m.realm(), Some(REALM));
    };
    // A wrong password.
    refused(
        &mut world,
        "198.51.100.40:1",
        Creds {
            username: good.username.clone(),
            password: "AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        },
    );
    // Credentials of another secret.
    refused(
        &mut world,
        "198.51.100.40:2",
        creds::mint(&[8; 32], FAMILY, 1, expiry),
    );
    // A username not in the REST form, with the right HMAC.
    let username = "1900000000:s5browser".to_owned();
    let password = creds::password(&SECRET, &username);
    refused(&mut world, "198.51.100.40:3", Creds { username, password });
    // Old credentials: the expiry has passed.
    refused(
        &mut world,
        "198.51.100.40:4",
        creds::mint(&SECRET, FAMILY, 1, T0 / 1000 - 1),
    );
    // Exactly now is too late too.
    refused(
        &mut world,
        "198.51.100.40:5",
        creds::mint(&SECRET, FAMILY, 1, T0 / 1000),
    );
    assert_eq!(world.server.allocation_count(), 0);

    // Good ones work.
    let mut c = Client::with_creds("198.51.100.40:6", Transport::Udp, good.clone());
    c.allocate(&mut world);
    assert_eq!(world.server.allocation_count(), 1);

    // When they get old, Refresh is refused and the allocation ends at
    // its lifetime.
    world.advance(300_000);
    let (_, answer) = c.call(&mut world, method::REFRESH, &[Attr::Lifetime(600)]);
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(401));
    assert_eq!(world.server.allocation_count(), 1);
    world.advance(300_000);
    assert_eq!(world.server.allocation_count(), 0);

    // Another user's credentials on the same 5-tuple: 441.
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::with_creds("198.51.100.40:7", Transport::Udp, good);
    c.allocate(&mut world);
    c.creds = creds::mint(&SECRET, FAMILY, 2, expiry);
    let (_, answer) = c.call(&mut world, method::REFRESH, &[Attr::Lifetime(600)]);
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(441));
}

#[test]
fn a_stale_nonce_is_asked_again() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.50:40000", Transport::Udp);
    c.allocate(&mut world);
    let old = c.nonce.clone().unwrap();

    // In the next slot the nonce is still good.
    world.now += NONCE_SLOT_MS;
    let bytes = c.request(method::REFRESH, &[Attr::Lifetime(600)]);
    let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
    assert_eq!(one(&answers).class, Class::Success);

    // Two slots later it is stale: 438 with a new nonce and the realm.
    world.now += NONCE_SLOT_MS;
    let bytes = c.request(method::REFRESH, &[Attr::Lifetime(600)]);
    let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
    let m = one(&answers);
    assert_eq!(m.error_code(), Some(438));
    assert_eq!(m.realm(), Some(REALM));
    assert!(!m.has_integrity());
    let new = m.nonce().unwrap().to_owned();
    assert_ne!(new, old);

    // With the new nonce, the same request works.
    c.nonce = Some(new);
    let bytes = c.request(method::REFRESH, &[Attr::Lifetime(600)]);
    let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
    let m = one(&answers);
    assert_eq!(m.class, Class::Success);
    assert!(m.check_integrity(&c.key()));

    // A nonce made for another client address is stale here.
    let mut other = Client::new("198.51.100.50:40001", Transport::Udp);
    other.nonce.clone_from(&c.nonce);
    let bytes = other.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
    let answers = to_client(
        &world.datagram(other.from, other.transport, &bytes),
        other.from,
    );
    assert_eq!(one(&answers).error_code(), Some(438));
}

#[test]
fn an_allocation_over_tcp_relays_udp() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.60:52000", Transport::Tcp);
    let relayed = c.allocate(&mut world);
    let peer = addr("8.8.4.4:3478");
    assert_eq!(c.permit(&mut world, peer).class, Class::Success);

    // Client to peer: the relay sends UDP from the relayed address.
    let bytes = c.send_indication(peer, b"hello peer");
    let outs = world.datagram(c.from, Transport::Tcp, &bytes);
    assert_eq!(
        to_peers(&outs, c.from),
        vec![(relayed, peer, b"hello peer".to_vec())]
    );

    // Peer to client: a Data indication on the TCP connection.
    let outs = world.relayed(c.socket.unwrap(), peer, b"hello client");
    let [
        TurnOut::Transmit {
            from,
            to,
            transport,
            bytes,
        },
    ] = &*outs
    else {
        panic!("{outs:?}")
    };
    assert_eq!(
        (*from, *to, *transport),
        (server_addr(), c.from, Transport::Tcp)
    );
    let m = Message::parse(bytes).unwrap();
    assert_eq!((m.method, m.class), (method::DATA, Class::Indication));
    assert_eq!(m.peers(), vec![peer]);
    assert_eq!(m.data(), Some(&b"hello client"[..]));

    // Over TCP the client asks for a UDP relay only.
    let mut d = Client::new("198.51.100.60:52001", Transport::Tcp);
    let (_, answer) = d.call(&mut world, method::ALLOCATE, &[Attr::RequestedTransport(6)]);
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(442));

    // When the TCP connection closes, the allocation goes.
    world.server.closed(c.from, server_addr());
    let outs = world.drain();
    assert_eq!(
        outs,
        vec![TurnOut::FreeSocket {
            id: c.socket.unwrap()
        }]
    );
    assert_eq!(world.server.allocation_count(), 0);
}

#[test]
fn send_indications_and_data_indications_carry_data_both_ways() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.70:40000", Transport::Udp);
    let relayed = c.allocate(&mut world);
    let peer = addr("1.1.1.1:9000");
    let peer6 = addr("[2606:4700::1111]:9000");
    // Before a permission, nothing goes either way.
    let bytes = c.send_indication(peer, b"early");
    nothing(&world.datagram(c.from, c.transport, &bytes), "");
    nothing(&world.relayed(c.socket.unwrap(), peer, b"early"), "");

    assert_eq!(c.permit(&mut world, peer).class, Class::Success);
    for size in [0usize, 1, 3, 4, 5, 1200, 1500, 9000] {
        let data: Vec<u8> = (0..size).map(|i| (i * 7) as u8).collect();
        let bytes = c.send_indication(peer, &data);
        let outs = world.datagram(c.from, c.transport, &bytes);
        assert_eq!(to_peers(&outs, c.from), vec![(relayed, peer, data.clone())]);

        let outs = world.relayed(c.socket.unwrap(), peer, &data);
        let answers = to_client(&outs, c.from);
        let m = one(&answers);
        assert_eq!((m.method, m.class), (method::DATA, Class::Indication));
        assert_eq!(m.peers(), vec![peer]);
        assert_eq!(m.data(), Some(data.as_slice()));
    }
    // A permission is for the IP address: any port of the peer works.
    let other_port = addr("1.1.1.1:9001");
    let bytes = c.send_indication(other_port, b"x");
    assert_eq!(
        to_peers(&world.datagram(c.from, c.transport, &bytes), c.from).len(),
        1
    );
    // An IPv6 peer on an IPv4 allocation: 443, and Send goes nowhere.
    let (_, answer) = c.call(
        &mut world,
        method::CREATE_PERMISSION,
        &[Attr::XorPeerAddress(peer6)],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(443));
    let bytes = c.send_indication(peer6, b"x");
    nothing(&world.datagram(c.from, c.transport, &bytes), "");

    // A dual allocation (ADDITIONAL-ADDRESS-FAMILY) relays both.
    let mut d = Client::new("198.51.100.70:40001", Transport::Udp);
    let (outs, answer) = d.call(
        &mut world,
        method::ALLOCATE,
        &[
            Attr::RequestedTransport(UDP),
            Attr::AdditionalAddressFamily(Family::V6),
        ],
    );
    let m = Message::parse(&answer).unwrap();
    assert_eq!(m.class, Class::Success);
    let relays: Vec<SocketAddr> = m
        .attrs
        .iter()
        .filter_map(|a| match a {
            Attr::XorRelayedAddress(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert_eq!(relays.len(), 2);
    assert!(relays[0].is_ipv4() && relays[1].is_ipv6());
    assert_eq!(
        outs.iter()
            .filter(|o| matches!(o, TurnOut::AllocateSocket { .. }))
            .count(),
        2
    );
    let (_, answer) = d.call(
        &mut world,
        method::CREATE_PERMISSION,
        &[Attr::XorPeerAddress(peer), Attr::XorPeerAddress(peer6)],
    );
    assert_eq!(Message::parse(&answer).unwrap().class, Class::Success);
    let bytes = d.send_indication(peer6, b"six");
    let outs = world.datagram(d.from, d.transport, &bytes);
    assert_eq!(
        to_peers(&outs, d.from),
        vec![(relays[1], peer6, b"six".to_vec())]
    );
    let bytes = d.send_indication(peer, b"four");
    let outs = world.datagram(d.from, d.transport, &bytes);
    assert_eq!(
        to_peers(&outs, d.from),
        vec![(relays[0], peer, b"four".to_vec())]
    );
}

#[test]
fn a_bound_channel_carries_channel_data_both_ways() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.80:40000", Transport::Udp);
    let relayed = c.allocate(&mut world);
    let peer = addr("9.9.9.9:7000");
    let other = addr("9.9.9.10:7000");
    // No permission yet: ChannelBind makes one.
    assert_eq!(c.bind(&mut world, 0x4000, peer).class, Class::Success);
    for size in [0usize, 1, 2, 3, 4, 63, 1200] {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let cd = ChannelData {
            number: 0x4000,
            data: &data,
        };
        // UDP: no padding needed, but padding is taken too.
        for pad in [false, true] {
            let outs = world.datagram(c.from, c.transport, &cd.to_bytes(pad));
            assert_eq!(to_peers(&outs, c.from), vec![(relayed, peer, data.clone())]);
        }
        let outs = world.relayed(c.socket.unwrap(), peer, &data);
        let answers = to_client(&outs, c.from);
        assert_eq!(answers, vec![cd.to_bytes(false)], "unpadded on UDP");
    }
    // The rules of ChannelBind.
    let code = |m: Message<'_>| m.error_code();
    // The same channel to another peer: 400.
    assert_eq!(code(c.bind(&mut world, 0x4000, other)), Some(400));
    // The same peer on another channel: 400.
    assert_eq!(code(c.bind(&mut world, 0x4001, peer)), Some(400));
    // Numbers outside 0x4000 to 0x4FFF: 400.
    assert_eq!(code(c.bind(&mut world, 0x3FFF, other)), Some(400));
    assert_eq!(code(c.bind(&mut world, 0x5000, other)), Some(400));
    // Binding the same pair again refreshes it.
    assert_eq!(c.bind(&mut world, 0x4000, peer).class, Class::Success);
    // Another channel to another peer is fine.
    assert_eq!(c.bind(&mut world, 0x4FFF, other).class, Class::Success);
    // An unbound channel carries nothing.
    let cd = ChannelData {
        number: 0x4002,
        data: b"x",
    };
    nothing(
        &world.datagram(c.from, c.transport, &cd.to_bytes(false)),
        "",
    );
}

#[test]
fn channel_data_over_tcp_is_padded_and_framed() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.90:40000", Transport::Tcp);
    let relayed = c.allocate(&mut world);
    let peer = addr("9.9.9.9:7000");
    assert_eq!(c.bind(&mut world, 0x4123, peer).class, Class::Success);
    let mut framer = Framer::default();
    let mut stream = Vec::new();
    for size in 0..=9usize {
        let data: Vec<u8> = (0..size).map(|i| 0x10 + i as u8).collect();
        let outs = world.relayed(c.socket.unwrap(), peer, &data);
        let answers = to_client(&outs, c.from);
        assert_eq!(answers.len(), 1);
        let bytes = &answers[0];
        assert_eq!(bytes.len(), (4 + size).div_ceil(4) * 4, "padded to 4");
        assert_eq!(&bytes[..2], &[0x41, 0x23]);
        assert_eq!(usize::from(u16::from_be_bytes([bytes[2], bytes[3]])), size);
        stream.extend_from_slice(bytes);
        // The framer gives the message without its padding.
        framer.push(bytes).unwrap();
        let got = framer.next_message().unwrap().unwrap();
        assert_eq!(got.len(), 4 + size);
        assert_eq!(ChannelData::parse(&got).unwrap().data, data.as_slice());
        assert!(framer.next_message().is_none());
    }
    // The client side: padded ChannelData and STUN in one stream, cut by
    // the framer, go to the peer.
    let mut up = Vec::new();
    let mut want = Vec::new();
    for size in [1usize, 2, 3, 4, 5] {
        let data = vec![size as u8; size];
        up.extend_from_slice(
            &ChannelData {
                number: 0x4123,
                data: &data,
            }
            .to_bytes(true),
        );
        up.extend_from_slice(&c.send_indication(peer, &data));
        want.push((relayed, peer, data.clone()));
        want.push((relayed, peer, data));
    }
    let mut framer = Framer::default();
    framer.push(&up).unwrap();
    let mut got = Vec::new();
    while let Some(frame) = framer.next_message() {
        let outs = world.datagram(c.from, Transport::Tcp, &frame.unwrap());
        got.extend(to_peers(&outs, c.from));
    }
    assert_eq!(got, want);
}

#[test]
fn tcp_framing_survives_any_split_of_the_stream() {
    // A stream like a browser's: STUN messages and padded ChannelData.
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut c = Client::new("198.51.100.91:1", Transport::Tcp);
    c.nonce = Some("n".to_owned());
    frames.push(c.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]));
    for size in [0usize, 1, 2, 3, 4, 5, 6, 7, 64, 333] {
        let data: Vec<u8> = (0..size).map(|i| (i ^ size) as u8).collect();
        frames.push(
            ChannelData {
                number: 0x4000 + size as u16,
                data: &data,
            }
            .to_bytes(false),
        );
        frames.push(c.send_indication(addr("1.2.3.4:5"), &data));
    }
    let mut stream = Vec::new();
    for f in &frames {
        stream.extend_from_slice(f);
        if f[0] & 0xC0 == 0x40 {
            stream.resize(stream.len().div_ceil(4) * 4, 0);
        }
    }
    let run = |cuts: &[usize]| {
        let mut framer = Framer::default();
        let mut got = Vec::new();
        let mut at = 0;
        for &cut in cuts.iter().chain([stream.len()].iter()) {
            framer.push(&stream[at..cut]).unwrap();
            at = cut;
            while let Some(f) = framer.next_message() {
                got.push(f.unwrap());
            }
        }
        assert_eq!(got, frames, "cuts {cuts:?}");
    };
    // Every one split point.
    for cut in 0..=stream.len() {
        run(&[cut]);
    }
    // Every pair of split points in the first 120 bytes.
    for a in 0..120 {
        for b in a..120 {
            run(&[a, b]);
        }
    }
    // One byte at a time.
    let all: Vec<usize> = (1..stream.len()).collect();
    run(&all);

    // A byte that is not STUN or ChannelData breaks the stream for good.
    let mut framer = Framer::default();
    framer.push(&[0x16, 0xfe, 0xfd, 0, 0]).unwrap();
    assert_eq!(framer.next_message(), Some(Err(FrameError::NotTurn)));
    assert_eq!(framer.push(&frames[0]), Err(FrameError::NotTurn));
    // A STUN length that is not a multiple of 4 too.
    let mut framer = Framer::default();
    framer.push(&[0, 1, 0, 3, 0x21, 0x12]).unwrap();
    assert_eq!(framer.next_message(), Some(Err(FrameError::NotTurn)));
    // More bytes than the cap.
    let mut framer = Framer::new(0);
    assert_eq!(framer.cap(), codec::MAX_MESSAGE);
    framer.push(&vec![0x40; codec::MAX_MESSAGE]).unwrap();
    assert_eq!(framer.push(&[0]), Err(FrameError::TooMuch));
}

const SPECIAL: &[&str] = &[
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.1.1",
    "100.64.0.1",
    "100.127.255.254",
    "0.0.0.0",
    "0.1.2.3",
    "224.0.0.1",
    "239.255.255.250",
    "255.255.255.255",
    "240.0.0.1",
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.1",
    "198.18.0.1",
    "192.0.0.8",
    "::",
    "::1",
    "fe80::1",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "64:ff9b::808:808",
    "64:ff9b:1::1",
    "2001:db8::1",
    "3fff::1",
    "100::1",
    "2002:808:808::1",
    "2001::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:192.168.0.1",
    "::ffff:169.254.0.1",
    "::ffff:100.64.0.1",
    "::127.0.0.1",
];

const PUBLIC: &[&str] = &[
    "8.8.8.8",
    "1.1.1.1",
    "100.63.255.255",
    "100.128.0.0",
    "172.15.255.255",
    "172.32.0.0",
    "2606:4700::1111",
    "2a00:1450::1",
    "::ffff:8.8.8.8",
];

#[test]
fn the_relay_never_sends_to_loopback_private_link_local_cgnat_ula_or_nat64() {
    let policy = RelayPolicy::default();
    for ip in SPECIAL {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(policy::special_use(ip), "{ip} is special");
        assert!(!policy.may_send_to(SocketAddr::new(ip, 1)), "{ip}");
    }
    for ip in PUBLIC {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(!policy::special_use(ip), "{ip} is public");
        assert!(policy.may_send_to(SocketAddr::new(ip, 1)), "{ip}");
    }

    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.100:40000", Transport::Udp);
    c.call(
        &mut world,
        method::ALLOCATE,
        &[
            Attr::RequestedTransport(UDP),
            Attr::AdditionalAddressFamily(Family::V6),
        ],
    );
    let socket = world.relays.keys().next().copied().unwrap();
    for ip in SPECIAL {
        let ip: IpAddr = ip.parse().unwrap();
        let peer = SocketAddr::new(ip, 3478);
        assert_eq!(c.permit(&mut world, peer).error_code(), Some(403), "{ip}");
        assert_eq!(
            c.bind(&mut world, 0x4000, peer).error_code(),
            Some(403),
            "{ip}"
        );
        let bytes = c.send_indication(peer, b"x");
        nothing(
            &world.datagram(c.from, c.transport, &bytes),
            &ip.to_string(),
        );
        nothing(&world.relayed(socket, peer, b"x"), &ip.to_string());
    }
    // The IPv4-mapped form of a public address is not a way around the
    // rules either: 443.
    assert_eq!(
        c.permit(&mut world, addr("[::ffff:8.8.8.8]:1"))
            .error_code(),
        Some(443)
    );
    // One special peer in a list of good ones: nothing is installed.
    let (_, answer) = c.call(
        &mut world,
        method::CREATE_PERMISSION,
        &[
            Attr::XorPeerAddress(addr("8.8.8.8:1")),
            Attr::XorPeerAddress(addr("10.0.0.1:1")),
        ],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(403));
    let bytes = c.send_indication(addr("8.8.8.8:1"), b"x");
    nothing(&world.datagram(c.from, c.transport, &bytes), "");
}

#[test]
fn the_relay_never_sends_to_the_nodes_own_addresses() {
    let own: Vec<IpAddr> = vec![
        "93.184.216.34".parse().unwrap(),
        "2a01:4f8::1".parse().unwrap(),
    ];
    let policy = RelayPolicy {
        own: own.clone(),
        ..RelayPolicy::default()
    };
    for ip in &own {
        assert!(!policy.may_send_to(SocketAddr::new(*ip, 1)));
    }
    assert!(!policy.may_send_to(addr("[::ffff:93.184.216.34]:1")));
    assert!(policy.may_send_to(addr("93.184.216.35:1")));

    let mut world = World::new(policy);
    let mut c = Client::new("198.51.100.110:40000", Transport::Udp);
    c.allocate(&mut world);
    for peer in ["93.184.216.34:3478", "93.184.216.34:50001"] {
        let peer = addr(peer);
        assert_eq!(c.permit(&mut world, peer).error_code(), Some(403));
        assert_eq!(c.bind(&mut world, 0x4000, peer).error_code(), Some(403));
        let bytes = c.send_indication(peer, b"loop");
        nothing(&world.datagram(c.from, c.transport, &bytes), "");
    }
    let ok = addr("93.184.216.35:3478");
    assert_eq!(c.permit(&mut world, ok).class, Class::Success);

    // A home relay can let private peers in, with its own refuse.
    let home = RelayPolicy {
        refuse: policy::only_unroutable,
        ..RelayPolicy::default()
    };
    assert!(home.may_send_to(addr("192.168.1.20:1")));
    assert!(!home.may_send_to(addr("0.0.0.0:1")));

    // The node's own WebRTC port may be opened, and only that port: a
    // browser can then reach the node that is its relay.
    let open = RelayPolicy {
        own: own.clone(),
        own_ports: vec![50_001],
        ..RelayPolicy::default()
    };
    let mut world = World::new(open);
    let mut c = Client::new("198.51.100.111:40000", Transport::Udp);
    let relayed = c.allocate(&mut world);
    let webrtc = addr("93.184.216.34:50001");
    let ssh = addr("93.184.216.34:22");
    assert_eq!(c.permit(&mut world, ssh).error_code(), Some(403));
    assert_eq!(c.permit(&mut world, webrtc).class, Class::Success);
    let bytes = c.send_indication(webrtc, b"to the node");
    let outs = world.datagram(c.from, c.transport, &bytes);
    assert_eq!(
        to_peers(&outs, c.from),
        vec![(relayed, webrtc, b"to the node".to_vec())]
    );
    // The permission is for the address, but other ports stay closed, both
    // ways.
    let bytes = c.send_indication(ssh, b"no");
    nothing(
        &world.datagram(c.from, c.transport, &bytes),
        "send to another port",
    );
    nothing(
        &world.relayed(c.socket.unwrap(), ssh, b"no"),
        "from another port",
    );
    assert_eq!(
        to_client(&world.relayed(c.socket.unwrap(), webrtc, b"ok"), c.from).len(),
        1
    );
}

#[test]
fn the_relay_never_sends_to_addresses_of_the_node_it_has_seen() {
    // The node has public addresses, and the policy's `own` is empty: the
    // server learns them from what clients send to and from its relays.
    let mut world = World::new(RelayPolicy::default());
    world.to = addr("93.184.216.34:3478");
    world.relay_v4 = "93.184.216.40".parse().unwrap();
    world.relay_v6 = "2a01:4f8:1:2::40".parse().unwrap();
    let all = |c: &mut Client, world: &mut World, peer: SocketAddr, what: &str| {
        assert_eq!(c.permit(world, peer).error_code(), Some(403), "{what}");
        assert_eq!(
            c.bind(world, 0x4000, peer).error_code(),
            Some(403),
            "{what}"
        );
        let bytes = c.send_indication(peer, b"in");
        nothing(&world.datagram(c.from, c.transport, &bytes), what);
        nothing(&world.relayed(c.socket.unwrap(), peer, b"out"), what);
    };
    let mut a = Client::new("198.51.100.140:40000", Transport::Udp);
    let mut b = Client::new("198.51.100.141:40000", Transport::Udp);
    let a_relay = a.allocate(&mut world);
    let (_, answer) = b.call(
        &mut world,
        method::ALLOCATE,
        &[
            Attr::RequestedTransport(UDP),
            Attr::AdditionalAddressFamily(Family::V6),
        ],
    );
    let m = Message::parse(&answer).unwrap();
    let b_relays: Vec<SocketAddr> = m
        .attrs
        .iter()
        .filter_map(|x| match x {
            Attr::XorRelayedAddress(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert_eq!(b_relays.len(), 2);
    // The TURN listener itself (TURN inside TURN), another UDP service on
    // the same address, and its IPv4-mapped form.
    let listener = world.to;
    all(&mut a, &mut world, listener, "the listener");
    all(&mut a, &mut world, addr("93.184.216.34:53"), "another port");
    all(
        &mut a,
        &mut world,
        addr("[::ffff:93.184.216.34]:3478"),
        "IPv4-mapped",
    );
    // Another port on a relay IP, and another host in the node's IPv6 /64.
    all(&mut a, &mut world, addr("93.184.216.40:22"), "a relay IP");
    b.socket = world
        .relays
        .iter()
        .find_map(|(id, r)| (*r == b_relays[1]).then_some(*id));
    all(&mut b, &mut world, addr("[2a01:4f8:1:2::99]:1"), "the /64");
    // Other public addresses are good.
    assert_eq!(
        a.permit(&mut world, addr("93.184.216.35:3478")).class,
        Class::Success
    );
    // Another allocation's relay address that is open now (the exact
    // address and port) is good: what goes there reaches only that
    // allocation, which checks its own permissions. So two clients of one
    // server, both on relays, reach each other.
    let b_v4 = world
        .relays
        .iter()
        .find_map(|(id, r)| (*r == b_relays[0]).then_some(*id))
        .unwrap();
    assert_eq!(a.permit(&mut world, b_relays[0]).class, Class::Success);
    let bytes = a.send_indication(b_relays[0], b"to b");
    let sent = to_peers(&world.datagram(a.from, a.transport, &bytes), a.from);
    assert_eq!(sent, vec![(a_relay, b_relays[0], b"to b".to_vec())]);
    nothing(
        &world.relayed(b_v4, a_relay, b"to b"),
        "b has no permission for a's relay",
    );
    assert_eq!(b.permit(&mut world, a_relay).class, Class::Success);
    assert_eq!(
        to_client(&world.relayed(b_v4, a_relay, b"to b"), b.from).len(),
        1
    );
    // The node's addresses stay refused after the relay is freed.
    let (_, answer) = b.call(&mut world, method::REFRESH, &[Attr::Lifetime(0)]);
    assert_eq!(Message::parse(&answer).unwrap().class, Class::Success);
    all(&mut a, &mut world, b_relays[0], "a freed relay");

    // `own_ports` opens a port on the node (a WebRTC socket on the same
    // port as TURN), and other ports stay closed. A relay address that is
    // open now is good, as above. And what comes from a relay of this
    // server to the listener is dropped: no TURN inside TURN, even when
    // the port is open.
    let mut world = World::new(RelayPolicy {
        own_ports: vec![3478, 50_002],
        ..RelayPolicy::default()
    });
    world.to = addr("93.184.216.34:3478");
    world.relay_v4 = "93.184.216.34".parse().unwrap();
    let mut a = Client::new("198.51.100.142:40000", Transport::Udp);
    let mut b = Client::new("198.51.100.143:40000", Transport::Udp);
    let a_relay = a.allocate(&mut world);
    let b_relay = b.allocate(&mut world);
    assert_eq!(b_relay, addr("93.184.216.34:50002"));
    let listener = world.to;
    assert_eq!(a.permit(&mut world, listener).class, Class::Success);
    assert_eq!(
        a.permit(&mut world, addr("93.184.216.34:50003"))
            .error_code(),
        Some(403)
    );
    assert_eq!(a.permit(&mut world, b_relay).class, Class::Success);
    let bytes = a.send_indication(b_relay, b"x");
    assert_eq!(
        to_peers(&world.datagram(a.from, a.transport, &bytes), a.from),
        vec![(a_relay, b_relay, b"x".to_vec())]
    );
    let mut nested = Client::new("93.184.216.34:50001", Transport::Udp);
    assert_eq!(nested.from, a_relay);
    let bytes = nested.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
    nothing(
        &world.datagram(nested.from, Transport::Udp, &bytes),
        "an Allocate from our own relay",
    );
    let bind = Writer::new(method::BINDING, Class::Request, [3; 12]).finish(None, false);
    nothing(
        &world.datagram(nested.from, Transport::Udp, &bind),
        "a Binding from our own relay",
    );
    assert_eq!(world.server.allocation_count(), 2);
}

#[test]
fn many_tcp_clients_behind_one_address_all_get_their_challenge() {
    // An office, a hotel or a school: many browsers share one public IPv4
    // and come at the same time on TCP. A TCP client does not send again,
    // so every one must get its 401 at once.
    let mut world = World::new(RelayPolicy::default());
    for port in 1..=40 {
        let from = format!("198.51.100.150:{port}");
        let mut c = Client::new(&from, Transport::Tcp);
        let bytes = c.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
        let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
        let m = one(&answers);
        assert_eq!(m.error_code(), Some(401), "{from}");
        // An unknown request gets its 400, and a Binding its answer.
        let bytes = Writer::new(0x000f, Class::Request, [port as u8; 12]).finish(None, false);
        let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
        assert_eq!(one(&answers).error_code(), Some(400), "{from}");
        let bytes =
            Writer::new(method::BINDING, Class::Request, [port as u8; 12]).finish(None, false);
        let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
        assert_eq!(one(&answers).class, Class::Success, "{from}");
        // And then the allocation works (up to the quota for one client
        // address).
        if port <= 4 {
            c.allocate(&mut world);
        }
    }
    assert_eq!(world.server.allocation_count(), 4);
    // When the nonces get old, every one gets its 438.
    let old = to_client(
        &world.datagram(
            addr("198.51.100.150:41"),
            Transport::Tcp,
            &Client::new("198.51.100.150:41", Transport::Tcp)
                .request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]),
        ),
        addr("198.51.100.150:41"),
    );
    let old = one(&old).nonce().unwrap().to_owned();
    world.now += 3 * NONCE_SLOT_MS;
    for port in 41..=80 {
        let mut c = Client::new(&format!("198.51.100.150:{port}"), Transport::Tcp);
        c.nonce = Some(old.clone());
        let bytes = c.request(method::REFRESH, &[Attr::Lifetime(600)]);
        let answers = to_client(&world.datagram(c.from, c.transport, &bytes), c.from);
        assert_eq!(one(&answers).error_code(), Some(438), "{port}");
    }

    // On UDP the source address can be false, so there the limit stays:
    // 20 at once from one address, then nothing.
    let mut world = World::new(RelayPolicy::default());
    let answered = (1..=40)
        .filter(|port| {
            let mut c = Client::new(&format!("198.51.100.151:{port}"), Transport::Udp);
            let bytes = c.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
            !to_client(&world.datagram(c.from, c.transport, &bytes), c.from).is_empty()
        })
        .count();
    assert_eq!(answered, 20);
}

#[test]
fn data_from_a_peer_without_permission_is_dropped() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.120:40000", Transport::Udp);
    c.allocate(&mut world);
    let socket = c.socket.unwrap();
    let peer = addr("8.8.8.8:5000");
    nothing(&world.relayed(socket, peer, b"no permission"), "");
    assert_eq!(
        c.permit(&mut world, addr("8.8.4.4:5000")).class,
        Class::Success
    );
    // A permission for another address does not help.
    nothing(&world.relayed(socket, peer, b"other"), "");
    assert_eq!(
        to_client(&world.relayed(socket, addr("8.8.4.4:1"), b"ok"), c.from).len(),
        1
    );
    // A socket the server does not know.
    nothing(&world.relayed(SocketId(999), peer, b"who"), "");
}

#[test]
fn permissions_and_channels_expire() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.130:40000", Transport::Udp);
    c.call(
        &mut world,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP), Attr::Lifetime(3600)],
    );
    let socket = world.relays.keys().next().copied().unwrap();
    let peer = addr("8.8.8.8:5000");
    let cd = |data: &'static [u8]| {
        ChannelData {
            number: 0x4000,
            data,
        }
        .to_bytes(false)
    };
    let start = world.now;
    assert_eq!(c.bind(&mut world, 0x4000, peer).class, Class::Success);

    // Just before the permission ends, data goes both ways.
    world.advance(PERMISSION_MS - 1);
    assert_eq!(
        to_peers(&world.datagram(c.from, c.transport, &cd(b"a")), c.from).len(),
        1
    );
    assert_eq!(world.relayed(socket, peer, b"a").len(), 1);
    // When it ends, nothing goes, though the channel is still bound.
    world.advance(1);
    nothing(&world.datagram(c.from, c.transport, &cd(b"b")), "");
    nothing(&world.relayed(socket, peer, b"b"), "");
    // A new permission brings the channel back.
    world.advance(1000);
    assert_eq!(c.permit(&mut world, peer).class, Class::Success);
    assert_eq!(
        to_peers(&world.datagram(c.from, c.transport, &cd(b"c")), c.from).len(),
        1
    );

    // When the channel ends (600 s), ChannelData goes nowhere, and data
    // from the peer comes as a Data indication (the permission is newer).
    world.advance(start + CHANNEL_MS - world.now);
    nothing(&world.datagram(c.from, c.transport, &cd(b"d")), "");
    let answers = to_client(&world.relayed(socket, peer, b"d"), c.from);
    assert_eq!(one(&answers).method, method::DATA);
    // For 300 s more, the number and the peer stay kept: not to another
    // peer, but the same pair may bind again.
    assert_eq!(
        c.bind(&mut world, 0x4000, addr("8.8.4.4:1")).error_code(),
        Some(400)
    );
    assert_eq!(c.bind(&mut world, 0x4001, peer).error_code(), Some(400));
    assert_eq!(c.bind(&mut world, 0x4000, peer).class, Class::Success);
    assert_eq!(
        to_peers(&world.datagram(c.from, c.transport, &cd(b"e")), c.from).len(),
        1
    );
    // After the channel ends and its 300 s pass, the number is free.
    world.advance(CHANNEL_MS + 300_000);
    assert_eq!(
        c.bind(&mut world, 0x4000, addr("8.8.4.4:1")).class,
        Class::Success
    );
    // poll_timeout says when the next thing ends.
    assert!(world.server.poll_timeout().unwrap() > world.now);
}

#[test]
fn allocations_expire_without_refresh_and_refresh_zero_frees() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.140:40000", Transport::Udp);
    c.allocate(&mut world);
    let socket = c.socket.unwrap();
    assert_eq!(world.server.poll_timeout(), Some(world.now + 600_000));
    nothing(&world.advance(599_999), "");
    assert_eq!(world.advance(1), vec![TurnOut::FreeSocket { id: socket }]);
    assert_eq!(world.server.allocation_count(), 0);
    let (_, answer) = c.call(&mut world, method::REFRESH, &[Attr::Lifetime(600)]);
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(437));

    // Lifetimes: at least 600 s and at most 3600 s.
    let mut d = Client::new("198.51.100.140:40001", Transport::Udp);
    d.allocate(&mut world);
    for (ask, got) in [(1, 600), (900, 900), (100_000, 3600)] {
        let (_, answer) = d.call(&mut world, method::REFRESH, &[Attr::Lifetime(ask)]);
        assert_eq!(Message::parse(&answer).unwrap().lifetime(), Some(got));
    }
    // A Refresh keeps it: 3600 s from the last Refresh.
    nothing(&world.advance(3_599_000), "");
    // Refresh with 0 frees it at once.
    let (outs, answer) = d.call(&mut world, method::REFRESH, &[Attr::Lifetime(0)]);
    let m = Message::parse(&answer).unwrap();
    assert_eq!((m.class, m.lifetime()), (Class::Success, Some(0)));
    assert!(outs.contains(&TurnOut::FreeSocket {
        id: d.socket.unwrap()
    }));
    assert_eq!(world.server.allocation_count(), 0);

    // A second Allocate on the same 5-tuple: 437. A retransmitted one: the
    // same answer again.
    let mut e = Client::new("198.51.100.140:40002", Transport::Udp);
    e.allocate(&mut world);
    let (_, answer) = e.call(
        &mut world,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP)],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(437));
    let mut f = Client::new("198.51.100.140:40003", Transport::Udp);
    let challenge = f.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
    let answers = to_client(&world.datagram(f.from, f.transport, &challenge), f.from);
    f.nonce = Some(one(&answers).nonce().unwrap().to_owned());
    let request = f.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]);
    let first = to_client(&world.datagram(f.from, f.transport, &request), f.from);
    let second = to_client(&world.datagram(f.from, f.transport, &request), f.from);
    assert_eq!(first.len(), 1);
    assert_eq!(first, second);
    assert_eq!(Message::parse(&first[0]).unwrap().class, Class::Success);

    // When the caller cannot open a relay socket: 508, and nothing is kept.
    let mut world3 = World::new(RelayPolicy::default());
    world3.fail_sockets = true;
    let mut g = Client::new("198.51.100.140:40004", Transport::Udp);
    let (_, answer) = g.call(
        &mut world3,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP)],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(508));
    assert_eq!(world3.server.allocation_count(), 0);
}

#[test]
fn a_family_over_its_quota_is_slowed_then_refused() {
    let policy = RelayPolicy {
        allocations_per_family: 2,
        bytes_per_second: 100_000,
        allocations_per_client: 3,
        allocations: 5,
        ..RelayPolicy::default()
    };
    let mut world = World::new(policy);
    let mut a = Client::new("198.51.100.150:1", Transport::Udp);
    let mut b = Client::new("198.51.100.151:1", Transport::Udp);
    a.allocate(&mut world);
    b.allocate(&mut world);
    let peer = addr("8.8.8.8:5000");
    assert_eq!(a.permit(&mut world, peer).class, Class::Success);
    assert_eq!(b.permit(&mut world, peer).class, Class::Success);

    // Slowed: 1.2 MB in 6 s from two allocations of one family, both
    // ways; the family gets its 100 kB/s and a one-second burst.
    let data = vec![0u8; 1000];
    let mut sent = 0usize;
    for step in 0..1200 {
        world.advance(5);
        let c = if step % 2 == 0 { &mut a } else { &mut b };
        if step % 3 == 0 {
            sent += world.relayed(c.socket.unwrap(), peer, &data).len() * 1000;
        } else {
            let bytes = c.send_indication(peer, &data);
            sent += to_peers(&world.datagram(c.from, c.transport, &bytes), c.from).len() * 1000;
        }
    }
    assert!(sent >= 6 * 100_000 + 100_000 - 2000, "{sent}");
    assert!(sent <= 6 * 100_000 + 100_000, "{sent}");
    // Another family is not slowed by it.
    let mut other = Client::with_creds(
        "198.51.100.152:1",
        Transport::Udp,
        creds::mint(&SECRET, 0x1111_1111, 1, T0 / 1000 + 86_400),
    );
    other.allocate(&mut world);
    assert_eq!(other.permit(&mut world, peer).class, Class::Success);
    let bytes = other.send_indication(peer, &data);
    assert_eq!(
        to_peers(
            &world.datagram(other.from, other.transport, &bytes),
            other.from
        )
        .len(),
        1
    );

    // Refused: a third allocation of the family gets 486.
    let mut third = Client::new("198.51.100.153:1", Transport::Udp);
    let (outs, answer) = third.call(
        &mut world,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP)],
    );
    let m = Message::parse(&answer).unwrap();
    assert_eq!(m.error_code(), Some(486));
    assert!(
        m.check_integrity(&third.key()),
        "an error after good credentials is signed"
    );
    assert!(
        !outs
            .iter()
            .any(|o| matches!(o, TurnOut::AllocateSocket { .. }))
    );
    // When one is freed, there is room again.
    let (_, answer) = a.call(&mut world, method::REFRESH, &[Attr::Lifetime(0)]);
    assert_eq!(Message::parse(&answer).unwrap().class, Class::Success);
    third.allocate(&mut world);

    // The limits per client address and in all.
    let mk = |from: &str, family: u32| {
        Client::with_creds(
            from,
            Transport::Udp,
            creds::mint(&SECRET, family, 1, T0 / 1000 + 86_400),
        )
    };
    // 3 allocations now (b, other, third); 5 in all may be.
    mk("198.51.100.160:1", 0x22).allocate(&mut world);
    mk("198.51.100.161:1", 0x33).allocate(&mut world);
    let mut y = mk("198.51.100.162:1", 0x44);
    let (_, answer) = y.call(
        &mut world,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP)],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(486));

    let mut world = World::new(RelayPolicy {
        allocations_per_client: 1,
        ..RelayPolicy::default()
    });
    mk("198.51.100.170:1", 0x44).allocate(&mut world);
    let mut z = mk("198.51.100.170:2", 0x55);
    let (_, answer) = z.call(
        &mut world,
        method::ALLOCATE,
        &[Attr::RequestedTransport(UDP)],
    );
    assert_eq!(Message::parse(&answer).unwrap().error_code(), Some(486));
}

/// One run of random work, with a log of every output.
fn random_run(seed: u64) -> Vec<String> {
    let mut world = World::seeded(RelayPolicy::default(), seed);
    let mut ops = Rng(seed ^ 0xDEAD_BEEF);
    let mut log = Vec::new();
    let mut clients: Vec<Client> = (0..4)
        .map(|i| {
            let t = if i % 2 == 0 {
                Transport::Udp
            } else {
                Transport::Tcp
            };
            Client::new(&format!("198.51.100.{}:{}", 200 + i, 40_000 + i), t)
        })
        .collect();
    let peers = [addr("8.8.8.8:1"), addr("1.1.1.1:2"), addr("10.0.0.1:3")];
    for _ in 0..400 {
        let i = ops.below(clients.len() as u64) as usize;
        let peer = peers[ops.below(3) as usize];
        let size = ops.below(300) as usize;
        let mut data = vec![0u8; size];
        ops.fill(&mut data);
        let c = &mut clients[i];
        let outs = match ops.below(8) {
            0 => {
                if c.socket.is_none() {
                    c.allocate(&mut world);
                }
                Vec::new()
            }
            1 => {
                c.call(
                    &mut world,
                    method::CREATE_PERMISSION,
                    &[Attr::XorPeerAddress(peer)],
                )
                .0
            }
            2 => {
                let n = 0x4000 + ops.below(3) as u16;
                c.call(
                    &mut world,
                    method::CHANNEL_BIND,
                    &[Attr::ChannelNumber(n), Attr::XorPeerAddress(peer)],
                )
                .0
            }
            3 => {
                let bytes = c.send_indication(peer, &data);
                world.datagram(c.from, c.transport, &bytes)
            }
            4 => {
                let cd = ChannelData {
                    number: 0x4000 + ops.below(3) as u16,
                    data: &data,
                };
                world.datagram(
                    c.from,
                    c.transport,
                    &cd.to_bytes(c.transport == Transport::Tcp),
                )
            }
            5 => match c.socket {
                Some(s) => world.relayed(s, peer, &data),
                None => Vec::new(),
            },
            6 => world.advance(ops.below(120_000)),
            _ => {
                // Random bytes from the client.
                world.datagram(c.from, c.transport, &data)
            }
        };
        log.extend(outs.iter().map(|o| format!("{} {o:?}", world.now)));
    }
    log
}

#[test]
fn the_same_seed_gives_the_same_run() {
    for seed in [1, 2, 3, 0x00C0_FFEE] {
        let a = random_run(seed);
        let b = random_run(seed);
        assert!(a.len() > 100, "the run does something: {}", a.len());
        assert_eq!(a, b, "seed {seed}");
    }
    assert_ne!(random_run(1), random_run(2));
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The seeds of the spike's fuzz targets (`spikes/rtc-fuzz/corpus` in
/// spike S5).
const CORPUS: &[&str] = &[
    "0014000300002112a442000000000000000000000000",
    "001840000014000300002112a4420000000000000000000000000014000300002112a442000000000000000000000000",
    "032000041000010064020a",
    "0400c803000d80",
    "01001013881388000000000000000006000004",
    "00ffff17fefd0001000000000000fff2",
    "0023280001231c2112a442000000000000000000000000",
    "050014000100002112a442000000000000000000000000",
];

fn throw(world: &mut World, bytes: &[u8], from: SocketAddr) {
    let _ = Message::parse(bytes).map(|m| {
        m.check_integrity(b"key");
        m.unknown_required();
    });
    let _ = ChannelData::parse(bytes);
    if let Some(b) = bytes.first() {
        demux(*b);
    }
    let _ = binding::answer(from, bytes);
    world.datagram(from, Transport::Udp, bytes);
    let mut framer = Framer::default();
    if framer.push(bytes).is_ok() {
        while let Some(Ok(f)) = framer.next_message() {
            world.datagram(from, Transport::Tcp, &f);
        }
    }
    if let Some(s) = world.relays.keys().next().copied() {
        world.relayed(s, addr("8.8.8.8:1"), bytes);
    }
}

#[test]
fn codec_never_panics_on_random_bytes() {
    let mut world = World::new(RelayPolicy::default());
    let mut c = Client::new("198.51.100.250:40000", Transport::Udp);
    c.allocate(&mut world);
    let from = c.from;
    for h in CORPUS {
        let bytes = hex(h);
        throw(&mut world, &bytes, from);
        // Also with a good STUN length and cookie, and as ChannelData.
        let mut fixed = bytes.clone();
        fixed.resize(fixed.len().div_ceil(4).max(5) * 4, 0);
        fixed[0] &= 0x01;
        let len = (fixed.len() - 20) as u16;
        fixed[2..4].copy_from_slice(&len.to_be_bytes());
        fixed[4..8].copy_from_slice(&codec::MAGIC_COOKIE.to_be_bytes());
        throw(&mut world, &fixed, from);
        fixed[0] = 0x40;
        throw(&mut world, &fixed, from);
    }

    // Good messages to change at random.
    let mut seeds: Vec<Vec<u8>> = vec![
        c.request(method::ALLOCATE, &[Attr::RequestedTransport(UDP)]),
        c.request(
            method::CHANNEL_BIND,
            &[
                Attr::ChannelNumber(0x4000),
                Attr::XorPeerAddress(addr("8.8.8.8:1")),
            ],
        ),
        c.request(
            method::CREATE_PERMISSION,
            &[Attr::XorPeerAddress(addr("[2606:4700::1]:1"))],
        ),
        c.send_indication(addr("8.8.8.8:1"), b"data"),
        ChannelData {
            number: 0x4000,
            data: b"abc",
        }
        .to_bytes(true),
    ];
    let mut w = Writer::new(method::ALLOCATE, Class::Error, [1; 12]);
    w.add(&Attr::ErrorCode {
        code: 420,
        reason: "x",
    })
    .add(&Attr::UnknownAttributes(vec![1, 2, 3]))
    .add(&Attr::Software("s"))
    .add(&Attr::MappedAddress(addr("1.2.3.4:5")))
    .add(&Attr::RequestedAddressFamily(Family::V6))
    .add(&Attr::DontFragment);
    seeds.push(w.finish(Some(b"k"), true));
    let mut rng = Rng(0x5EED);
    for round in 0..200_000u32 {
        let bytes = if round % 2 == 0 {
            let n = rng.below(120) as usize;
            let mut b = vec![0u8; n];
            rng.fill(&mut b);
            // Often make the first bytes look like STUN or ChannelData.
            if n >= 8 && rng.below(2) == 0 {
                b[0] &= 0x01;
                b[4..8].copy_from_slice(&codec::MAGIC_COOKIE.to_be_bytes());
                let len = (n.saturating_sub(20) & !3) as u16;
                b[2..4].copy_from_slice(&len.to_be_bytes());
            }
            b
        } else {
            let mut b = seeds[rng.below(seeds.len() as u64) as usize].clone();
            for _ in 0..=rng.below(4) {
                match rng.below(4) {
                    0 if !b.is_empty() => {
                        let i = rng.below(b.len() as u64) as usize;
                        b[i] ^= 1 << rng.below(8);
                    }
                    1 => b.truncate(rng.below(b.len() as u64 + 1) as usize),
                    2 if b.len() >= 4 => {
                        let i = rng.below(b.len() as u64 - 1) as usize;
                        b[i] = rng.next() as u8;
                        b[i + 1] = rng.next() as u8;
                    }
                    _ => {
                        let n = rng.below(16) as usize;
                        let mut more = vec![0u8; n];
                        rng.fill(&mut more);
                        b.extend_from_slice(&more);
                    }
                }
            }
            b
        };
        throw(&mut world, &bytes, from);
        if round % 1000 == 0 {
            world.advance(1000);
        }
    }
    // The server still works.
    let peer = addr("8.8.8.8:9");
    let mut d = Client::new("198.51.100.251:40000", Transport::Udp);
    d.allocate(&mut world);
    assert_eq!(d.permit(&mut world, peer).class, Class::Success);
}
