// SPDX-License-Identifier: AGPL-3.0-only

//! The TURN messages Chromium and `WebKit` sent to coturn over TCP in spike
//! S5 (see `tests/vectors/README.md`).
//!
//! 1. Our codec reads every captured message, checks its FINGERPRINT and
//!    MESSAGE-INTEGRITY (with the spike's secret), and writes the same
//!    bytes again.
//! 2. Our server gets the browser's side of each capture, in order, and
//!    must give the answers coturn gave, with the same attributes. The
//!    requests are the browser's, with our username and nonce in them and
//!    signed again (a browser talking to us would use ours); indications
//!    and `ChannelData` are the browser's own bytes.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use fileos_turn::codec::{self, Attr, ChannelData, Class, Message, Writer, kind, method};
use fileos_turn::creds;
use fileos_turn::policy::{self, RelayPolicy};
use fileos_turn::tcp::Framer;
use fileos_turn::{SocketId, Transport, TurnOut, TurnServer};
use serde_json::Value;

const SPIKE_SECRET: &[u8] = b"s5-spike-secret";
const REALM: &str = "fileos.test";
const CAPTURES: &[(&str, &str)] = &[
    ("chromium", include_str!("vectors/turn-tcp-chromium.jsonl")),
    ("webkit", include_str!("vectors/turn-tcp-webkit.jsonl")),
];

fn records(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn method_name(m: u16) -> &'static str {
    match m {
        method::BINDING => "Binding",
        method::ALLOCATE => "Allocate",
        method::REFRESH => "Refresh",
        method::SEND => "Send",
        method::DATA => "Data",
        method::CREATE_PERMISSION => "CreatePermission",
        method::CHANNEL_BIND => "ChannelBind",
        _ => "?",
    }
}

fn class_name(c: Class) -> &'static str {
    match c {
        Class::Request => "request",
        Class::Indication => "indication",
        Class::Success => "success",
        Class::Error => "error",
    }
}

fn attr_name(k: u16) -> &'static str {
    match k {
        kind::XOR_RELAYED_ADDRESS => "XOR-RELAYED-ADDRESS",
        kind::XOR_MAPPED_ADDRESS => "XOR-MAPPED-ADDRESS",
        kind::XOR_PEER_ADDRESS => "XOR-PEER-ADDRESS",
        kind::LIFETIME => "LIFETIME",
        kind::MESSAGE_INTEGRITY => "MESSAGE-INTEGRITY",
        kind::FINGERPRINT => "FINGERPRINT",
        kind::ERROR_CODE => "ERROR-CODE",
        kind::NONCE => "NONCE",
        kind::REALM => "REALM",
        kind::USERNAME => "USERNAME",
        kind::REQUESTED_TRANSPORT => "REQUESTED-TRANSPORT",
        kind::CHANNEL_NUMBER => "CHANNEL-NUMBER",
        kind::DATA => "DATA",
        _ => "?",
    }
}

fn names(m: &Message<'_>) -> Vec<&'static str> {
    m.attrs.iter().map(|a| attr_name(a.kind())).collect()
}

fn names_of(r: &Value) -> Vec<String> {
    r["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap().to_owned())
        .collect()
}

fn spike_key(username: &str) -> [u8; 16] {
    codec::long_term_key(username, REALM, &creds::password(SPIKE_SECRET, username))
}

/// Part 1: the codec on the captured bytes.
fn codec_reads_and_writes(name: &str, records: &[Value]) -> (usize, usize) {
    let mut username = None;
    let mut integrity = 0;
    let mut fingerprints = 0;
    for r in records.iter().filter(|r| r["kind"] == "stun") {
        let bytes = hex(r["hex"].as_str().unwrap());
        let m = Message::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e} in {r}"));
        assert_eq!(method_name(m.method), r["method"].as_str().unwrap());
        assert_eq!(class_name(m.class), r["class"].as_str().unwrap());
        assert_eq!(names(&m), names_of(r), "{name}: {r}");
        if let Some(u) = m.username() {
            username = Some(u.to_owned());
        }
        let key = m.has_integrity().then(|| {
            let key = spike_key(username.as_deref().unwrap());
            assert!(m.check_integrity(&key), "{name}: MESSAGE-INTEGRITY of {r}");
            assert!(!m.check_integrity(&[0; 16]));
            integrity += 1;
            key
        });
        if m.has_fingerprint() {
            fingerprints += 1;
        }
        // Our writer makes the same bytes.
        let mut w = Writer::new(m.method, m.class, m.transaction);
        for a in &m.attrs {
            w.add(a);
        }
        let again = w.finish(key.as_ref().map(|k| &k[..]), m.has_fingerprint());
        assert_eq!(again, bytes, "{name}: write again {r}");
    }
    (integrity, fingerprints)
}

/// Our server, with relay sockets that the test opens.
struct Relay {
    server: TurnServer,
    now: u64,
    sockets: BTreeMap<SocketId, SocketAddr>,
}

impl Relay {
    fn drain(&mut self) -> Vec<TurnOut> {
        let mut all = Vec::new();
        while let Some(o) = self.server.poll() {
            if let TurnOut::AllocateSocket { id, .. } = &o {
                let a: SocketAddr = format!("203.0.113.9:{}", 49_000 + id.0).parse().unwrap();
                self.sockets.insert(*id, a);
                self.server.allocated(self.now, *id, Some(a));
            }
            all.push(o);
        }
        all
    }
}

fn the_answer(outs: &[TurnOut], client: SocketAddr) -> Vec<u8> {
    let mut answers: Vec<&Vec<u8>> = outs
        .iter()
        .filter_map(|o| match o {
            TurnOut::Transmit {
                to,
                bytes,
                transport,
                ..
            } if *to == client => {
                assert_eq!(*transport, Transport::Tcp);
                Some(bytes)
            }
            _ => None,
        })
        .collect();
    assert_eq!(answers.len(), 1, "{outs:?}");
    answers.pop().unwrap().clone()
}

fn the_send(outs: &[TurnOut]) -> (SocketAddr, SocketAddr, Vec<u8>) {
    match outs {
        [
            TurnOut::Transmit {
                from,
                to,
                bytes,
                transport: Transport::Udp,
            },
        ] => (*from, *to, bytes.clone()),
        _ => panic!("one send to the peer: {outs:?}"),
    }
}

/// Part 2: our server gets the browser's side and must answer as coturn
/// did. Gives the number of answers checked.
fn server_answers_like_coturn(name: &str, records: &[Value]) -> usize {
    let secret = [0x42; 32];
    let t0 = 1_800_000_000_000u64;
    let mut relay = Relay {
        server: TurnServer::new(
            secret,
            REALM.to_owned(),
            RelayPolicy {
                // The peer in the capture is on a private network.
                refuse: policy::only_unroutable,
                ..RelayPolicy::default()
            },
        ),
        now: t0,
        sockets: BTreeMap::new(),
    };
    let client: SocketAddr = records[0]["from"].as_str().unwrap().parse().unwrap();
    let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let ours = creds::mint(&secret, 0x0a0b_0c0d, 0x0102_0304, t0 / 1000 + 3600);
    let key = codec::long_term_key(&ours.username, REALM, &ours.password);
    let mut nonce: Option<String> = None;
    let mut socket = None;
    let mut relayed_addr = None;
    let mut framer = Framer::default();
    let mut checked = 0;
    let mut rng_state = 1u8;
    let mut rng = |b: &mut [u8]| {
        for x in b {
            rng_state = rng_state.wrapping_mul(31).wrapping_add(7);
            *x = rng_state;
        }
    };

    // Sends bytes as the browser does on TCP: through the framer.
    let mut from_client = |relay: &mut Relay, bytes: &[u8]| -> Vec<TurnOut> {
        framer.push(bytes).unwrap();
        let frame = framer.next_message().unwrap().unwrap();
        assert!(framer.next_message().is_none());
        relay
            .server
            .datagram(relay.now, client, server, Transport::Tcp, &frame, &mut rng);
        relay.drain()
    };

    for (i, r) in records.iter().enumerate() {
        relay.now = t0 + r["t_ms"].as_f64().unwrap_or(0.0) as u64;
        let dir = r["dir"].as_str().unwrap_or("");
        let kind_of = r["kind"].as_str().unwrap();
        match (dir, kind_of) {
            ("c2s", "stun") => {
                let bytes = hex(r["hex"].as_str().unwrap());
                let m = Message::parse(&bytes).unwrap();
                if m.class == Class::Indication {
                    // The browser's own Send indication.
                    let outs = from_client(&mut relay, &bytes);
                    let (from, to, data) = the_send(&outs);
                    assert_eq!(Some(from), relayed_addr);
                    assert_eq!(vec![to], m.peers());
                    assert_eq!(data, m.data().unwrap());
                    checked += 1;
                    continue;
                }
                // The browser's request, with our username and nonce.
                let mut w = Writer::new(m.method, m.class, m.transaction);
                for a in &m.attrs {
                    match a {
                        Attr::Username(_) => w.add(&Attr::Username(&ours.username)),
                        Attr::Nonce(_) => w.add(&Attr::Nonce(nonce.as_deref().unwrap())),
                        other => w.add(other),
                    };
                }
                let signed = m.has_integrity().then_some(&key[..]);
                let request = w.finish(signed, m.has_fingerprint());
                let outs = from_client(&mut relay, &request);
                let answer = the_answer(&outs, client);
                let got = Message::parse(&answer).unwrap();
                assert_eq!(got.transaction, m.transaction);
                assert_eq!(got.method, m.method);
                // coturn's answer to the same transaction, if it was captured.
                let theirs = records[i + 1..].iter().find(|x| {
                    x["dir"] == "s2c" && x["kind"] == "stun" && x["transaction"] == r["transaction"]
                });
                let want: Vec<String> = if let Some(t) = theirs {
                    assert_eq!(class_name(got.class), t["class"].as_str().unwrap());
                    names_of(t)
                } else {
                    // Not captured (the Refresh at close): RFC 8656 says
                    // success with LIFETIME.
                    assert_eq!(got.class, Class::Success);
                    ["LIFETIME", "MESSAGE-INTEGRITY", "FINGERPRINT"]
                        .map(str::to_owned)
                        .to_vec()
                };
                assert_eq!(names(&got), want, "{name}: answer to {r}");
                match got.class {
                    Class::Error => {
                        assert_eq!(got.error_code(), Some(401));
                        assert_eq!(got.realm(), Some(REALM));
                        nonce = Some(got.nonce().unwrap().to_owned());
                    }
                    _ => assert!(got.check_integrity(&key), "{name}: our answer is signed"),
                }
                if m.method == method::ALLOCATE && got.class == Class::Success {
                    let Some(Attr::XorRelayedAddress(a)) = got.get(kind::XOR_RELAYED_ADDRESS)
                    else {
                        panic!()
                    };
                    assert_eq!(
                        got.get(kind::XOR_MAPPED_ADDRESS),
                        Some(&Attr::XorMappedAddress(client))
                    );
                    assert_eq!(got.lifetime(), Some(600));
                    relayed_addr = Some(*a);
                    socket = outs.iter().find_map(|o| match o {
                        TurnOut::AllocateSocket { id, .. } => Some(*id),
                        _ => None,
                    });
                    assert_eq!(relay.sockets.get(&socket.unwrap()), relayed_addr.as_ref());
                }
                if m.method == method::REFRESH {
                    assert_eq!(got.lifetime(), m.lifetime().map(|l| l.clamp(0, 3600)));
                    assert!(outs.contains(&TurnOut::FreeSocket {
                        id: socket.unwrap()
                    }));
                }
                checked += 1;
            }
            ("s2c", "stun") if r["method"] == "Data" => {
                // coturn relayed data from the peer: give the same data to
                // our server and check it says the same.
                let bytes = hex(r["hex"].as_str().unwrap());
                let theirs = Message::parse(&bytes).unwrap();
                let peer = theirs.peers()[0];
                relay
                    .server
                    .relayed(socket.unwrap(), peer, theirs.data().unwrap(), relay.now);
                let outs = relay.drain();
                let answer = the_answer(&outs, client);
                let got = Message::parse(&answer).unwrap();
                assert_eq!((got.method, got.class), (method::DATA, Class::Indication));
                let mut a = names(&got);
                let mut b = names_of(r);
                a.sort_unstable();
                b.sort_unstable();
                assert_eq!(a, b, "{name}: Data indication attributes");
                assert_eq!(got.peers(), vec![peer]);
                assert_eq!(got.data(), theirs.data());
                checked += 1;
            }
            (_, "channel-data") => {
                // The hex has only the first 64 bytes of data: make the
                // rest, as long as the length says.
                let head = hex(r["hex"].as_str().unwrap());
                let number = u16::from_be_bytes([head[0], head[1]]);
                let len = r["length"].as_u64().unwrap() as usize;
                assert_eq!(usize::from(u16::from_be_bytes([head[2], head[3]])), len);
                let mut data = head[4..].to_vec();
                data.resize(len, 0xAB);
                let cd = ChannelData {
                    number,
                    data: &data,
                };
                if dir == "c2s" {
                    // Browsers pad ChannelData on TCP.
                    let outs = from_client(&mut relay, &cd.to_bytes(true));
                    let (from, _, sent) = the_send(&outs);
                    assert_eq!(Some(from), relayed_addr);
                    assert_eq!(sent, data);
                } else {
                    let peer = records
                        .iter()
                        .find_map(|x| {
                            (x["method"] == "ChannelBind").then(|| {
                                let b = hex(x["hex"].as_str().unwrap());
                                Message::parse(&b).unwrap().peers()[0]
                            })
                        })
                        .unwrap();
                    relay
                        .server
                        .relayed(socket.unwrap(), peer, &data, relay.now);
                    let outs = relay.drain();
                    let answer = the_answer(&outs, client);
                    assert_eq!(answer, cd.to_bytes(true), "{name}: padded ChannelData");
                }
                checked += 1;
            }
            _ => {}
        }
    }
    checked
}

#[test]
fn browser_allocate_vectors_from_s5_work() {
    let mut totals = Vec::new();
    for (name, text) in CAPTURES {
        let records = records(text);
        let (integrity, fingerprints) = codec_reads_and_writes(name, &records);
        let checked = server_answers_like_coturn(name, &records);
        totals.push((*name, integrity, fingerprints, checked));
    }
    // What each capture has (counted again in Python): messages with
    // MESSAGE-INTEGRITY, messages with FINGERPRINT, and the steps our
    // server got right (every message from the browser, every Data
    // indication and every ChannelData).
    assert_eq!(totals, vec![("chromium", 7, 6, 19), ("webkit", 6, 6, 17)]);
}
