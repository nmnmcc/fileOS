// SPDX-License-Identifier: AGPL-3.0-only

//! Signaling through a rendezvous node: attach, signal, reply, and the
//! dial of the end that connects.

use fileos_id::fingerprint::{FingerprintProof, to_sdp};
use fileos_id::rendezvous::{
    Counts, DialEnd, MAX_REQUEST_BYTES, MAX_SIGNAL_BYTES, PERIOD, Refusal, SIGNAL_TIMEOUT,
    SignalPayload, name, period,
};

use super::*;

/// Noon of a day, far from the ends of periods.
const NOON: u64 = 20_000 * PERIOD + PERIOD / 2;
/// No messages.
const NONE: [Response; 0] = [];
/// The fingerprint of the DTLS certificate of the authority.
const FP: [u8; 32] = [6; 32];

fn src(i: u8) -> Source {
    let mut s = [0; 16];
    s[0] = 198;
    s[1] = i;
    s
}

fn rendezvous_key(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32])
}

/// A net with one rendezvous node that does signaling, at noon.
fn net(limits: SignalLimits) -> (Net, Target) {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let rv = Target::Addr("/dns/rendezvous.fileos.app/udp/443/webrtc-direct".into());
    net.add(rv.clone(), Limits::default());
    net.add_signaling(&rv, rendezvous_key(90).public(), limits);
    (net, rv)
}

fn sdp(ufrag: &str, fp: &[u8; 32]) -> String {
    format!(
        "v=0\r\na=ice-ufrag:{ufrag}\r\na=fingerprint:{}\r\n",
        to_sdp(fp)
    )
}

/// The offer of a browser: it has no node key, so no proof.
fn offer() -> SignalPayload {
    SignalPayload::Offer {
        sdp: sdp("brws", &[1; 32]),
        proof: None,
    }
}

fn authority() -> SecretKey {
    Person::new(1, 1).nodes.remove(0)
}

/// Opens a connection and throws away its challenge.
fn open(net: &mut Net, rv: &Target, source: Source) -> u64 {
    let conn = net.connect(rv, source).unwrap();
    assert!(matches!(net.take(conn)[..], [Response::Challenge(_)]));
    conn
}

fn signal(to: PublicKey, nonce: u64) -> Request {
    Request::signal(to, nonce, &SignalPayload::Candidate(String::new())).unwrap()
}

fn reply(to: u64, nonce: u64) -> Request {
    Request::reply(to, nonce, &SignalPayload::Candidate(String::new())).unwrap()
}

/// The signals that `conn` got: (from, nonce).
fn signals(net: &mut Net, conn: u64) -> Vec<(u64, u64)> {
    net.take(conn)
        .into_iter()
        .map(|r| match r {
            Response::Signal { from, nonce, .. } => (from, nonce),
            other => panic!("not a signal: {other:?}"),
        })
        .collect()
}

#[test]
fn an_offer_reaches_an_attached_authority_and_the_answer_comes_back() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, answer) = net.attach(&rv, &key, src(1));
    assert_eq!(answer, Response::Ok);
    assert_eq!(net.signaling[&rv].attached(&key.public()), Some(a));

    // A browser dials the authority by its node key.
    let b = open(&mut net, &rv, src(2));
    let mut dial = Dial::new(key.public(), 77, &offer(), net.time).unwrap();
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 0));

    // The authority gets the offer, with the number of the connection of
    // the browser.
    let got = net.take(a);
    let [
        Response::Signal {
            from,
            nonce,
            payload,
        },
    ] = &*got
    else {
        panic!("one signal: {got:?}");
    };
    assert_eq!((*from, *nonce), (b, 77));
    let incoming = SignalPayload::from_bytes(&payload.0).unwrap();
    assert_eq!(incoming, offer());
    assert_eq!(incoming.check(net.time).unwrap(), None);

    // It answers with a proof of its fingerprint, bound to its user name,
    // then a candidate.
    let answer = SignalPayload::answer(&key, sdp("auth", &FP), FP, net.time + 60_000).unwrap();
    net.request(a, Request::reply(*from, *nonce, &answer).unwrap());
    let candidate = SignalPayload::Candidate("candidate:1 1 udp 1 192.0.2.1 4000 typ host".into());
    net.request(a, Request::reply(*from, *nonce, &candidate).unwrap());

    let (events, thrown) = net.dial(b, &mut dial);
    assert_eq!(thrown, 0);
    let SignalPayload::Answer {
        sdp: answer_sdp,
        proof,
    } = answer
    else {
        unreachable!()
    };
    assert_eq!(
        events,
        [
            DialEvent::Answer {
                sdp: answer_sdp,
                proof: proof.clone()
            },
            DialEvent::Candidate("candidate:1 1 udp 1 192.0.2.1 4000 typ host".into()),
        ]
    );
    assert!(dial.is_answered());
    assert_eq!(proof.node, key.public());
    assert_eq!(proof.ufrag.as_deref(), Some("auth"));

    // The browser sends its own candidates, which reach the authority.
    dial.signal(
        &SignalPayload::Candidate("candidate:2 1 udp 1 203.0.113.9 5000 typ srflx".into()),
        net.time,
    )
    .unwrap();
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 0));
    assert_eq!(signals(&mut net, a), [(b, 77)]);

    // When no more replies can come, the dial is done.
    net.tick(dial.deadline());
    assert_eq!(
        net.dial(b, &mut dial),
        (vec![DialEvent::Ended(DialEnd::Done)], 0)
    );
    assert_eq!(net.signaling[&rv].counts().pending, 0);
}

#[test]
fn only_the_holder_of_a_node_key_can_listen_as_it() {
    let (mut net, rv) = net(SignalLimits::default());
    let me = rendezvous_key(90).public();
    let key = authority();
    let mallory = SecretKey::from_seed(&[66; 32]);

    // Mallory says it is the authority, with its own signature.
    let m = net.connect(&rv, src(9)).unwrap();
    let challenge = net.challenge(m).unwrap();
    net.take(m);
    let Request::Listen { sig, .. } = Request::listen(&mallory, me, &challenge) else {
        unreachable!()
    };
    net.request(
        m,
        Request::Listen {
            node: key.public(),
            sig,
        },
    );
    assert_eq!(net.take(m), [Response::Refused(Refusal::Bad)]);

    // A listen the authority made on its own connection does not work on
    // another one: the challenge is not the same.
    let a = net.connect(&rv, src(1)).unwrap();
    let a_challenge = net.challenge(a).unwrap();
    net.take(a);
    let listen = Request::listen(&key, me, &a_challenge);
    net.request(m, listen.clone());
    assert_eq!(net.take(m), [Response::Refused(Refusal::Bad)]);

    // A listen over a challenge that is not the newest does not work.
    net.signaling
        .get_mut(&rv)
        .unwrap()
        .connected(a, src(1), [42; 32], net.time);
    net.request(a, listen);
    assert_eq!(net.take(a), [Response::Refused(Refusal::Bad)]);
    assert_eq!(net.signaling[&rv].counts().nodes, 0);

    // So signals for the authority go nowhere.
    let b = open(&mut net, &rv, src(2));
    net.request(b, signal(key.public(), 1));
    assert_eq!(net.take(b), [Response::Gone]);
    assert_eq!(net.take(m), NONE);

    // The holder of the key attaches.
    net.request(a, Request::listen(&key, me, &[42; 32]));
    assert_eq!(net.take(a), [Response::Ok]);
    // A node the policy does not help cannot attach, even with its key.
    let other = SecretKey::from_seed(&[67; 32]);
    net.not_helped.insert(other.public());
    let (_, answer) = net.attach(&rv, &other, src(3));
    assert_eq!(answer, Response::Refused(Refusal::NotHelped));
    // A connection attaches one node.
    let c = net.connect(&rv, src(4)).unwrap();
    let c_challenge = net.challenge(c).unwrap();
    net.request(c, Request::listen(&mallory, me, &c_challenge));
    net.request(c, Request::listen(&rendezvous_key(68), me, &c_challenge));
    assert_eq!(
        net.take(c)[1..],
        [Response::Ok, Response::Refused(Refusal::Bad)]
    );
}

#[test]
fn a_listen_signed_for_another_rendezvous_is_refused() {
    let (mut net, rv) = net(SignalLimits::default());
    let other_rv = Target::Addr("/ip4/192.0.2.50/udp/443/webrtc-direct".into());
    net.add(other_rv.clone(), Limits::default());
    net.add_signaling(
        &other_rv,
        rendezvous_key(91).public(),
        SignalLimits::default(),
    );
    let key = authority();

    // The other rendezvous node passes on the challenge of this one, to
    // get a listen it can use here. The authority signs for the node it
    // talks to, so it does not work.
    let a = net.connect(&rv, src(1)).unwrap();
    let challenge = net.challenge(a).unwrap();
    net.take(a);
    let listen = Request::listen(&key, rendezvous_key(91).public(), &challenge);
    net.request(a, listen);
    assert_eq!(net.take(a), [Response::Refused(Refusal::Bad)]);
    assert_eq!(net.signaling[&rv].attached(&key.public()), None);

    // Signed for this rendezvous node, it works.
    net.request(
        a,
        Request::listen(&key, rendezvous_key(90).public(), &challenge),
    );
    assert_eq!(net.take(a), [Response::Ok]);
    assert_eq!(net.signaling[&rv].attached(&key.public()), Some(a));
    assert_eq!(net.signaling[&other_rv].attached(&key.public()), None);
}

#[test]
fn a_new_listen_replaces_the_old_connection() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a1, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    net.request(b, signal(key.public(), 5));
    assert_eq!(signals(&mut net, a1), [(b, 5)]);

    // The authority comes again on a new connection (its address changed,
    // say). The old one is no longer attached, and the signal that waited
    // there gets Gone: the browser tries again.
    let (a2, answer) = net.attach(&rv, &key, src(3));
    assert_eq!(answer, Response::Ok);
    assert_eq!(net.take(a1), [Response::Gone]);
    assert_eq!(net.take(b), [Response::Gone]);
    assert_eq!(net.signaling[&rv].attached(&key.public()), Some(a2));
    assert_eq!(
        net.signaling[&rv].counts(),
        Counts {
            conns: 3,
            nodes: 1,
            pending: 0,
            sources: 3,
        }
    );

    // The old connection cannot reply any more, and new signals go to the
    // new one.
    net.request(a1, reply(b, 5));
    assert_eq!(net.take(a1), [Response::Refused(Refusal::Bad)]);
    net.request(b, signal(key.public(), 6));
    assert_eq!(signals(&mut net, a2), [(b, 6)]);
    assert_eq!(net.take(a1), NONE);
    net.request(a2, reply(b, 6));
    assert_eq!(signals(&mut net, b), [(a2, 6)]);

    // When the old connection closes, nothing happens to the new one.
    net.close(a1);
    assert_eq!(net.take(b), NONE);
    assert_eq!(net.signaling[&rv].attached(&key.public()), Some(a2));
}

#[test]
fn signals_have_limits_per_source() {
    let (mut net, rv) = net(SignalLimits {
        per_minute: 5,
        ..SignalLimits::default()
    });
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    for nonce in 0..5 {
        net.request(b, signal(key.public(), nonce));
    }
    assert_eq!(signals(&mut net, a).len(), 5);
    net.request(b, signal(key.public(), 5));
    assert_eq!(net.take(b), [Response::Refused(Refusal::TooOften)]);

    // The limit is for the source, not for one connection.
    let b2 = open(&mut net, &rv, src(2));
    net.request(b2, signal(key.public(), 6));
    assert_eq!(net.take(b2), [Response::Refused(Refusal::TooOften)]);
    // Another source is not held back.
    let c = open(&mut net, &rv, src(3));
    net.request(c, signal(key.public(), 7));
    assert_eq!(signals(&mut net, a), [(c, 7)]);
    assert_eq!(net.take(a), NONE);

    // A minute later, the source may send again.
    net.tick(NOON + 60_000);
    net.request(b, signal(key.public(), 8));
    assert_eq!(signals(&mut net, a), [(b, 8)]);
}

#[test]
fn a_signal_over_8_kib_is_refused() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    assert_eq!(MAX_SIGNAL_BYTES, 8 * 1024);

    let big = Request::Signal {
        to: key.public(),
        nonce: 1,
        payload: Bytes(vec![0; MAX_SIGNAL_BYTES + 1]),
    };
    net.request(b, big);
    assert_eq!(net.take(b), [Response::Refused(Refusal::TooBig)]);
    assert_eq!(net.take(a), NONE);

    // Just 8 KiB goes, and the message fits in a request on a line.
    let most = Request::Signal {
        to: key.public(),
        nonce: 1,
        payload: Bytes(vec![0; MAX_SIGNAL_BYTES]),
    };
    assert!(fileos_core::encode(&most).len() <= MAX_REQUEST_BYTES);
    net.request(b, most);
    assert_eq!(signals(&mut net, a), [(b, 1)]);

    // A reply has the same limit.
    net.request(
        a,
        Request::Reply {
            to: b,
            nonce: 1,
            payload: Bytes(vec![0; MAX_SIGNAL_BYTES + 1]),
        },
    );
    assert_eq!(net.take(a), [Response::Refused(Refusal::TooBig)]);
    assert_eq!(net.take(b), NONE);

    // The helpers do not make one, and a dial does not send one.
    let huge = SignalPayload::Candidate("x".repeat(MAX_SIGNAL_BYTES));
    Request::signal(key.public(), 1, &huge).unwrap_err();
    Request::reply(b, 1, &huge).unwrap_err();
    let huge_offer = SignalPayload::Offer {
        sdp: "x".repeat(MAX_SIGNAL_BYTES),
        proof: None,
    };
    Dial::new(key.public(), 1, &huge_offer, net.time).unwrap_err();

    // A policy may have a smaller limit.
    let (mut net, rv) = self::net(SignalLimits {
        bytes: 1024,
        ..SignalLimits::default()
    });
    let (_, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    net.request(
        b,
        Request::Signal {
            to: key.public(),
            nonce: 1,
            payload: Bytes(vec![0; 1025]),
        },
    );
    assert_eq!(net.take(b), [Response::Refused(Refusal::TooBig)]);
}

#[test]
fn a_reply_needs_a_signal_that_waits() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));

    // No signal came from b: the node cannot send to it.
    net.request(a, reply(b, 5));
    assert_eq!(net.take(a), [Response::Gone]);
    assert_eq!(net.take(b), NONE);

    // A signal came, with another nonce.
    net.request(b, signal(key.public(), 5));
    assert_eq!(signals(&mut net, a), [(b, 5)]);
    net.request(a, reply(b, 6));
    assert_eq!(net.take(a), [Response::Gone]);
    net.request(a, reply(b, 5));
    net.request(a, reply(b, 5));
    assert_eq!(signals(&mut net, b), [(a, 5), (a, 5)]);

    // Another attached node cannot reply to a signal for the authority.
    let (other, _) = net.attach(&rv, &SecretKey::from_seed(&[70; 32]), src(3));
    net.request(other, reply(b, 5));
    assert_eq!(net.take(other), [Response::Gone]);
    // Nor can a connection with no node attached.
    let c = open(&mut net, &rv, src(4));
    net.request(c, reply(b, 5));
    assert_eq!(net.take(c), [Response::Refused(Refusal::Bad)]);
    assert_eq!(net.take(b), NONE);

    // Each signal gives the node SIGNAL_TIMEOUT more to reply.
    net.time += SIGNAL_TIMEOUT - 1;
    net.request(a, reply(b, 5));
    assert_eq!(signals(&mut net, b), [(a, 5)]);
    net.time += 1;
    net.request(a, reply(b, 5));
    assert_eq!(net.take(a), [Response::Gone]);
    net.request(b, signal(key.public(), 5));
    net.take(a);
    net.time += SIGNAL_TIMEOUT - 1;
    net.request(a, reply(b, 5));
    assert_eq!(signals(&mut net, b), [(a, 5)]);

    // When b closes, nothing waits for a reply any more.
    net.close(b);
    assert_eq!(net.signaling[&rv].counts().pending, 0);
    net.request(a, reply(b, 5));
    assert_eq!(net.take(a), [Response::Gone]);
}

#[test]
fn pending_offers_expire() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    let mut dial = Dial::new(key.public(), 9, &offer(), net.time).unwrap();
    net.dial(b, &mut dial);
    assert_eq!(signals(&mut net, a), [(b, 9)]);
    assert_eq!(net.signaling[&rv].counts().pending, 1);

    // The authority does not answer in time.
    net.tick(NOON + SIGNAL_TIMEOUT - 1);
    assert_eq!(net.signaling[&rv].counts().pending, 1);
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 0));
    net.tick(NOON + SIGNAL_TIMEOUT);
    assert_eq!(net.signaling[&rv].counts().pending, 0);
    assert_eq!(
        net.dial(b, &mut dial),
        (vec![DialEvent::Ended(DialEnd::TimedOut)], 0)
    );
    // A late answer goes nowhere.
    let answer = SignalPayload::answer(&key, sdp("auth", &FP), FP, net.time + 60_000).unwrap();
    net.request(a, Request::reply(b, 9, &answer).unwrap());
    assert_eq!(net.take(a), [Response::Gone]);
    assert_eq!(net.take(b), NONE);
    // The connections stay: the authority is attached, and b sent
    // something not long ago.
    assert_eq!(net.signaling[&rv].counts().conns, 2);
}

#[test]
fn a_node_that_goes_away_gives_gone() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b1 = open(&mut net, &rv, src(2));
    let b2 = open(&mut net, &rv, src(3));
    let idle = open(&mut net, &rv, src(4));
    let mut d1 = Dial::new(key.public(), 1, &offer(), net.time).unwrap();
    let mut d2 = Dial::new(key.public(), 2, &offer(), net.time).unwrap();
    net.dial(b1, &mut d1);
    net.dial(b2, &mut d2);
    assert_eq!(signals(&mut net, a), [(b1, 1), (b2, 2)]);

    net.close(a);
    assert_eq!(
        net.dial(b1, &mut d1),
        (vec![DialEvent::Ended(DialEnd::Gone)], 0)
    );
    assert_eq!(
        net.dial(b2, &mut d2),
        (vec![DialEvent::Ended(DialEnd::Gone)], 0)
    );
    // Only who waited gets Gone.
    assert_eq!(net.take(idle), NONE);
    assert_eq!(
        net.signaling[&rv].counts(),
        Counts {
            conns: 3,
            nodes: 0,
            pending: 0,
            sources: 3,
        }
    );

    // A new dial gets Gone at once.
    let mut d3 = Dial::new(key.public(), 3, &offer(), net.time).unwrap();
    assert_eq!(
        net.dial(b1, &mut d3),
        (vec![DialEvent::Ended(DialEnd::Gone)], 0)
    );
    // After a dial ended, it sends nothing more and takes nothing.
    d3.signal(&SignalPayload::Candidate(String::new()), net.time)
        .unwrap_err();
    assert_eq!(d3.requests(), [] as [Request; 0]);
    assert_eq!(d3.answer(Response::Gone, net.time).unwrap(), None);
}

#[test]
fn a_rendezvous_that_restarts_loses_only_memory() {
    let (mut net, rv) = net(SignalLimits::default());
    let ming = Person::new(1, 1);
    let key = &ming.nodes[0];
    let (a, _) = net.attach(&rv, key, src(1));
    // Records go on the same connection.
    for record in ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time) {
        net.request(a, Request::Publish(record));
    }
    assert!(net.take(a).iter().all(|r| *r == Response::Ok));
    let b = open(&mut net, &rv, src(2));
    net.request(b, signal(key.public(), 1));
    assert_eq!(signals(&mut net, a), [(b, 1)]);

    // The rendezvous node restarts. Its connections are gone, and so is all
    // it kept in memory.
    net.down(&rv);
    net.up(&rv, Limits::default());
    assert_eq!(net.signaling[&rv].counts(), Counts::default());
    assert!(net.stores[&rv].as_ref().unwrap().is_empty());
    net.request(a, reply(b, 1));
    assert_eq!(net.take(b), NONE);

    // The browser connects again; the authority is not there yet.
    let b = open(&mut net, &rv, src(2));
    net.request(b, signal(key.public(), 2));
    assert_eq!(net.take(b), [Response::Gone]);
    net.request(b, Request::Find(name(&ming.did, period(net.time))));
    assert_eq!(net.take(b), [Response::Found(Vec::new())]);

    // The authority connects again, attaches with a new challenge, and
    // sends its records again. All works as before: the rendezvous node
    // lost nothing that the nodes do not give it again.
    let (a, answer) = net.attach(&rv, key, src(1));
    assert_eq!(answer, Response::Ok);
    for record in ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time) {
        net.request(a, Request::Publish(record));
    }
    assert!(net.take(a).iter().all(|r| *r == Response::Ok));
    net.request(b, Request::Find(name(&ming.did, period(net.time))));
    assert!(matches!(&*net.take(b), [Response::Found(r)] if r.len() == 1));
    let mut dial = Dial::new(key.public(), 3, &offer(), net.time).unwrap();
    net.dial(b, &mut dial);
    assert_eq!(signals(&mut net, a), [(b, 3)]);
    let answer = SignalPayload::answer(key, sdp("auth", &FP), FP, net.time + 60_000).unwrap();
    net.request(a, Request::reply(b, 3, &answer).unwrap());
    let (events, _) = net.dial(b, &mut dial);
    assert!(matches!(&*events, [DialEvent::Answer { .. }]));
}

/// An authority attached on `a`, a browser on `b`, and a dial from `b`
/// whose offer reached `a`.
fn dialed() -> (Net, SecretKey, u64, u64, Dial) {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let (a, _) = net.attach(&rv, &key, src(1));
    let b = open(&mut net, &rv, src(2));
    let mut dial = Dial::new(key.public(), 11, &offer(), net.time).unwrap();
    net.dial(b, &mut dial);
    assert_eq!(signals(&mut net, a), [(b, 11)]);
    (net, key, a, b, dial)
}

#[test]
fn a_dial_refuses_an_answer_proved_by_another_node() {
    let (mut net, key, a, b, mut dial) = dialed();
    let mallory = SecretKey::from_seed(&[66; 32]);
    let now = net.time;

    // An answer with a good proof, but of another node.
    let forged =
        SignalPayload::answer(&mallory, sdp("mllr", &[9; 32]), [9; 32], now + 60_000).unwrap();
    assert_eq!(forged.check(now).unwrap(), Some(mallory.public()));
    net.request(a, Request::reply(b, 11, &forged).unwrap());
    // An answer that says it is of the authority, signed by another key.
    let mut claimed =
        FingerprintProof::sign(&mallory, FP, Some("auth".into()), now + 60_000).unwrap();
    claimed.node = key.public();
    net.request(
        a,
        Request::reply(
            b,
            11,
            &SignalPayload::Answer {
                sdp: sdp("auth", &FP),
                proof: claimed,
            },
        )
        .unwrap(),
    );
    // A proof of the authority that ended.
    let old = SignalPayload::answer(&key, sdp("auth", &FP), FP, now).unwrap();
    net.request(a, Request::reply(b, 11, &old).unwrap());
    // Bytes that are not a payload.
    net.request(
        a,
        Request::Reply {
            to: b,
            nonce: 11,
            payload: Bytes(vec![0xff, 0x00]),
        },
    );
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 4));
    assert!(!dial.is_answered());
    assert_eq!(dial.ended(), None);

    // The real answer still gets in, and only once.
    let real = SignalPayload::answer(&key, sdp("auth", &FP), FP, now + 60_000).unwrap();
    net.request(a, Request::reply(b, 11, &real).unwrap());
    net.request(a, Request::reply(b, 11, &real).unwrap());
    let (events, thrown) = net.dial(b, &mut dial);
    assert!(matches!(&*events, [DialEvent::Answer { proof, .. }] if proof.node == key.public()));
    assert_eq!(thrown, 1);

    // Signals for another nonce are not for this dial; an offer or a
    // signal from another connection after the answer is thrown away.
    let candidate = Bytes(SignalPayload::Candidate(String::new()).to_bytes());
    for (response, ok) in [
        (
            Response::Signal {
                from: a,
                nonce: 12,
                payload: candidate.clone(),
            },
            true,
        ),
        (
            Response::Signal {
                from: a + 100,
                nonce: 11,
                payload: candidate.clone(),
            },
            false,
        ),
        (
            Response::Signal {
                from: a,
                nonce: 11,
                payload: Bytes(offer().to_bytes()),
            },
            false,
        ),
    ] {
        let result = dial.answer(response, now);
        if ok {
            assert_eq!(result.unwrap(), None);
        } else {
            result.unwrap_err();
        }
    }
}

#[test]
fn a_dial_refuses_an_answer_with_no_proof_for_its_ufrag() {
    let (mut net, key, a, b, mut dial) = dialed();
    let now = net.time;
    // A proof for every session, not bound to this one.
    let any = FingerprintProof::sign(&key, FP, None, now + 60_000).unwrap();
    // A proof bound to another user name than the one in the answer.
    let other = FingerprintProof::sign(&key, FP, Some("abcd".into()), now + 60_000).unwrap();
    for proof in [any, other] {
        let answer = SignalPayload::Answer {
            sdp: sdp("wxyz", &FP),
            proof,
        };
        net.request(a, Request::reply(b, 11, &answer).unwrap());
    }
    // An answer whose SDP has no user name at all.
    let bound = FingerprintProof::sign(&key, FP, Some("wxyz".into()), now + 60_000).unwrap();
    let no_ufrag = SignalPayload::Answer {
        sdp: format!("v=0\r\na=fingerprint:{}\r\n", to_sdp(&FP)),
        proof: bound,
    };
    net.request(a, Request::reply(b, 11, &no_ufrag).unwrap());
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 3));
    assert!(!dial.is_answered());

    // The helper makes no answer without a user name, or for an SDP with
    // another fingerprint.
    SignalPayload::answer(
        &key,
        format!("v=0\r\na=fingerprint:{}\r\n", to_sdp(&FP)),
        FP,
        now + 60_000,
    )
    .unwrap_err();
    SignalPayload::answer(&key, sdp("wxyz", &[7; 32]), FP, now + 60_000).unwrap_err();

    // Bound to its own user name, it is taken.
    let good = SignalPayload::answer(&key, sdp("wxyz", &FP), FP, now + 60_000).unwrap();
    net.request(a, Request::reply(b, 11, &good).unwrap());
    let (events, thrown) = net.dial(b, &mut dial);
    assert_eq!(thrown, 0);
    assert!(
        matches!(&*events, [DialEvent::Answer { proof, .. }] if proof.ufrag.as_deref() == Some("wxyz"))
    );
}

#[test]
fn a_dial_ends_on_gone_and_on_time() {
    let (mut net, rv) = net(SignalLimits::default());
    let key = authority();
    let b = open(&mut net, &rv, src(2));

    // The node is not attached.
    let mut dial = Dial::new(key.public(), 1, &offer(), net.time).unwrap();
    assert_eq!(
        net.dial(b, &mut dial),
        (vec![DialEvent::Ended(DialEnd::Gone)], 0)
    );
    assert_eq!(dial.ended(), Some(DialEnd::Gone));

    // The node is attached but does not answer: the dial ends at its
    // time. Each signal it sends gives it more time.
    let (a, _) = net.attach(&rv, &key, src(1));
    let mut dial = Dial::new(key.public(), 2, &offer(), net.time).unwrap();
    net.dial(b, &mut dial);
    assert_eq!(dial.deadline(), net.time + SIGNAL_TIMEOUT);
    net.tick(net.time + 5_000);
    dial.signal(&SignalPayload::Candidate(String::new()), net.time)
        .unwrap();
    assert_eq!(dial.deadline(), net.time + SIGNAL_TIMEOUT);
    net.dial(b, &mut dial);
    assert_eq!(signals(&mut net, a), [(b, 2), (b, 2)]);
    net.tick(net.time + SIGNAL_TIMEOUT - 1);
    assert_eq!(net.dial(b, &mut dial), (Vec::new(), 0));
    net.tick(net.time + 1);
    assert_eq!(
        net.dial(b, &mut dial),
        (vec![DialEvent::Ended(DialEnd::TimedOut)], 0)
    );
    // An answer that comes after the time does not count.
    assert_eq!(dial.tick(net.time + 1), None);
    let answer = SignalPayload::answer(&key, sdp("auth", &FP), FP, net.time + 60_000).unwrap();
    let late = Response::Signal {
        from: a,
        nonce: 2,
        payload: Bytes(answer.to_bytes()),
    };
    assert_eq!(dial.answer(late.clone(), net.time).unwrap(), None);
    assert!(!dial.is_answered());

    // A message that comes after the time ends the dial, and is not taken.
    let mut dial = Dial::new(key.public(), 3, &offer(), net.time).unwrap();
    let late = Response::Signal {
        from: a,
        nonce: 3,
        payload: Bytes(answer.to_bytes()),
    };
    assert_eq!(
        dial.answer(late, net.time + SIGNAL_TIMEOUT).unwrap(),
        Some(DialEvent::Ended(DialEnd::TimedOut))
    );

    // A refusal ends a dial too.
    let mut dial = Dial::new(key.public(), 4, &offer(), net.time).unwrap();
    assert_eq!(
        dial.answer(Response::Refused(Refusal::TooOften), net.time)
            .unwrap(),
        Some(DialEvent::Ended(DialEnd::Refused(Refusal::TooOften)))
    );
    // A dial starts with an offer, and sends only one.
    Dial::new(
        key.public(),
        5,
        &SignalPayload::Candidate(String::new()),
        net.time,
    )
    .unwrap_err();
    let mut dial = Dial::new(key.public(), 5, &offer(), net.time).unwrap();
    dial.signal(&offer(), net.time).unwrap_err();
}

#[test]
fn every_signaling_table_has_a_cap() {
    // Connections: in all, and for each source.
    let (mut net, rv) = net(SignalLimits {
        conns: 3,
        conns_per_source: 2,
        idle: 60_000,
        ..SignalLimits::default()
    });
    let c1 = open(&mut net, &rv, src(1));
    let _c2 = open(&mut net, &rv, src(1));
    let c3 = net.connect(&rv, src(1)).unwrap();
    assert_eq!(net.take(c3), [Response::Refused(Refusal::Full)]);
    assert!(!net.conns.contains_key(&c3));
    let _c4 = open(&mut net, &rv, src(2));
    let c5 = net.connect(&rv, src(3)).unwrap();
    assert_eq!(net.take(c5), [Response::Refused(Refusal::Full)]);
    assert_eq!(net.signaling[&rv].counts().conns, 3);
    // A request on a connection the table does not know is refused.
    let now = net.time;
    let out =
        net.signaling
            .get_mut(&rv)
            .unwrap()
            .request(c5, signal(authority().public(), 1), true, now);
    assert_eq!(out, [(c5, Response::Refused(Refusal::Full))]);
    // Connections that are not attached end when idle; attached ones stay.
    let key = authority();
    net.close(c1);
    let (a, answer) = net.attach(&rv, &key, src(4));
    assert_eq!(answer, Response::Ok);
    net.tick(net.time + 60_000);
    assert_eq!(net.signaling[&rv].counts().conns, 1);
    assert_eq!(net.conns.keys().copied().collect::<Vec<_>>(), [a]);

    // Attached nodes, in all.
    let (mut net, rv) = net_with_nodes(1);
    let (_, answer) = net.attach(&rv, &key, src(1));
    assert_eq!(answer, Response::Ok);
    let (_, answer) = net.attach(&rv, &SecretKey::from_seed(&[70; 32]), src(2));
    assert_eq!(answer, Response::Refused(Refusal::Full));
    // The same node on a new connection takes the place of the old one.
    let (_, answer) = net.attach(&rv, &key, src(3));
    assert_eq!(answer, Response::Ok);
    assert_eq!(net.signaling[&rv].counts().nodes, 1);

    // Signals that wait: for each node, and in all.
    let other = SecretKey::from_seed(&[70; 32]);
    let (mut net, rv) = self::net(SignalLimits {
        pending_per_node: 2,
        pending: 3,
        ..SignalLimits::default()
    });
    net.attach(&rv, &key, src(1));
    net.attach(&rv, &other, src(2));
    let b = open(&mut net, &rv, src(3));
    net.request(b, signal(key.public(), 1));
    net.request(b, signal(key.public(), 2));
    net.request(b, signal(key.public(), 3));
    assert_eq!(net.take(b), [Response::Refused(Refusal::TooMany)]);
    // The same signal again only gives it more time.
    net.request(b, signal(key.public(), 2));
    assert_eq!(net.take(b), NONE);
    net.request(b, signal(other.public(), 1));
    net.request(b, signal(other.public(), 2));
    assert_eq!(net.take(b), [Response::Refused(Refusal::Full)]);
    assert_eq!(net.signaling[&rv].counts().pending, 3);
    // When they end, there is room again.
    net.time += SIGNAL_TIMEOUT;
    net.request(b, signal(other.public(), 2));
    assert_eq!(net.take(b), NONE);
    assert_eq!(net.signaling[&rv].counts().pending, 1);

    // The count of requests per source: at most 1024 sources (or as many
    // as connections), for a minute.
    let (mut net, rv) = self::net(SignalLimits {
        conns: 10,
        ..SignalLimits::default()
    });
    for i in 0..1024u32 {
        let mut source = [0; 16];
        source[..4].copy_from_slice(&i.to_be_bytes());
        let c = open(&mut net, &rv, source);
        net.request(c, signal(key.public(), 1));
        assert_eq!(net.take(c), [Response::Gone]);
        net.close(c);
    }
    assert_eq!(net.signaling[&rv].counts().sources, 1024);
    let c = open(&mut net, &rv, [0xff; 16]);
    net.request(c, signal(key.public(), 1));
    assert_eq!(net.take(c), [Response::Refused(Refusal::TooOften)]);
    net.tick(net.time + 60_000);
    assert_eq!(net.signaling[&rv].counts().sources, 0);
    let c = open(&mut net, &rv, [0xff; 16]);
    net.request(c, signal(key.public(), 1));
    assert_eq!(net.take(c), [Response::Gone]);
}

fn net_with_nodes(nodes: usize) -> (Net, Target) {
    net(SignalLimits {
        nodes,
        ..SignalLimits::default()
    })
}
