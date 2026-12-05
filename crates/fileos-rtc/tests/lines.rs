// SPDX-License-Identifier: AGPL-3.0-only

//! Lines between nodes, and from browsers by signaling: the checks of the
//! fingerprint proofs, the fixed channels, the limits and the dead-line
//! policy. Every test runs in memory with virtual time.

mod common;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use common::*;
use fileos_id::fingerprint::{FingerprintProof, to_sdp};
use fileos_id::reach::{Candidate, CandidateKind};
use fileos_id::rendezvous::SignalPayload;
use fileos_rtc::{ConnPolicy, Link, MAX_DATAGRAM, Out, Why};
use fileos_wire::{CONTENT, CONTROL, MAX_FRAME, SIGNAL, TREE};

#[test]
fn two_nodes_connect_through_signaling_and_open_every_fixed_channel() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    assert_eq!(w.node(a).connected(), vec![(la, Some(kb))]);
    assert_eq!(w.node(b).connected(), vec![(lb, Some(ka))]);
    // Each saw the node hello of the other, bound to the line.
    assert_eq!(w.node(a).hellos(), vec![(la, kb)]);
    assert_eq!(w.node(b).hellos(), vec![(lb, ka)]);
    // CONTROL is for this crate only.
    assert!(!w.node(a).conns.send(la, CONTROL, b"no"));
    for channel in [TREE, CONTENT, SIGNAL] {
        let ping = format!("ping {channel}");
        let pong = format!("pong {channel}");
        assert!(w.node(a).conns.send(la, channel, ping.as_bytes()));
        assert!(w.node(b).conns.send(lb, channel, pong.as_bytes()));
    }
    w.run_for(Duration::from_millis(200));
    for channel in [TREE, CONTENT, SIGNAL] {
        assert_eq!(
            w.node(b).got(lb, channel),
            format!("ping {channel}").into_bytes()
        );
        assert_eq!(
            w.node(a).got(la, channel),
            format!("pong {channel}").into_bytes()
        );
    }
    // An exchange opens in band, and the other end sees it open.
    let channel = w.node(a).conns.open_exchange(la).expect("an exchange");
    assert!(channel > SIGNAL);
    w.run_for(Duration::from_millis(100));
    assert!(w.node(b).log.iter().any(|(_, o)| matches!(o,
        Out::Opened { link, channel: c } if *link == lb && *c == channel)));
    assert!(w.node(a).conns.send(la, channel, b"GET /"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(b).got(lb, channel), b"GET /");
    assert!(w.node(a).conns.close_channel(la, channel));
    w.run_for(Duration::from_millis(100));
    assert!(w.node(b).log.iter().any(|(_, o)| matches!(o,
        Out::ChannelClosed { link, channel: c } if *link == lb && *c == channel)));
    println!("lines up and used after {:?}", w.elapsed());
}

#[test]
fn a_forged_fingerprint_proof_is_refused_before_accept() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    let now = w.now;
    let (link, offer) = w.node(a).conns.connect(now, kb).unwrap();

    // An offer with a forged signature: refused, and no line is made.
    let SignalPayload::Offer {
        sdp,
        proof: Some(proof),
    } = offer.clone()
    else {
        panic!("an offer with a proof");
    };
    let forged = SignalPayload::Offer {
        sdp: sdp.clone(),
        proof: Some(forge(&proof)),
    };
    w.node(b)
        .conns
        .on_signal(now, Some(ka), forged)
        .unwrap_err();
    assert_eq!(w.node(b).conns.stats().lines, 0);

    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    let SignalPayload::Answer { sdp, proof } = answer.clone() else {
        panic!("an answer");
    };
    // A forged answer, and an answer with another fingerprint in its SDP
    // (a relay that puts its own in): refused, and the offer still waits.
    let other = to_sdp(&identity(2).fingerprint());
    let mine = to_sdp(&identity(1).fingerprint());
    for bad in [
        SignalPayload::Answer {
            sdp: sdp.clone(),
            proof: forge(&proof),
        },
        SignalPayload::Answer {
            sdp: sdp.replace(&mine, &other),
            proof: proof.clone(),
        },
        // An old proof, from a day ago.
        SignalPayload::Answer {
            sdp: sdp.clone(),
            proof: FingerprintProof::sign(
                &key(2),
                proof.sha256,
                proof.ufrag.clone(),
                UNIX - 24 * 3600 * 1000,
            )
            .unwrap(),
        },
    ] {
        w.node(a).conns.on_signal(now, Some(kb), bad).unwrap_err();
    }
    // The real answer still works: the offer was not used up.
    w.node(a).known.push(kb);
    w.node(b).known.push(ka);
    w.node(a).conns.on_signal(now, Some(kb), answer).unwrap();
    assert!(w.run_until(Duration::from_secs(5), |w| admitted(w.node(a))));
    assert_eq!(w.node(a).connected(), vec![(link, Some(kb))]);
}

#[test]
fn a_proof_for_another_node_is_refused() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    let c = w.add_node(3, identity(2), ConnPolicy::default());
    let (ka, kb, kc) = (key(1).public(), key(2).public(), key(3).public());
    let now = w.now;
    let (_, offer) = w.node(a).conns.connect(now, kb).unwrap();

    // The offer comes from A, but signaling says it is from C.
    w.node(b)
        .conns
        .on_signal(now, Some(kc), offer.clone())
        .unwrap_err();
    assert_eq!(w.node(b).conns.stats().lines, 0);

    // C answers in place of B (a relay sent the offer to C), with a good
    // proof of C: A asked for B, so it is refused, from whoever it comes.
    let answer = w
        .node(c)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    assert_eq!(answer.check(UNIX).unwrap(), Some(kc));
    w.node(a)
        .conns
        .on_signal(now, Some(kc), answer.clone())
        .unwrap_err();
    w.node(a)
        .conns
        .on_signal(now, Some(kb), answer.clone())
        .unwrap_err();
    w.node(a).conns.on_signal(now, None, answer).unwrap_err();
    w.run_for(Duration::from_secs(1));
    assert_eq!(w.node(a).connected().len(), 0);
}

#[test]
fn a_peer_with_another_certificate_fails_dtls() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let mallory = w.add_browser(3);
    let kb = key(2).public();
    let now = w.now;
    let (link, offer) = w.node(a).conns.connect(now, kb).unwrap();
    let SignalPayload::Offer { sdp, .. } = offer else {
        panic!("an offer");
    };
    // Mallory answers with its own certificate, but writes B's fingerprint
    // in the SDP, with a good proof of B for it (a stolen signature).
    let answer = w.browser(mallory).answer(now, &sdp);
    let real = to_sdp(&w.browser(mallory).fingerprint);
    let b_fingerprint = identity(1).fingerprint();
    let answer = answer.replace(&real, &to_sdp(&b_fingerprint));
    let ufrag = w.browser(mallory).ufrag();
    let proof = FingerprintProof::sign(&key(2), b_fingerprint, Some(ufrag), UNIX + 60_000).unwrap();
    let payload = SignalPayload::Answer { sdp: answer, proof };
    // The proof checks, so the answer is taken...
    w.node(a).conns.on_signal(now, Some(kb), payload).unwrap();
    // ...but DTLS sees another certificate, and the line closes.
    let closed = w.run_until(Duration::from_secs(20), |w| {
        w.node(a).closed(link).is_some()
    });
    assert!(closed, "the line closes");
    let why = w.node(a).closed(link).unwrap().clone();
    assert!(
        matches!(&why, Why::Stack(text) if text.contains("fingerprint")),
        "{why:?}"
    );
    assert!(w.node(a).connected().is_empty(), "never connected");
}

/// A browser offer has no proof of a node. A node that takes only nodes
/// (`unknown_peers: false`) refuses it; the default policy (an authority)
/// takes it, and the line gives `Connected { node: None }`. The hello
/// decides who gets in (see `tests/hello.rs`).
#[test]
fn a_browser_style_offer_with_no_node_key_gives_connected_with_node_none() {
    let mut w = World::new();
    let nodes_only = w.add_node(
        1,
        identity(0),
        ConnPolicy {
            unknown_peers: false,
            ..ConnPolicy::default()
        },
    );
    let browser = w.add_browser(3);
    let offer = w.browser(browser).offer();
    let now = w.now;
    w.node(nodes_only)
        .conns
        .on_signal(now, None, offer)
        .unwrap_err();
    assert_eq!(w.node(nodes_only).conns.stats().lines, 0);

    let mut w2 = World::new();
    let node = w2.add_node(2, identity(1), ConnPolicy::default());
    let browser = w2.add_browser(3);
    let link = browser_by_signaling(&mut w2, node, browser);
    assert_eq!(w2.node(node).connected(), vec![(link, None)]);
    // The fingerprints are the two that DTLS saw.
    let fingerprints = w2.node(node).log.iter().find_map(|(_, o)| match o {
        Out::Connected { local, remote, .. } => Some((*local, *remote)),
        _ => None,
    });
    let b = w2.browser(browser).fingerprint;
    assert_eq!(fingerprints, Some((identity(1).fingerprint(), b)));
}

/// A pattern that says where each byte was in the stream.
fn pattern(at: usize, len: usize) -> Vec<u8> {
    (at..at + len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn eight_mib_go_through_a_channel_with_backpressure() {
    const TOTAL: usize = 8 * 1024 * 1024;
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    // A line of 100 Mbit/s with a queue of 50 ms, and 10 ms each way.
    w.bottlenecks.insert(
        addr(1),
        Bottleneck {
            rate: 12_500_000,
            queue: Duration::from_millis(50),
        },
    );
    let mut sent = 0;
    let mut refused = 0;
    let started = w.now;
    let done = w.run_until(Duration::from_secs(60), |w| {
        while sent < TOTAL {
            let len = MAX_FRAME.min(TOTAL - sent);
            if w.node(a).conns.send(la, CONTENT, &pattern(sent, len)) {
                sent += len;
            } else {
                refused += 1;
                break;
            }
        }
        let got: usize = w
            .node(b)
            .log
            .iter()
            .map(|(_, o)| match o {
                Out::Data { bytes, .. } => bytes.len(),
                _ => 0,
            })
            .sum();
        got == TOTAL
    });
    assert!(done, "8 MiB in 60 s");
    let time = w.now - started;
    let got = w.node(b).got(lb, CONTENT);
    assert_eq!(got.len(), TOTAL);
    assert!(got == pattern(0, TOTAL), "every byte, in order");
    assert!(refused > 0, "the send buffer said no: backpressure");
    let writable = w
        .node(a)
        .log
        .iter()
        .filter(|(_, o)| matches!(o, Out::Writable { .. }))
        .count();
    assert!(writable > 0, "and said when it had room again");
    println!(
        "8 MiB in {time:?} ({:.1} MB/s), {refused} sends refused, {writable} writable",
        TOTAL as f64 / time.as_secs_f64() / 1e6
    );
}

/// Bulk on CONTENT keeps the send buffer full for 10 s, and a small
/// message with its time goes on `channel` every 100 ms. Gives the delays
/// of the small messages, sorted, and the bytes of bulk that came.
fn pings_behind_bulk(channel: u16) -> (Vec<Duration>, usize) {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    // 32 Mbit/s with a queue of 100 ms: the 1 MiB send buffer takes 260 ms
    // to go out.
    w.bottlenecks.insert(
        addr(1),
        Bottleneck {
            rate: 4_000_000,
            queue: Duration::from_millis(100),
        },
    );
    let start = w.now;
    let mut next_ping = start + Duration::from_secs(2);
    w.run_until(Duration::from_secs(10), |w| {
        if w.now >= next_ping && w.now < start + Duration::from_secs(9) {
            let at = (w.now - start).as_micros() as u64;
            let mut ping = vec![0xff; 16];
            ping[..8].copy_from_slice(&at.to_le_bytes());
            if w.node(a).conns.send(la, channel, &ping) {
                next_ping += Duration::from_millis(100);
            }
        }
        // Keep the bulk channel full.
        while w.node(a).conns.send(la, CONTENT, &[7; 16 * 1024]) {}
        false
    });
    let mut delays = Vec::new();
    let mut bulk = 0;
    for (t, o) in &w.node(b).log {
        if let Out::Data {
            link,
            channel: c,
            bytes,
        } = o
            && *link == lb
            && *c == channel
        {
            // Pings are 16 bytes that end in 0xff; bulk is 7s.
            for piece in bytes.chunks(16 * 1024) {
                if piece.len() == 16 && piece[8..] == [0xff; 8] {
                    let at = u64::from_le_bytes(piece[..8].try_into().unwrap());
                    delays.push((*t).checked_sub(Duration::from_micros(at)).unwrap());
                } else {
                    bulk += piece.len();
                }
            }
        } else if let Out::Data {
            channel: CONTENT,
            bytes,
            ..
        } = o
        {
            bulk += bytes.len();
        }
    }
    delays.sort();
    (delays, bulk)
}

#[test]
fn control_messages_are_not_stuck_behind_bulk() {
    let (tree, bulk) = pings_behind_bulk(TREE);
    // The same small messages on the bulk channel itself wait behind it.
    let (behind, _) = pings_behind_bulk(CONTENT);
    let p50 = |d: &[Duration]| d[d.len() / 2];
    let max = |d: &[Duration]| *d.last().unwrap();
    println!(
        "on TREE: {} pings, p50 {:?}, max {:?}; on CONTENT behind the bulk: p50 {:?}, max {:?}; \
         {:.2} MB/s of bulk",
        tree.len(),
        p50(&tree),
        max(&tree),
        p50(&behind),
        max(&behind),
        bulk as f64 / 1e6 / 10.0
    );
    assert_eq!(tree.len(), 70, "every ping came");
    assert!(bulk > 20_000_000, "the bulk moved: {bulk}");
    // The bottleneck queue alone is 100 ms, and the line 10 ms.
    assert!(max(&tree) < Duration::from_millis(250));
    assert!(p50(&behind) > p50(&tree) * 2);
}

#[test]
fn a_datagram_over_2000_bytes_is_dropped() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let now = w.now;
    let from = addr(2);
    let to = addr(1);
    // A DTLS application data record that says it is large.
    for len in [MAX_DATAGRAM + 1, 9000, 65_507] {
        let mut big = vec![0x41; len];
        big[..3].copy_from_slice(&[23, 0xfe, 0xfd]);
        w.node(a).conns.datagram(now, from, to, false, &big);
    }
    assert_eq!(w.node(a).conns.stats().oversized, 3);
    let mut at_limit = vec![0x41; MAX_DATAGRAM];
    at_limit[..3].copy_from_slice(&[23, 0xfe, 0xfd]);
    w.node(a).conns.datagram(now, from, to, false, &at_limit);
    assert_eq!(w.node(a).conns.stats().oversized, 3);
    // The line still works.
    assert!(w.node(b).conns.send(lb, TREE, b"still here"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(a).got(la, TREE), b"still here");
    assert!(w.node(a).closed(la).is_none());
}

#[test]
fn a_panic_inside_str0m_closes_only_that_peer() {
    let mut w = World::new();
    let hub = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    let c = w.add_node(3, identity(2), ConnPolicy::default());
    let k = [key(1).public(), key(2).public(), key(3).public()];
    w.node(hub).known.extend([k[1], k[2]]);
    w.node(b).known.push(k[0]);
    w.node(c).known.push(k[0]);
    let now = w.now;
    for (other, kother) in [(b, k[1]), (c, k[2])] {
        let (_, offer) = w.node(hub).conns.connect(now, kother).unwrap();
        let answer = w
            .node(other)
            .conns
            .on_signal(now, Some(k[0]), offer)
            .unwrap()
            .unwrap();
        w.node(hub)
            .conns
            .on_signal(now, Some(kother), answer)
            .unwrap();
    }
    assert!(w.run_until(Duration::from_secs(5), |w| w.node(hub).hellos().len() == 2));
    let lines = w.node(hub).connected();
    let (to_b, to_c) = (lines[0].0, lines[1].0);
    let to_b = if lines[0].1 == Some(k[1]) { to_b } else { to_c };
    let to_c = if to_b == lines[0].0 {
        lines[1].0
    } else {
        lines[0].0
    };

    w.node(hub).conns.dangerously_panic_in_str0m(to_b);
    w.flush();
    let why = w.node(hub).closed(to_b).cloned();
    assert!(
        matches!(&why, Some(Why::Stack(t)) if t.contains("panic")),
        "{why:?}"
    );
    assert_eq!(w.node(hub).conns.stats().lines, 1);
    assert!(w.node(hub).conns.send(to_c, TREE, b"the other line works"));
    w.run_for(Duration::from_millis(100));
    let lc = w.node(c).connected()[0].0;
    assert_eq!(w.node(c).got(lc, TREE), b"the other line works");
    assert!(w.node(hub).closed(to_c).is_none());
}

#[test]
fn a_session_stuck_in_checking_is_closed() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    let now = w.now;
    // No answer ever comes to this offer.
    let (lonely, _) = w.node(a).conns.connect(now, key(9).public()).unwrap();
    // This one is answered, but no packet gets through.
    let (blocked, offer) = w.node(a).conns.connect(now, kb).unwrap();
    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    w.node(a).conns.on_signal(now, Some(kb), answer).unwrap();
    w.drop = Box::new(|_| true);
    let done = w.run_until(Duration::from_secs(60), |w| {
        w.node(a).closed(lonely).is_some() && w.node(a).closed(blocked).is_some()
    });
    assert!(done);
    let at = |w: &mut World, link| {
        w.node(a)
            .log
            .iter()
            .find_map(|(t, o)| matches!(o, Out::Closed { link: l, .. } if *l == link).then_some(*t))
            .unwrap()
    };
    for link in [lonely, blocked] {
        let t = at(&mut w, link);
        let why = w.node(a).closed(link).unwrap().clone();
        assert!(matches!(why, Why::Dead(_)), "{why:?}");
        assert!(
            t >= Duration::from_secs(30) && t < Duration::from_secs(31),
            "closed at {t:?}"
        );
    }
    assert_eq!(w.node(a).conns.stats().lines, 0);
}

#[test]
fn a_dead_line_gives_closed_within_the_policy_time() {
    // With the policy: the other end goes away (every packet is lost).
    let policy = ConnPolicy::default();
    let limit = policy.disconnected + Duration::from_secs(30);
    let (mut w, a, b, la, lb) = two_nodes(policy);
    let cut = w.elapsed();
    w.drop = Box::new(|_| true);
    let closed = w.run_until(Duration::from_secs(600), |w| {
        w.node(a).closed(la).is_some() && w.node(b).closed(lb).is_some()
    });
    assert!(closed, "both ends close");
    let when = w
        .node(a)
        .log
        .iter()
        .find_map(|(t, o)| matches!(o, Out::Closed { .. }).then(|| t.saturating_sub(cut)));

    let why = w.node(a).closed(la).unwrap().clone();
    println!("with the policy: closed {when:?} after the cut, {why:?}");
    assert!(matches!(why, Why::Dead(_)), "{why:?}");
    assert!(when.unwrap() <= limit, "{when:?}");

    // As str0m is with no policy: no Closed in 600 s.
    let none = ConnPolicy {
        checking: Duration::from_hours(87600),
        disconnected: Duration::from_hours(87600),
        dtls: Duration::from_hours(87600),
        sctp_max_retransmissions: None,
        sctp_max_init_retransmits: None,
        ..ConnPolicy::default()
    };
    let (mut w, a, b, la, lb) = two_nodes(none);
    w.drop = Box::new(|_| true);
    let closed = w.run_until(Duration::from_secs(600), |w| {
        w.node(a).closed(la).is_some() || w.node(b).closed(lb).is_some()
    });
    assert!(!closed, "str0m alone never closes a dead line");
}

#[test]
fn a_hostile_peer_stays_inside_the_memory_limits() {
    let policy = ConnPolicy {
        unknown_peers: true,
        ..ConnPolicy::default()
    };
    let held_limit = policy.held_before_admit;
    let max_exchanges = policy.max_exchanges;

    // 1. Data before the hello: held up to the limit, then the line closes.
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy.clone());
    let hostile = w.add_browser(2);
    let link = browser_by_signaling(&mut w, node, hostile);
    let mut most_held = 0;
    let mut sent = 0usize;
    w.run_until(Duration::from_secs(5), |w| {
        while w.browser(hostile).send(CONTENT, &[1; 16 * 1024]) {
            sent += 16 * 1024;
        }
        most_held = most_held.max(w.node(node).conns.stats().held_bytes);
        w.node(node).closed(link).is_some()
    });
    let why = w.node(node).closed(link).cloned();
    println!("held at most {most_held} bytes of {sent} sent before the hello: {why:?}");
    assert!(most_held <= held_limit);
    assert!(
        matches!(&why, Some(Why::Local { code, .. }) if *code == fileos_wire::close::PROTOCOL),
        "{why:?}"
    );
    assert!(
        !w.node(node)
            .log
            .iter()
            .any(|(_, o)| matches!(o, Out::Data { .. }))
    );

    // 2. Many exchanges, and many messages, from a line that is let in.
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy.clone());
    let hostile = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(hostile).device = Some(device);
    let link = browser_by_signaling(&mut w, node, hostile);
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(hostile).welcomed()));
    for _ in 0..(max_exchanges + 100) {
        w.browser(hostile)
            .rtc
            .direct_api()
            .create_data_channel(str0m::channel::ChannelConfig {
                label: "exchange".into(),
                ..Default::default()
            });
    }
    // And channels with labels this end does not know.
    for _ in 0..50 {
        w.browser(hostile)
            .rtc
            .direct_api()
            .create_data_channel(str0m::channel::ChannelConfig {
                label: "bogus".into(),
                ..Default::default()
            });
    }
    w.run_for(Duration::from_secs(3));
    let opened = w
        .node(node)
        .log
        .iter()
        .filter(|(_, o)| matches!(o, Out::Opened { link: l, .. } if *l == link))
        .count();
    println!("{opened} exchanges opened of {} asked", max_exchanges + 150);
    assert_eq!(opened, max_exchanges);
    assert!(w.node(node).closed(link).is_none());
}

#[test]
fn one_socket_serves_many_peers() {
    let mut w = World::new();
    let hub = w.add_node(
        1,
        identity(0),
        ConnPolicy {
            unknown_peers: true,
            ..ConnPolicy::default()
        },
    );
    let mut browsers = Vec::new();
    for n in 0..20u8 {
        let b = w.add_browser(10 + n);
        let device = key(100 + n);
        w.node(hub).known.push(device.public());
        w.browser(b).device = Some(device);
        browsers.push((b, browser_by_signaling(&mut w, hub, b)));
    }
    let others: Vec<usize> = (0..3u8)
        .map(|n| w.add_node(2 + n, identity(1 + usize::from(n)), ConnPolicy::default()))
        .collect();
    let khub = key(1).public();
    for (n, &other) in others.iter().enumerate() {
        let kother = key(2 + n as u8).public();
        w.node(hub).known.push(kother);
        w.node(other).known.push(khub);
        let now = w.now;
        let (_, offer) = w.node(hub).conns.connect(now, kother).unwrap();
        let answer = w
            .node(other)
            .conns
            .on_signal(now, Some(khub), offer)
            .unwrap()
            .unwrap();
        w.node(hub)
            .conns
            .on_signal(now, Some(kother), answer)
            .unwrap();
    }
    assert!(w.run_until(Duration::from_secs(5), |w| w.node(hub).hellos().len() == 23));
    // Every line to the one address of the hub works, and data goes to the
    // right line.
    for (b, _) in &browsers {
        let text = format!("from {b}");
        assert!(w.browser(*b).send(TREE, text.as_bytes()));
    }
    for (link, _) in w.node(hub).connected() {
        let text = format!("to {link}");
        assert!(w.node(hub).conns.send(link, TREE, text.as_bytes()));
    }
    w.run_for(Duration::from_millis(200));
    for (b, link) in &browsers {
        assert_eq!(
            w.node(hub).got(*link, TREE),
            format!("from {b}").into_bytes()
        );
        assert_eq!(
            w.browser(*b).data,
            vec![(TREE, format!("to {link}").into_bytes())]
        );
    }
    for &other in &others {
        let (l, _) = w.node(other).connected()[0];
        assert!(w.node(other).got(l, TREE).starts_with(b"to "));
    }
    let stats = w.node(hub).conns.stats();
    assert_eq!(stats.lines, 23);
    assert_eq!(stats.unrouted, 0);
}

#[test]
fn ice_tcp_candidates_work() {
    let mut w = World::new();
    let node = w.add_node(
        1,
        identity(0),
        ConnPolicy {
            unknown_peers: true,
            ..ConnPolicy::default()
        },
    );
    let tcp_addr = addr(1);
    let lines = w.node(node).conns.add_local(Candidate {
        kind: CandidateKind::Host,
        addr: tcp_addr,
        tcp: true,
    });
    assert!(
        lines[0].contains("tcp") && lines[0].contains("tcptype passive"),
        "{lines:?}"
    );
    let now = w.now;
    w.ends.push(End::Browser(Box::new(Browser::tcp(2, now))));
    let browser = w.ends.len() - 1;
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device);
    let link = browser_by_signaling(&mut w, node, browser);
    assert!(w.run_until(Duration::from_secs(5), |w| w.browser(browser).welcomed()));
    let tcp_before = w.tcp;
    assert!(w.browser(browser).send(TREE, b"over tcp"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).got(link, TREE), b"over tcp");
    assert!(w.tcp > tcp_before);
    assert!(w.tcp > 10, "the line runs on TCP: {} packets", w.tcp);
}

/// One run of two seeded nodes: what they said and when.
fn seeded_run(seed: u64) -> (String, Vec<String>) {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    w.node(a).conns.dangerously_seed(seed);
    w.node(b).conns.dangerously_seed(seed + 1);
    let (ka, kb) = (key(1).public(), key(2).public());
    w.node(a).known.push(kb);
    w.node(b).known.push(ka);
    let now = w.now;
    let (la, offer) = w.node(a).conns.connect(now, kb).unwrap();
    let SignalPayload::Offer { sdp, .. } = &offer else {
        panic!()
    };
    let sdp = sdp.clone();
    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    w.node(a).conns.on_signal(now, Some(kb), answer).unwrap();
    w.drop = {
        let mut n = 0u64;
        Box::new(move |_| {
            n += 1;
            n.is_multiple_of(7)
        })
    };
    assert!(w.run_until(Duration::from_secs(20), |w| {
        admitted(w.node(a)) && admitted(w.node(b))
    }));
    for i in 0..50u32 {
        w.node(a)
            .conns
            .send(la, CONTENT, &pattern(i as usize, 30_000));
    }
    w.run_for(Duration::from_secs(5));
    let mut trace = Vec::new();
    for i in [a, b] {
        for (t, o) in &w.node(i).log {
            let what = match o {
                Out::Data {
                    link,
                    channel,
                    bytes,
                } => format!("data {link} {channel} {}", bytes.len()),
                other => format!("{other:?}"),
            };
            trace.push(format!("{i} {t:?} {what}"));
        }
    }
    (sdp, trace)
}

#[test]
fn the_same_seed_gives_the_same_run() {
    let (offer1, run1) = seeded_run(7);
    let (offer2, run2) = seeded_run(7);
    let (offer3, run3) = seeded_run(8);
    assert_eq!(offer1, offer2, "the same offer, byte for byte");
    assert_eq!(run1, run2, "the same events at the same times");
    assert!(run1.len() > 20, "{}", run1.len());
    assert_ne!(offer1, offer3, "another seed gives another run");
    let _ = run3;
}

/// Reads the fuzz input as small operations, as the spike's fuzz targets
/// did.
struct Ops<'a>(&'a [u8]);

impl<'a> Ops<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b
    }
}

/// The datagram target of the spike, on a line between two nodes: raw
/// datagrams of any size to B, time, messages, and A's real packets cut,
/// split, joined or changed. Gives whether the line still works.
fn fuzz_datagram(data: &[u8]) -> bool {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let (from, to) = (addr(1), addr(2));
    let mut ops = Ops(data);
    let mut only_raw = true;
    for _ in 0..64 {
        let Some(op) = ops.u8() else { break };
        let now = w.now;
        match op % 6 {
            0 | 5 => {
                let n = ops.u16().unwrap_or(0) as usize;
                let mut bytes = ops.bytes(n).to_vec();
                if bytes.len() < n && !bytes.is_empty() {
                    bytes = bytes.iter().cycle().take(n).copied().collect();
                }
                w.node(b).conns.datagram(now, from, to, op % 6 == 5, &bytes);
            }
            1 => {
                // The spike put SCTP bytes into A's DTLS with a crypto
                // provider that it controlled; our ring provider has no such
                // hook. A sends them as a message instead.
                only_raw = false;
                let n = ops.u16().unwrap_or(0) as usize % 4096;
                let bytes = ops.bytes(n).to_vec();
                w.node(a).conns.send(la, TREE, &bytes);
            }
            2 => {
                let ms = u64::from(ops.u8().unwrap_or(0)) * 50;
                w.run_for(Duration::from_millis(ms));
            }
            3 => {
                only_raw = false;
                let n = ops.u16().unwrap_or(0) as usize * 8;
                w.node(a)
                    .conns
                    .send(la, CONTENT, &vec![0x5a; n.min(MAX_FRAME)]);
            }
            _ => {
                only_raw = false;
                let n = ops.u16().unwrap_or(1) as usize;
                let tap: Rc<RefCell<Vec<Packet>>> = Rc::default();
                let t = Rc::clone(&tap);
                w.drop = Box::new(move |p| {
                    if p.from == from {
                        t.borrow_mut().push(p.clone());
                        true
                    } else {
                        false
                    }
                });
                w.node(a)
                    .conns
                    .send(la, TREE, &vec![0xa5; n.min(MAX_FRAME)]);
                w.flush();
                w.drop = Box::new(|_| false);
                let how = ops.u8().unwrap_or(0);
                let at = ops.u16().unwrap_or(0) as usize;
                let flip = ops.u8().unwrap_or(1) | 1;
                for p in tap.take() {
                    let t = p.bytes;
                    let cut = at % (t.len() + 1);
                    let mut out = Vec::new();
                    match how % 5 {
                        0 => out.push(t[..cut].to_vec()),
                        1 => {
                            out.push(t[..cut].to_vec());
                            out.push(t[cut..].to_vec());
                        }
                        2 => out.push([t.clone(), t.clone()].concat()),
                        3 => {
                            let mut f = t.clone();
                            if !f.is_empty() {
                                let i = cut.min(f.len() - 1);
                                f[i] ^= flip;
                            }
                            out.push(f);
                        }
                        _ => {
                            out.push(t.clone());
                            out.push(t);
                        }
                    }
                    for bytes in out {
                        w.node(b).conns.datagram(now, from, to, false, &bytes);
                    }
                }
            }
        }
        w.flush();
        if w.node(b).closed(lb).is_some() {
            break;
        }
    }
    let works = w.node(a).conns.send(la, TREE, b"still there?")
        && w.run_until(Duration::from_secs(10), |w| {
            w.node(b).got(lb, TREE).ends_with(b"still there?")
        });
    assert!(works || !only_raw, "raw datagrams alone closed the line");
    works
}

fn corpus(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus")
        .join(target);
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(path).unwrap())
        })
        .collect();
    files.sort();
    files
}

#[test]
fn the_fuzz_corpus_does_not_panic() {
    let datagrams = corpus("datagram");
    assert_eq!(datagrams.len(), 6);
    for (name, data) in datagrams {
        let works = fuzz_datagram(&data);
        println!("datagram/{name}: the line works after it: {works}");
    }

    let offers = corpus("sdp_offer");
    assert_eq!(offers.len(), 3);
    for (name, data) in offers {
        let mut w = World::new();
        let node = w.add_node(
            1,
            identity(0),
            ConnPolicy {
                unknown_peers: true,
                ..ConnPolicy::default()
            },
        );
        let sdp = String::from_utf8(data.clone()).unwrap();
        let now = w.now;
        let got =
            w.node(node)
                .conns
                .on_signal(now, None, SignalPayload::Offer { sdp, proof: None });
        if let Ok(Some(SignalPayload::Answer { sdp, .. })) = &got {
            // Our own answer can be read again.
            str0m::change::SdpAnswer::from_sdp_string(sdp).unwrap();
        }
        println!(
            "sdp_offer/{name}: {}",
            if got.is_ok() { "answered" } else { "refused" }
        );
        // And every cut of the offer is refused or answered, never a panic.
        let text = String::from_utf8_lossy(&data).into_owned();
        for cut in (0..text.len()).step_by(7) {
            if text.is_char_boundary(cut) {
                let offer = SignalPayload::Offer {
                    sdp: text[..cut].to_owned(),
                    proof: None,
                };
                let _ = w.node(node).conns.on_signal(now, None, offer);
            }
        }
    }

    let frames = corpus("channel_data");
    assert_eq!(frames.len(), 2);
    let (mut w, _, b, _, lb) = two_nodes(ConnPolicy::default());
    for (name, data) in frames {
        // RFC 4571 frames, as they come on a TCP connection, in pieces.
        let mut buf = Vec::new();
        let now = w.now;
        for piece in data.chunks(97) {
            buf.extend_from_slice(piece);
            while buf.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                if buf.len() < 2 + len {
                    break;
                }
                let packet: Vec<u8> = buf.drain(..2 + len).skip(2).collect();
                w.node(b)
                    .conns
                    .datagram(now, addr(1), addr(2), true, &packet);
            }
        }
        println!("channel_data/{name}: done");
    }
    w.run_for(Duration::from_millis(100));
    assert!(w.node(b).closed(lb).is_none());
}

#[test]
fn candidates_trickle_to_a_line_that_connects() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let b = w.add_node(2, identity(1), ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    w.node(a).known.push(kb);
    w.node(b).known.push(ka);
    let now = w.now;
    let (_, offer) = w.node(a).conns.connect(now, kb).unwrap();
    // A learns one more address before the answer: it goes out as a signal.
    let extra = Candidate {
        kind: CandidateKind::Srflx,
        addr: "198.51.100.7:4000".parse().unwrap(),
        tcp: false,
    };
    let lines = w.node(a).conns.add_local(extra);
    assert_eq!(lines.len(), 1);
    let signal = std::iter::from_fn(|| w.node(a).conns.poll()).find_map(|o| match o {
        Out::Signal { to, payload } => Some((to, payload)),
        _ => None,
    });
    let (to, payload) = signal.expect("the new candidate goes out");
    assert_eq!(to, Some(kb));
    // B gets the candidate before the offer: it is kept for the line.
    w.node(b).conns.on_signal(now, Some(ka), payload).unwrap();
    assert_eq!(w.node(b).conns.stats().pending_signals, 1);
    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    assert_eq!(w.node(b).conns.stats().pending_signals, 0);
    w.node(a).conns.on_signal(now, Some(kb), answer).unwrap();
    assert!(w.run_until(Duration::from_secs(5), |w| admitted(w.node(a))
        && admitted(w.node(b))));
}

/// Whether the node let in the line `link` (a known key said hello on it).
fn let_in(node: &Node, link: Link) -> bool {
    node.log
        .iter()
        .any(|(_, o)| matches!(o, Out::Hello { link: l, .. } if *l == link))
}

/// The lines of a node, both ways, carry a message.
fn carries(w: &mut World, a: usize, la: Link, b: usize, lb: Link) {
    let (to_b, to_a) = (format!("to b on {la}"), format!("to a on {lb}"));
    assert!(w.node(a).conns.send(la, TREE, to_b.as_bytes()));
    assert!(w.node(b).conns.send(lb, TREE, to_a.as_bytes()));
    w.run_for(Duration::from_millis(200));
    assert_eq!(w.node(b).got(lb, TREE), to_b.as_bytes());
    assert_eq!(w.node(a).got(la, TREE), to_a.as_bytes());
}

/// B stops and starts again on the same address (nodes keep their ports),
/// while A still has the old line. B connects again at once: the STUN
/// checks of the new line go to it by their ICE credentials, not to the old
/// line by the address, and the old line on A gives its place.
#[test]
fn a_node_that_starts_again_on_the_same_port_connects_at_once() {
    let (mut w, a, b, la, _) = two_nodes(ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    let now = w.now;
    let mut fresh = Node::new(2, identity(1), ConnPolicy::default(), now);
    fresh.known.push(ka);
    w.ends[b] = End::Node(Box::new(fresh));
    let (lb, offer) = w.node(b).conns.connect(now, ka).unwrap();
    let answer = w
        .node(a)
        .conns
        .on_signal(now, Some(kb), offer)
        .unwrap()
        .unwrap();
    w.node(b).conns.on_signal(now, Some(ka), answer).unwrap();
    let start = w.now;
    let up = w.run_until(Duration::from_secs(5), |w| {
        let la2 = w.node(a).connected().get(1).map(|c| c.0);
        let_in(w.node(b), lb) && la2.is_some_and(|l| let_in(w.node(a), l))
    });
    assert!(up, "the new line is up on both ends");
    println!("connected again after {:?}", w.now - start);
    assert!(w.now - start < Duration::from_secs(1));
    let la2 = w.node(a).connected()[1].0;
    assert_eq!(w.node(a).closed(la), Some(&Why::Replaced { by: la2 }));
    assert_eq!(w.node(a).conns.stats().replaced, 1);
    assert_eq!(w.node(a).conns.stats().lines, 1);
    assert!(w.node(b).closed(lb).is_none());
    carries(&mut w, a, la2, b, lb);
}

/// A second line between the same two addresses while the first lives: the
/// datagrams of one address pair can go to one line only, so the new line
/// takes the place of the old one on both ends.
#[test]
fn a_second_line_on_the_same_addresses_takes_the_place_of_the_first() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let (ka, kb) = (key(1).public(), key(2).public());
    let now = w.now;
    let (la2, offer) = w.node(a).conns.connect(now, kb).unwrap();
    let answer = w
        .node(b)
        .conns
        .on_signal(now, Some(ka), offer)
        .unwrap()
        .unwrap();
    w.node(a).conns.on_signal(now, Some(kb), answer).unwrap();
    let up = w.run_until(Duration::from_secs(5), |w| {
        let lb2 = w.node(b).connected().get(1).map(|c| c.0);
        let_in(w.node(a), la2) && lb2.is_some_and(|l| let_in(w.node(b), l))
    });
    assert!(up, "the second line is up on both ends");
    let lb2 = w.node(b).connected()[1].0;
    assert_eq!(w.node(a).closed(la), Some(&Why::Replaced { by: la2 }));
    assert_eq!(w.node(b).closed(lb), Some(&Why::Replaced { by: lb2 }));
    carries(&mut w, a, la2, b, lb2);
}

/// One STUN check with the credentials of a new line (anyone who read its
/// SDP, such as a relay of the signals, can make one), sent from the address
/// of a line that works: the new line takes it, but it does not take the
/// address pair from the old line, because ICE of the new line is not up.
#[test]
fn one_stun_check_does_not_take_the_pair_of_a_working_line() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let (a_addr, b_addr) = (w.node(a).addr, w.node(b).addr);
    let now = w.now;
    // A starts a second line to B; the offer goes only to the relay.
    let (la2, offer) = w.node(a).conns.connect(now, key(2).public()).unwrap();
    let SignalPayload::Offer { sdp, .. } = offer else {
        panic!("an offer");
    };
    let (ufrag, pwd) = ice_creds(&sdp);
    let before = w.node(a).conns.stats().unrouted;
    w.node(a)
        .conns
        .datagram(now, b_addr, a_addr, false, &check(&ufrag, &pwd));
    assert_eq!(
        w.node(a).conns.stats().unrouted,
        before,
        "the new line took the check"
    );
    w.flush();
    assert_eq!(w.node(a).conns.stats().replaced, 0);
    assert!(w.node(a).closed(la).is_none());
    assert!(w.node(a).closed(la2).is_none());
    carries(&mut w, a, la, b, lb);
}

/// An attacker (node 3, with a key of its own and a good fingerprint proof)
/// makes a line to node `a` by signaling; `a` does not let it in, but its
/// ICE and DTLS come up. Gives that line on `a`, and a STUN check that the
/// attacker can make for it: with the ICE user name and password of `a`
/// (from the answer) and its own user name (from its offer).
fn attacker_line(w: &mut World, a: usize) -> (Link, Vec<u8>) {
    let c = w.add_node(3, identity(2), ConnPolicy::default());
    let (ka, kc) = (w.node(a).key.public(), key(3).public());
    let now = w.now;
    let (_, offer) = w.node(c).conns.connect(now, ka).unwrap();
    let SignalPayload::Offer { sdp, .. } = &offer else {
        panic!("an offer");
    };
    let (theirs, _) = ice_creds(sdp);
    let answer = w
        .node(a)
        .conns
        .on_signal(now, Some(kc), offer)
        .unwrap()
        .unwrap();
    let SignalPayload::Answer { sdp, .. } = &answer else {
        panic!("an answer");
    };
    let (ufrag, pwd) = ice_creds(sdp);
    w.node(c).conns.on_signal(now, Some(ka), answer).unwrap();
    let up = w.run_until(Duration::from_secs(5), |w| {
        w.node(a).connected().iter().any(|(_, n)| *n == Some(kc))
    });
    assert!(up, "the line of the attacker is up on a");
    let lc = w
        .node(a)
        .connected()
        .iter()
        .find(|(_, n)| *n == Some(kc))
        .unwrap()
        .0;
    assert!(!let_in(w.node(a), lc), "a does not know the attacker");
    (lc, check_from(&ufrag, &theirs, &pwd))
}

/// The attacker sends one STUN check with the credentials of its own line,
/// with the address of the line of node B as its source. Its line takes
/// the check (the credentials are its), but it is of another node and its
/// ICE never checked that address: the line of B stays, and still works.
#[test]
fn a_line_of_another_node_does_not_take_the_pair_of_a_working_line() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let (a_addr, b_addr) = (w.node(a).addr, w.node(b).addr);
    let (lc, spoofed) = attacker_line(&mut w, a);
    let now = w.now;
    let before = w.node(a).conns.stats().unrouted;
    w.node(a)
        .conns
        .datagram(now, b_addr, a_addr, false, &spoofed);
    assert_eq!(
        w.node(a).conns.stats().unrouted,
        before,
        "the line of the attacker took the check"
    );
    w.run_for(Duration::from_millis(500));
    assert_eq!(w.node(a).conns.stats().replaced, 0);
    assert!(w.node(a).closed(la).is_none(), "{:?}", w.node(a).closed(la));
    assert!(w.node(a).closed(lc).is_none());
    carries(&mut w, a, la, b, lb);
}

/// The same attack on the line of a browser (a device, with no node key):
/// the line stays, and the browser still sends and gets data.
#[test]
fn a_line_of_another_node_does_not_take_the_pair_of_a_browser() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let browser = w.add_browser(2);
    let device = key(7);
    w.node(a).known.push(device.public());
    w.browser(browser).device = Some(device);
    let lb = browser_by_signaling(&mut w, a, browser);
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(browser).welcomed()));
    let (a_addr, b_addr) = (w.node(a).addr, w.browser(browser).addr);
    let (_, spoofed) = attacker_line(&mut w, a);
    let now = w.now;
    let before = w.node(a).conns.stats().unrouted;
    w.node(a)
        .conns
        .datagram(now, b_addr, a_addr, false, &spoofed);
    assert_eq!(
        w.node(a).conns.stats().unrouted,
        before,
        "the line of the attacker took the check"
    );
    w.run_for(Duration::from_millis(500));
    assert_eq!(w.node(a).conns.stats().replaced, 0);
    assert!(w.node(a).closed(lb).is_none(), "{:?}", w.node(a).closed(lb));
    assert!(w.browser(browser).send(TREE, b"from the browser"));
    assert!(w.node(a).conns.send(lb, TREE, b"from the node"));
    w.run_for(Duration::from_millis(200));
    assert_eq!(w.node(a).got(lb, TREE), b"from the browser");
    assert!(
        w.browser(browser)
            .data
            .contains(&(TREE, b"from the node".to_vec()))
    );
}

/// Two bulk channels (CONTENT and an exchange, as a proxy has) fill the
/// bulk part of the send buffer together, while each stays under half of
/// it. `Writable` still comes for both, and then they can send again.
#[test]
fn two_bulk_channels_get_writable() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::default());
    let exchange = w.node(a).conns.open_exchange(la).unwrap();
    w.run_for(Duration::from_millis(200));
    w.bottlenecks.insert(
        addr(1),
        Bottleneck {
            rate: 1_000_000,
            queue: Duration::from_millis(100),
        },
    );
    let chunk = vec![7u8; 16 * 1024];
    let mut sent = 0;
    loop {
        let x = w.node(a).conns.send(la, CONTENT, &chunk);
        let y = w.node(a).conns.send(la, exchange, &chunk);
        sent += usize::from(x) + usize::from(y);
        if !x && !y {
            break;
        }
    }
    let before = w.node(a).log.len();
    let writable = |w: &mut World, channel: u16| {
        w.node(a).log[before..].iter().any(|(_, o)| {
            matches!(o, Out::Writable { link, channel: c } if *link == la && *c == channel)
        })
    };
    let both = w.run_until(Duration::from_secs(10), |w| {
        writable(w, CONTENT) && writable(w, exchange)
    });
    println!(
        "{sent} chunks of 16 KiB were taken; Writable for both after {:?}",
        w.elapsed()
    );
    assert!(both, "a Writable comes for each refused channel");
    assert!(w.node(a).conns.send(la, CONTENT, &chunk));
    assert!(w.node(a).conns.send(la, exchange, &chunk));
    w.run_for(Duration::from_secs(5));
    let got = w.node(b).got(lb, CONTENT).len() + w.node(b).got(lb, exchange).len();
    assert_eq!(got, (sent + 2) * chunk.len(), "every byte came");
}

/// The wall clock is the caller's: the proofs of a node expire by the time
/// given to `Conns::new`, and no clock of the host is read.
#[test]
fn proofs_use_the_wall_clock_of_the_caller() {
    let mut w = World::new();
    let a = w.add_node(1, identity(0), ConnPolicy::default());
    let now = w.now;
    let (_, offer) = w.node(a).conns.connect(now, key(2).public()).unwrap();
    let SignalPayload::Offer {
        proof: Some(proof), ..
    } = offer
    else {
        panic!("an offer with a proof");
    };
    let lifetime = w.node(a).conns.policy().proof_lifetime;
    assert_eq!(proof.expires, UNIX + lifetime.as_millis() as u64);
}
