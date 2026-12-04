// SPDX-License-Identifier: AGPL-3.0-only

//! WebRTC-direct: a browser that knows the address and the fingerprint of a
//! node connects to its ICE-lite listener with no signaling.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use fileos_rtc::direct::UFRAG_PREFIX;
use fileos_rtc::{ConnPolicy, Out};
use fileos_wire::{Kind, TREE};

#[test]
fn a_webrtc_direct_browser_reaches_an_ice_lite_listener() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::rendezvous());
    let browser = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device.clone());
    let (now, node_addr) = (w.now, w.node(node).addr);
    let fingerprint = w.node(node).conns.fingerprint();
    w.browser(browser)
        .direct(now, node_addr, fingerprint, &ufrag(1));
    assert!(w.run_until(Duration::from_secs(5), |w| w.browser(browser).welcomed()));

    let (link, who) = w.node(node).connected()[0];
    assert_eq!(who, None, "a browser has no node key");
    assert!(w.node(node).log.iter().any(|(_, o)| matches!(o,
        Out::Hello { link: l, kind: Kind::Device, key } if *l == link && *key == device.public())));
    // The node read the browser's real fingerprint after DTLS.
    let b = w.browser(browser).fingerprint;
    assert!(w.node(node).log.iter().any(|(_, o)| matches!(o,
        Out::Connected { remote, .. } if *remote == b)));
    // Data both ways.
    assert!(w.browser(browser).send(TREE, b"hello node"));
    assert!(w.node(node).conns.send(link, TREE, b"hello browser"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).got(link, TREE), b"hello node");
    assert_eq!(
        w.browser(browser).data,
        vec![(TREE, b"hello browser".to_vec())]
    );
    println!("WebRTC-direct up and let in after {:?}", w.elapsed());
}

#[test]
fn a_direct_browser_with_a_wrong_fingerprint_fails() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::rendezvous());
    let browser = w.add_browser(2);
    let (now, node_addr) = (w.now, w.node(node).addr);
    // The browser was given another node's fingerprint.
    w.browser(browser)
        .direct(now, node_addr, identity(1).fingerprint(), &ufrag(1));
    w.run_for(Duration::from_secs(5));
    assert!(!w.browser(browser).connected);
    assert!(w.browser(browser).closed, "the browser ends the handshake");
    assert_eq!(w.node(node).connected().len(), 0, "never connected");
}

#[test]
fn a_node_with_no_direct_policy_makes_no_session() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::default());
    let browser = w.add_browser(2);
    let (now, node_addr) = (w.now, w.node(node).addr);
    let fingerprint = w.node(node).conns.fingerprint();
    w.browser(browser)
        .direct(now, node_addr, fingerprint, &ufrag(1));
    w.run_for(Duration::from_secs(3));
    let stats = w.node(node).conns.stats();
    assert_eq!(stats.lines, 0);
    assert!(stats.unrouted > 0);
}

#[test]
fn a_direct_session_flood_is_capped() {
    let policy = ConnPolicy::rendezvous();
    let (max_direct, max_unadmitted) = (policy.max_direct, policy.max_unadmitted);
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let node_addr = w.node(node).addr;
    let now = w.now;
    // Checks that are not good make no session: another prefix, too short,
    // a bad signature.
    for (n, bytes) in [
        check(
            "someone+aaaaaaaaaaaaaaaaaaaa",
            "someone+aaaaaaaaaaaaaaaaaaaa",
        ),
        check("fileos+short", "fileos+short"),
        check(&ufrag(1), "not the password"),
    ]
    .into_iter()
    .enumerate()
    {
        let from = SocketAddr::from(([10, 1, 0, n as u8], 5000));
        w.node(node)
            .conns
            .datagram(now, from, node_addr, false, &bytes);
    }
    assert_eq!(w.node(node).conns.stats().lines, 0);

    // A flood of good first checks from 1000 addresses (they need no way
    // back, so the addresses can be lies). The cap holds: the newest takes
    // the place of the oldest, which has no DTLS.
    for i in 0..1000u32 {
        let ours = format!("{UFRAG_PREFIX}{i:020}");
        let from = SocketAddr::from(([10, 2, (i >> 8) as u8, i as u8], 5000));
        w.node(node)
            .conns
            .datagram(now, from, node_addr, false, &check(&ours, &ours));
    }
    w.flush();
    let stats = w.node(node).conns.stats();
    println!("after 1000 first checks: {stats:?}");
    assert_eq!(stats.direct_unadmitted, max_direct);
    assert!(stats.unadmitted <= max_unadmitted);
    assert_eq!(stats.evicted, 1000 - max_direct as u64);
    assert_eq!(stats.refused, 0);

    // They never finish: the policy takes them away, sooner than a line
    // made by signaling.
    let direct_dtls = w.node(node).conns.policy().direct_dtls;
    w.run_for(direct_dtls + Duration::from_secs(1));
    assert_eq!(w.node(node).conns.stats().lines, 0);
}

/// A flood of spoofed first checks goes on while a real browser connects:
/// `per_round` new sessions every `every`, from new addresses each time.
/// Gives whether the browser got in within 5 s, and how many sessions the
/// flood made.
fn browser_during_flood(per_round: u32, every: Duration) -> (bool, u32) {
    let policy = ConnPolicy::rendezvous();
    let max_direct = policy.max_direct;
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let node_addr = w.node(node).addr;
    let mut sent = 0u32;
    let mut flood = |w: &mut World, n: u32| {
        let now = w.now;
        for _ in 0..n {
            let ours = format!("{UFRAG_PREFIX}{sent:020}");
            let from = SocketAddr::from(([10, 3, (sent >> 8) as u8, sent as u8], 6000));
            w.node(node)
                .conns
                .datagram(now, from, node_addr, false, &check(&ours, &ours));
            sent += 1;
        }
    };
    // The cap is full before the browser comes.
    flood(&mut w, max_direct as u32);
    assert_eq!(w.node(node).conns.stats().direct_unadmitted, max_direct);

    let browser = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device);
    let fingerprint = w.node(node).conns.fingerprint();
    let now = w.now;
    w.browser(browser)
        .direct(now, node_addr, fingerprint, &ufrag(2));
    let mut next = w.now + every;
    let mut most = 0;
    let welcomed = w.run_until(Duration::from_secs(5), |w| {
        while w.now >= next {
            flood(w, per_round);
            next += every;
        }
        most = most.max(w.node(node).conns.stats().direct_unadmitted);
        w.browser(browser).welcomed()
    });
    let stats = w.node(node).conns.stats();
    println!(
        "{per_round} every {every:?}: the browser got in: {welcomed}, after {:?}, \
         {sent} spoofed sessions; {stats:?}",
        w.elapsed()
    );
    assert!(most <= max_direct, "the cap holds: {most}");
    (welcomed, sent)
}

/// The browser gets in while a flood of spoofed sessions goes on: 32 new
/// ones every 2 ms (16 000 a second, the whole cap 500 times a second), with
/// 10 ms each way. The spoofed sessions push each other out; the browser's
/// session got a DTLS record, so they do not push it out.
#[test]
fn a_browser_gets_in_during_a_steady_direct_flood() {
    let (welcomed, sent) = browser_during_flood(32, Duration::from_millis(2));
    assert!(welcomed, "the browser gets in during the flood");
    assert!(sent >= 64, "the flood went on: {sent}");
}
/// A WebRTC-direct check sent with the address of a node line (the
/// addresses of nodes are public) makes a session, but does not take the
/// address pair of the node line: that line still works.
#[test]
fn a_spoofed_direct_check_does_not_take_a_node_line() {
    let (mut w, a, b, la, lb) = two_nodes(ConnPolicy::rendezvous());
    let (a_addr, b_addr) = (w.node(a).addr, w.node(b).addr);
    let now = w.now;
    let ours = format!("{UFRAG_PREFIX}{:020}", 1);
    w.node(a)
        .conns
        .datagram(now, b_addr, a_addr, false, &check(&ours, &ours));
    assert_eq!(w.node(a).conns.stats().lines, 2, "a session was made");
    assert_eq!(w.node(a).conns.stats().replaced, 0);
    assert!(w.node(a).closed(la).is_none());
    assert!(w.node(b).conns.send(lb, TREE, b"still here"));
    assert!(w.node(a).conns.send(la, TREE, b"and here"));
    w.run_for(Duration::from_millis(200));
    assert_eq!(w.node(a).got(la, TREE), b"still here");
    assert_eq!(w.node(b).got(lb, TREE), b"and here");
}
