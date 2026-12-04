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
use ring::hmac;
use str0m::ice::{StunMessage, TransId};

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

fn sha1_hmac(key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in payloads {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().unwrap()
}

/// A first STUN check as a browser sends it, signed with `ours`.
fn check(ours: &str, password: &str) -> Vec<u8> {
    let username = format!("{ours}:abcd");
    let message = StunMessage::binding_request(&username, TransId::new(), true, 7, 100, false);
    let mut buf = vec![0; 1500];
    let n = message
        .to_bytes(Some(password.as_bytes()), &mut buf, sha1_hmac)
        .unwrap();
    buf.truncate(n);
    buf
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

    // A flood of good first checks from 1000 addresses.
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
    assert_eq!(stats.refused, 1000 - max_direct as u64);

    // They never finish: the policy takes them away.
    w.run_for(Duration::from_secs(31));
    assert_eq!(w.node(node).conns.stats().lines, 0);

    // Then a real browser gets in.
    let browser = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device);
    let fingerprint = w.node(node).conns.fingerprint();
    let now = w.now;
    w.browser(browser)
        .direct(now, node_addr, fingerprint, &ufrag(2));
    assert!(w.run_until(Duration::from_secs(5), |w| w.browser(browser).welcomed()));
}
