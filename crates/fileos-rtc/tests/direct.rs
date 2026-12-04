// SPDX-License-Identifier: AGPL-3.0-only

//! WebRTC-direct: a browser that knows the address and the fingerprint of a
//! node connects to its ICE-lite listener with no signaling.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use fileos_rtc::direct::UFRAG_PREFIX;
use fileos_rtc::{ConnPolicy, Conns, Out, Why};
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

/// What a spoofed session of a flood sends after its first STUN check.
#[derive(Clone, Copy, Debug)]
enum Flood {
    /// Nothing more: one packet a session.
    Check,
    /// One byte that looks like the start of a DTLS record (0x16, a
    /// handshake record): two packets a session.
    DtlsByte,
    /// A real DTLS 1.2 `ClientHello`: two packets a session. Anyone can send
    /// one from any address.
    ClientHello,
}

/// A real `ClientHello` of a DTLS 1.2 client.
fn client_hello() -> Vec<u8> {
    use std::sync::Arc;
    let now = std::time::Instant::now();
    let cert = dimpl::certificate::generate_self_signed_certificate().unwrap();
    let mut client = dimpl::Dtls::new_12(Arc::new(dimpl::Config::default()), cert, now);
    client.set_active(true);
    client.handle_timeout(now).unwrap();
    let _ = client.handle_packet(&[]);
    let mut buf = vec![0; 2048];
    loop {
        match client.poll_output(&mut buf) {
            dimpl::Output::Packet(p) => return p.to_vec(),
            dimpl::Output::Timeout(_) => panic!("no ClientHello"),
            _ => {}
        }
    }
}

/// A flood of spoofed sessions goes on while a real browser connects:
/// `per_round` new sessions every `every`, from new addresses each time,
/// from `start` after the browser's first check. The cap is full of spoofed
/// sessions before the browser comes. Gives whether the browser got in
/// within 5 s, and how many sessions the flood made.
fn browser_during_flood(
    kind: Flood,
    per_round: u32,
    every: Duration,
    start: Duration,
) -> (bool, u32) {
    let policy = ConnPolicy::rendezvous();
    let max_direct = policy.max_direct;
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let node_addr = w.node(node).addr;
    let hello = client_hello();
    let mut sent = 0u32;
    let mut flood = |w: &mut World, n: u32| {
        let now = w.now;
        for _ in 0..n {
            let ours = format!("{UFRAG_PREFIX}{sent:020}");
            let from = SocketAddr::from(([10, 3, (sent >> 8) as u8, sent as u8], 6000));
            let conns = &mut w.node(node).conns;
            conns.datagram(now, from, node_addr, false, &check(&ours, &ours));
            match kind {
                Flood::Check => {}
                Flood::DtlsByte => conns.datagram(now, from, node_addr, false, &[0x16]),
                Flood::ClientHello => conns.datagram(now, from, node_addr, false, &hello),
            }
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
    let mut next = w.now + start;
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
        "{kind:?}, {per_round} every {every:?} from {start:?}: the browser got in: \
         {welcomed}, after {:?}, {sent} spoofed sessions; {stats:?}",
        w.elapsed()
    );
    assert!(most <= max_direct, "the cap holds: {most}");
    (welcomed, sent)
}

/// The browser gets in while a flood of spoofed sessions goes on: 32 new
/// ones every 2 ms (16 000 a second, the whole cap 500 times a second), with
/// 10 ms each way. The spoofed sessions push each other out. DTLS read the
/// browser's `ClientHello`, and then its cookie came back, so they do not
/// push it out.
#[test]
fn a_browser_gets_in_during_a_steady_direct_flood() {
    let (welcomed, sent) = browser_during_flood(
        Flood::Check,
        32,
        Duration::from_millis(2),
        Duration::from_millis(2),
    );
    assert!(welcomed, "the browser gets in during the flood");
    assert!(sent >= 64, "the flood went on: {sent}");
}

/// The same flood with two packets a session: the STUN check and one byte
/// that looks like DTLS. Only what DTLS took counts, so the byte does not
/// make a spoofed session look like the browser's.
#[test]
fn a_browser_gets_in_during_a_flood_of_two_packets_a_session() {
    let (welcomed, sent) = browser_during_flood(
        Flood::DtlsByte,
        32,
        Duration::from_millis(2),
        Duration::from_millis(2),
    );
    assert!(welcomed, "the browser gets in during the flood");
    assert!(sent >= 64, "the flood went on: {sent}");
}

/// A flood where every spoofed session also sends a real `ClientHello`.
/// Their cookies never come back, so they cannot look like a browser whose
/// cookie came back: once the browser's cookie came back (50 ms after its
/// first check here: the check, the `ClientHello`, and the one with the
/// cookie), a flood at the same rate as above does not push it out. Before
/// that, the browser is one of many sessions with a `ClientHello`, and it
/// gets in when the flood makes fewer than `max_direct` (32) sessions in a
/// round trip (20 ms): here 1 a millisecond.
#[test]
fn a_browser_gets_in_during_a_flood_of_real_client_hellos() {
    let (welcomed, _) = browser_during_flood(
        Flood::ClientHello,
        32,
        Duration::from_millis(2),
        Duration::from_millis(52),
    );
    assert!(
        welcomed,
        "a flood after the cookie came back does not push it out"
    );
    let (welcomed, sent) = browser_during_flood(
        Flood::ClientHello,
        1,
        Duration::from_millis(1),
        Duration::from_millis(1),
    );
    assert!(welcomed, "the browser gets in during a slower flood");
    assert!(sent >= 64, "the flood went on: {sent}");
    // Measured, not a promise: faster than `max_direct` in a round trip,
    // from the first check on, the flood can push the browser out before
    // its cookie comes back.
    let _ = browser_during_flood(
        Flood::ClientHello,
        32,
        Duration::from_millis(2),
        Duration::from_millis(2),
    );
}

/// A spoofed session (a STUN check and a real `ClientHello` with the
/// address of someone else) makes the node send to that address no more
/// bytes than the sender sent, over the whole life of the session: the node
/// answers the `ClientHello` with a small cookie, not with its large first
/// flight (its certificate) again and again. So the node is no amplifier
/// for an attack on that address.
#[test]
fn a_spoofed_session_gets_no_more_bytes_than_it_sent() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::rendezvous());
    let node_addr = w.node(node).addr;
    let victim = SocketAddr::from(([10, 9, 9, 9], 7000));
    let ours = format!("{UFRAG_PREFIX}{:020}", 1);
    let stun = check(&ours, &ours);
    let hello = client_hello();
    let mut now = w.now;
    let conns = &mut w.node(node).conns;
    conns.datagram(now, victim, node_addr, false, &stun);
    conns.datagram(now, victim, node_addr, false, &hello);
    let got = stun.len() + hello.len();
    let mut sent = 0;
    let end = now + Duration::from_secs(60);
    while conns.stats().lines > 0 && now < end {
        while let Some(out) = conns.poll() {
            if let Out::Transmit { to, bytes, .. } = out {
                assert_eq!(to, victim);
                sent += bytes.len();
            }
        }
        now = conns.next_timeout().min(end);
        conns.timeout(now);
    }
    println!("the spoofed address got {sent} bytes for {got}");
    assert_eq!(conns.stats().lines, 0, "the session closed");
    assert!(sent <= got, "{sent} bytes sent for {got} that came");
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

/// One sender at one real address does all that a browser does, many
/// times: its sessions end DTLS (so their cookies came back) and then say no
/// hello, so each stays for `hello`. Without a cap for each address, 40 of
/// them fill `max_direct` and keep every browser out. With it, the sender
/// keeps only `max_direct_per_source` sessions, and a browser at another
/// address gets in.
fn browser_after_one_address_fills_the_cap(policy: ConnPolicy) -> (bool, fileos_rtc::Stats) {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let node_addr = w.node(node).addr;
    let fingerprint = w.node(node).conns.fingerprint();
    for i in 0..40u16 {
        let now = w.now;
        let b = w.add_browser_at(SocketAddr::from(([10, 5, 0, 1], 1000 + i)));
        w.browser(b).direct(
            now,
            node_addr,
            fingerprint,
            &format!("{UFRAG_PREFIX}{i:020}"),
        );
        w.run_for(Duration::from_millis(50));
    }
    w.run_for(Duration::from_millis(200));
    let lines = w.node(node).connected().len();
    let max_direct = w.node(node).conns.policy().max_direct;
    assert!(
        lines >= max_direct,
        "the sender's sessions end DTLS: {lines}"
    );
    let browser = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device);
    let now = w.now;
    w.browser(browser)
        .direct(now, node_addr, fingerprint, &ufrag(2));
    let welcomed = w.run_until(Duration::from_secs(3), |w| w.browser(browser).welcomed());
    (welcomed, w.node(node).conns.stats())
}

#[test]
fn one_address_cannot_keep_browsers_out_of_webrtc_direct() {
    let policy = ConnPolicy::rendezvous();
    let per_source = policy.max_direct_per_source;
    let (welcomed, stats) = browser_after_one_address_fills_the_cap(policy);
    println!("with the cap for each address: {welcomed}, {stats:?}");
    assert!(welcomed, "the browser gets in");
    assert_eq!(stats.refused, 0);
    // At least all but `per_source` of the sender's sessions went. (Its
    // ends do not know: they send their checks again, which make new
    // sessions that show nothing, and those go at `max_direct`.)
    assert!(stats.evicted >= 40 - per_source as u64, "{stats:?}");

    // The same with no cap for each address: the browser is refused. This
    // is the attack that the cap stops.
    let policy = ConnPolicy {
        max_direct_per_source: usize::MAX,
        ..ConnPolicy::rendezvous()
    };
    let (welcomed, stats) = browser_after_one_address_fills_the_cap(policy);
    println!("with no cap for each address: {welcomed}, {stats:?}");
    assert!(!welcomed, "the browser is kept out");
    assert!(stats.refused > 0);
}

/// A first check, a `ClientHello`, and the `ClientHello` again with the
/// cookie that the node sent: the session showed a way back to `from`. It
/// stops there.
fn session_with_its_cookie_back(conns: &mut Conns, now: Instant, from: SocketAddr, n: u32) {
    use std::sync::Arc;
    let node_addr = addr(1);
    let ours = format!("{UFRAG_PREFIX}{n:020}");
    conns.datagram(now, from, node_addr, false, &check(&ours, &ours));
    let cert = dimpl::certificate::generate_self_signed_certificate().unwrap();
    let mut client = dimpl::Dtls::new_12(Arc::new(dimpl::Config::default()), cert, now);
    client.set_active(true);
    client.handle_timeout(now).unwrap();
    let mut buf = vec![0; 2048];
    let mut packets = |client: &mut dimpl::Dtls| {
        let mut all = Vec::new();
        loop {
            match client.poll_output(&mut buf) {
                dimpl::Output::Packet(p) => all.push(p.to_vec()),
                dimpl::Output::Timeout(_) => return all,
                _ => {}
            }
        }
    };
    for p in packets(&mut client) {
        conns.datagram(now, from, node_addr, false, &p);
    }
    let mut cookie = Vec::new();
    while let Some(out) = conns.poll() {
        if let Out::Transmit { to, bytes, .. } = out
            && to == from
            && (20..=63).contains(&bytes[0])
        {
            cookie.push(bytes);
        }
    }
    assert!(!cookie.is_empty(), "the node sent a cookie");
    for c in cookie {
        let _ = client.handle_packet(&c);
    }
    for p in packets(&mut client) {
        conns.datagram(now, from, node_addr, false, &p);
    }
}

/// The same attack, stopped after the cookie came back (no DTLS): one
/// address keeps only `max_direct_per_source` sessions, so 100 of them do
/// not fill `max_direct`. Sessions from other addresses are not touched.
#[test]
fn sessions_whose_cookie_came_back_are_capped_for_each_address() {
    let policy = ConnPolicy::rendezvous();
    let (per_source, max_direct) = (policy.max_direct_per_source, policy.max_direct);
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let now = w.now;
    let conns = &mut w.node(node).conns;
    // Two other addresses first.
    session_with_its_cookie_back(conns, now, SocketAddr::from(([10, 6, 0, 1], 1)), 0);
    session_with_its_cookie_back(conns, now, SocketAddr::from(([10, 6, 0, 2], 1)), 1);
    for i in 0..100u16 {
        let from = SocketAddr::from(([10, 5, 0, 1], 1000 + i));
        session_with_its_cookie_back(conns, now, from, 2 + u32::from(i));
    }
    let stats = conns.stats();
    println!("{stats:?}");
    assert_eq!(stats.direct_unadmitted, per_source + 2);
    assert_eq!(stats.evicted, 100 - per_source as u64);
    assert_eq!(stats.refused, 0);
    assert!(stats.direct_unadmitted < max_direct);

    // IPv6: one /56 is one address, however many of its /64s are used.
    let v6 = |group: u16| SocketAddr::from(([0x2001, 0xdb8, 0, group, 0, 0, 0, 1], 1000));
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::rendezvous());
    let conns = &mut w.node(node).conns;
    for i in 0..20u16 {
        session_with_its_cookie_back(conns, now, v6(0x1200 | i), u32::from(i));
    }
    assert_eq!(conns.stats().direct_unadmitted, per_source);
    // Another /56 is another address.
    session_with_its_cookie_back(conns, now, v6(0x1300), 20);
    assert_eq!(conns.stats().direct_unadmitted, per_source + 1);
}

/// The cookie of a session went to two addresses (the session moved before
/// it came back): the session could be made to count for an address that
/// is not the sender's own, so it closes.
#[test]
fn a_session_whose_cookie_went_to_two_addresses_closes() {
    use std::sync::Arc;
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::rendezvous());
    let now = w.now;
    let node_addr = w.node(node).addr;
    let conns = &mut w.node(node).conns;
    let (a, b) = (
        SocketAddr::from(([10, 7, 0, 1], 1)),
        SocketAddr::from(([10, 7, 0, 2], 1)),
    );
    let ours = format!("{UFRAG_PREFIX}{:020}", 1);
    let cert = dimpl::certificate::generate_self_signed_certificate().unwrap();
    let mut client = dimpl::Dtls::new_12(Arc::new(dimpl::Config::default()), cert, now);
    client.set_active(true);
    client.handle_timeout(now).unwrap();
    let mut buf = vec![0; 2048];
    let mut hello = Vec::new();
    while let dimpl::Output::Packet(p) = client.poll_output(&mut buf) {
        hello = p.to_vec();
    }
    // A check and a ClientHello from `a`, then the same from `b`.
    let mut cookie = Vec::new();
    for (k, from) in [a, b].into_iter().enumerate() {
        let now = now + Duration::from_millis(k as u64 * 50);
        conns.timeout(now);
        let check = check_with_priority(&ours, "abcd", &ours, u32::MAX >> 1);
        conns.datagram(now, from, node_addr, false, &check);
        conns.datagram(now, from, node_addr, false, &hello);
        while let Some(out) = conns.poll() {
            if let Out::Transmit { bytes, .. } = out
                && (20..=63).contains(&bytes[0])
            {
                cookie = bytes;
            }
        }
    }
    assert!(!cookie.is_empty(), "the node sent a cookie");
    let _ = client.handle_packet(&cookie);
    let mut again = Vec::new();
    while let dimpl::Output::Packet(p) = client.poll_output(&mut buf) {
        again = p.to_vec();
    }
    conns.datagram(now, b, node_addr, false, &again);
    let mut why = None;
    while let Some(out) = conns.poll() {
        if let Out::Closed { why: w, .. } = out {
            why = Some(w);
        }
    }
    assert_eq!(why, Some(Why::Unclear));
    assert_eq!(conns.stats().lines, 0);
}
