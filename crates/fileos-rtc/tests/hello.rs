// SPDX-License-Identifier: AGPL-3.0-only

//! The hello on CONTROL: the other end proves who it is, bound to the DTLS
//! fingerprints of the line, and nothing else goes up before the upper
//! layer lets the line in.

mod common;

use std::time::Duration;

use common::*;
use fileos_id::fingerprint::FingerprintProof;
use fileos_id::rendezvous::SignalPayload;
use fileos_rtc::{ConnPolicy, Link, Out, Why};
use fileos_wire::{Control, Kind, Proof, TREE, close};

/// A node and a browser on a line by signaling. The browser says no hello
/// by itself.
fn line(policy: ConnPolicy) -> (World, usize, usize, Link) {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), policy);
    let browser = w.add_browser(2);
    let link = browser_by_signaling(&mut w, node, browser);
    assert!(w.run_until(Duration::from_secs(2), |w| {
        !w.browser(browser).challenges.is_empty()
    }));
    (w, node, browser, link)
}

fn closed_with(w: &mut World, node: usize, link: Link) -> Option<u16> {
    match w.node(node).closed(link) {
        Some(Why::Local { code, .. }) => Some(*code),
        _ => None,
    }
}

#[test]
fn no_data_passes_before_the_hello_is_admitted() {
    let (mut w, node, browser, link) = line(ConnPolicy::default());
    // Before any hello: a message on TREE, and an exchange.
    assert!(w.browser(browser).send(TREE, b"too early"));
    w.browser(browser)
        .rtc
        .direct_api()
        .create_data_channel(str0m::channel::ChannelConfig {
            label: "exchange".into(),
            ..Default::default()
        });
    w.run_for(Duration::from_millis(200));
    let up = |w: &mut World| {
        w.node(node)
            .log
            .iter()
            .filter(|(_, o)| matches!(o, Out::Data { .. } | Out::Opened { .. }))
            .count()
    };
    assert_eq!(up(&mut w), 0, "nothing goes up before a hello");
    // The node may not send either.
    assert!(!w.node(node).conns.send(link, TREE, b"no"));
    assert!(w.node(node).conns.open_exchange(link).is_none());

    // A good hello of a device: it goes up, but the line is not in yet.
    let device = key(7);
    let hello = w.browser(browser).device_hello(&device);
    assert!(w.browser(browser).send_control(&hello));
    w.run_for(Duration::from_millis(200));
    assert_eq!(w.node(node).hellos(), vec![(link, device.public())]);
    assert_eq!(up(&mut w), 0, "nothing goes up before admit");
    assert!(!w.browser(browser).welcomed());

    // The upper layer knows the device: what was held comes up, in order.
    assert!(w.node(node).conns.admit(link));
    w.run_for(Duration::from_millis(200));
    assert_eq!(w.node(node).got(link, TREE), b"too early");
    assert_eq!(up(&mut w), 2);
    assert!(w.browser(browser).welcomed());
    assert_eq!(w.browser(browser).challenges.len(), 2, "a new challenge");
    assert!(w.node(node).conns.send(link, TREE, b"now"));
    // A second admit has nothing to do.
    assert!(!w.node(node).conns.admit(link));
}

/// The default policy is the one of an authority: a browser (no node key)
/// connects by signaling, and gets in with the hello of a device key that
/// the node knows (from pairing or sign-in).
#[test]
fn a_device_hello_bound_to_the_fingerprints_is_admitted() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::default());
    let browser = w.add_browser(2);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(browser).device = Some(device.clone());
    let link = browser_by_signaling(&mut w, node, browser);
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(browser).welcomed()));
    assert!(w.node(node).log.iter().any(|(_, o)| matches!(o,
        Out::Hello { link: l, kind: Kind::Device, key } if *l == link && *key == device.public())));
    // The line the node sees is the browser's, the other way round.
    let line = w.browser(browser).line();
    assert!(w.node(node).log.iter().any(|(_, o)| matches!(o,
        Out::Connected { local, remote, .. } if *local == line.remote && *remote == line.local)));
    // The node said hello too, as a node, bound to the same line.
    let node_hello = w.browser(browser).control.iter().find_map(|c| match c {
        Control::Hello(Some(proof)) => Some(proof.clone()),
        _ => None,
    });
    let challenge = [0x77; 32];
    assert_eq!(
        node_hello.unwrap().check_key(&line, &challenge).unwrap(),
        key(1).public()
    );
}

#[test]
fn a_hello_replayed_on_another_line_is_refused() {
    let mut w = World::new();
    let node = w.add_node(1, identity(0), ConnPolicy::default());
    let first = w.add_browser(2);
    let second = w.add_browser(3);
    let device = key(7);
    w.node(node).known.push(device.public());
    w.browser(first).device = Some(device.clone());
    let one = browser_by_signaling(&mut w, node, first);
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(first).welcomed()));
    let seen = w.browser(first).device_hello(&device);
    let Control::Hello(Some(Proof::Device { .. })) = &seen else {
        panic!()
    };
    // The hello that the first line took, sent again on a second line.
    let mut first_hello = w.browser(first).challenges.clone();
    first_hello.truncate(1);
    let line_one = w.browser(first).line();
    let replay = Control::Hello(Some(Proof::device(&device, &line_one, &first_hello[0])));
    let two = browser_by_signaling(&mut w, node, second);
    assert!(w.run_until(Duration::from_secs(2), |w| {
        !w.browser(second).challenges.is_empty()
    }));
    assert!(w.browser(second).send_control(&replay));
    assert!(w.run_until(Duration::from_secs(2), |w| {
        w.browser(second).got_close().is_some()
    }));
    assert_eq!(w.browser(second).got_close(), Some(close::BAD_PROOF));
    assert_eq!(closed_with(&mut w, node, two), Some(close::BAD_PROOF));

    // And sent again on its own line: its challenge is used up.
    assert!(w.browser(first).send_control(&replay));
    assert!(w.run_until(Duration::from_secs(2), |w| {
        w.browser(first).got_close().is_some()
    }));
    assert_eq!(w.browser(first).got_close(), Some(close::BAD_PROOF));
    assert_eq!(closed_with(&mut w, node, one), Some(close::BAD_PROOF));
}

#[test]
fn a_hello_with_an_unknown_key_is_refused_by_the_upper_layer() {
    let (mut w, node, browser, link) = line(ConnPolicy::default());
    let stranger = key(66);
    let hello = w.browser(browser).device_hello(&stranger);
    assert!(w.browser(browser).send_control(&hello));
    w.run_for(Duration::from_millis(200));
    // The proof is good, so it goes up; the upper layer does not know the
    // key.
    assert_eq!(w.node(node).hellos(), vec![(link, stranger.public())]);
    w.node(node).conns.refuse(link, close::DENIED);
    assert!(w.run_until(Duration::from_secs(2), |w| {
        w.browser(browser).got_close().is_some()
    }));
    assert_eq!(w.browser(browser).got_close(), Some(close::DENIED));
    assert_eq!(closed_with(&mut w, node, link), Some(close::DENIED));
    assert!(!w.browser(browser).welcomed());
    w.run_for(Duration::from_secs(3));
    assert_eq!(w.node(node).conns.stats().lines, 0);
    assert!(w.browser(browser).closed, "the WebRTC line closes too");
}

#[test]
fn no_hello_in_time_closes_the_line() {
    let policy = ConnPolicy::default();
    let hello_time = policy.hello;
    let (mut w, node, browser, link) = line(policy);
    let connected = w.elapsed();
    assert!(w.run_until(Duration::from_secs(20), |w| {
        w.node(node).closed(link).is_some()
    }));
    let after = w.elapsed().checked_sub(connected).unwrap();
    assert_eq!(closed_with(&mut w, node, link), Some(close::TOO_SLOW));
    assert!(
        after <= hello_time + Duration::from_millis(100),
        "{after:?}"
    );
    assert!(w.run_until(Duration::from_secs(1), |w| {
        w.browser(browser).got_close().is_some()
    }));
    assert_eq!(w.browser(browser).got_close(), Some(close::TOO_SLOW));
}

#[test]
fn an_anonymous_hello_is_refused_when_the_policy_says_so() {
    // An authority (the default policy) takes no anonymous lines.
    let (mut w, node, browser, link) = line(ConnPolicy::default());
    assert!(w.browser(browser).send_control(&Control::Hello(None)));
    assert!(w.run_until(Duration::from_secs(2), |w| {
        w.browser(browser).got_close().is_some()
    }));
    assert_eq!(w.browser(browser).got_close(), Some(close::DENIED));
    assert_eq!(closed_with(&mut w, node, link), Some(close::DENIED));

    // A rendezvous does.
    let (mut w, node, browser, link) = line(ConnPolicy::rendezvous());
    assert!(w.browser(browser).send_control(&Control::Hello(None)));
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(browser).welcomed()));
    assert!(w.node(node).log.iter().any(|(_, o)| matches!(o,
        Out::Anonymous { link: l } if *l == link)));
    assert!(w.browser(browser).send(TREE, b"anonymous"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).got(link, TREE), b"anonymous");
    // Later, after a sign-in, the page says more on the same line.
    let device = key(7);
    let hello = w.browser(browser).device_hello(&device);
    assert!(w.browser(browser).send_control(&hello));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).hellos(), vec![(link, device.public())]);
}

/// On a rendezvous, a page may send right after its hello with no proof,
/// and SCTP does not keep order between channels: what came first is held,
/// and goes up when the anonymous hello is let in, before anything newer.
#[test]
fn what_came_before_an_anonymous_hello_goes_up_with_it() {
    let (mut w, node, browser, link) = line(ConnPolicy::rendezvous());
    assert!(w.browser(browser).send(TREE, b"before "));
    w.browser(browser)
        .rtc
        .direct_api()
        .create_data_channel(str0m::channel::ChannelConfig {
            label: "exchange".into(),
            ..Default::default()
        });
    w.run_for(Duration::from_millis(200));
    let up = |w: &mut World| {
        w.node(node)
            .log
            .iter()
            .filter(|(_, o)| matches!(o, Out::Data { .. } | Out::Opened { .. }))
            .count()
    };
    assert_eq!(up(&mut w), 0, "nothing goes up before a hello");
    assert!(w.node(node).conns.stats().held_bytes > 0);

    assert!(w.browser(browser).send_control(&Control::Hello(None)));
    assert!(w.run_until(Duration::from_secs(2), |w| w.browser(browser).welcomed()));
    assert_eq!(up(&mut w), 2, "the held message and the exchange");
    assert_eq!(w.node(node).conns.stats().held_bytes, 0);
    // They go up right after `Anonymous`, and before newer data.
    let log: Vec<&Out> = w.node(node).log.iter().map(|(_, o)| o).collect();
    let at = log
        .iter()
        .position(|o| matches!(o, Out::Anonymous { link: l } if *l == link))
        .unwrap();
    assert!(
        log[at + 1..at + 3]
            .iter()
            .all(|o| matches!(o, Out::Data { .. } | Out::Opened { .. }))
    );
    assert!(w.browser(browser).send(TREE, b"after"));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).got(link, TREE), b"before after");

    // A key hello later has nothing held to give, so no old data comes up
    // out of order.
    let device = key(7);
    let hello = w.browser(browser).device_hello(&device);
    assert!(w.browser(browser).send_control(&hello));
    w.run_for(Duration::from_millis(100));
    assert_eq!(w.node(node).hellos(), vec![(link, device.public())]);
    assert!(w.node(node).conns.admit(link));
    w.run_for(Duration::from_millis(100));
    assert_eq!(up(&mut w), 3);
    assert_eq!(w.node(node).got(link, TREE), b"before after");
}

#[test]
fn a_session_hello_goes_up_with_the_bytes_to_check() {
    let (mut w, node, browser, link) = line(ConnPolicy::default());
    let challenge = *w.browser(browser).challenges.last().unwrap();
    let expected = w.browser(browser).line().to_sign(Kind::Session, &challenge);
    let proof = Proof::Session {
        token: "an access token".into(),
        jwk: r#"{"kty":"OKP","crv":"Ed25519","x":"AA"}"#.into(),
        sig: vec![1; 64],
    };
    assert!(
        w.browser(browser)
            .send_control(&Control::Hello(Some(proof.clone())))
    );
    w.run_for(Duration::from_millis(100));
    let asked = w.node(node).log.iter().find_map(|(_, o)| match o {
        Out::HelloSession {
            link: l,
            proof,
            to_check,
        } if *l == link => Some((proof.clone(), to_check.clone())),
        _ => None,
    });
    assert_eq!(asked, Some((proof, expected)));
    // fileos-auth said yes.
    assert!(w.node(node).conns.admit(link));
    assert!(w.run_until(Duration::from_secs(1), |w| w.browser(browser).welcomed()));
}

#[test]
fn a_node_line_takes_only_the_hello_of_its_node() {
    // A peer offers with a proof of the node key 5: the line is a node
    // line, and only a node hello of key 5 goes up.
    for (hello_key, kind, good) in [
        (5u8, Kind::Node, true),
        (6, Kind::Node, false),
        (5, Kind::Device, false),
    ] {
        let mut w = World::new();
        let node = w.add_node(1, identity(0), ConnPolicy::default());
        let peer = w.add_browser(2);
        let now = w.now;
        let SignalPayload::Offer { sdp, .. } = w.browser(peer).offer() else {
            panic!()
        };
        let ufrag = sdp
            .lines()
            .find_map(|l| l.trim().strip_prefix("a=ice-ufrag:"))
            .unwrap()
            .to_owned();
        let fingerprint = w.browser(peer).fingerprint;
        let proof =
            FingerprintProof::sign(&key(5), fingerprint, Some(ufrag), UNIX + 60_000).unwrap();
        let offer = SignalPayload::Offer {
            sdp,
            proof: Some(proof),
        };
        let answer = w
            .node(node)
            .conns
            .on_signal(now, Some(key(5).public()), offer)
            .unwrap()
            .unwrap();
        w.browser(peer).accept(now, &answer, key(1).public());
        assert!(w.run_until(Duration::from_secs(5), |w| {
            !w.browser(peer).challenges.is_empty()
        }));
        let (link, who) = w.node(node).connected()[0];
        assert_eq!(who, Some(key(5).public()));
        let line = w.browser(peer).line();
        let challenge = *w.browser(peer).challenges.last().unwrap();
        let proof = match kind {
            Kind::Node => Proof::node(&key(hello_key), &line, &challenge),
            _ => Proof::device(&key(hello_key), &line, &challenge),
        };
        assert!(w.browser(peer).send_control(&Control::Hello(Some(proof))));
        w.run_for(Duration::from_millis(200));
        if good {
            assert_eq!(w.node(node).hellos(), vec![(link, key(5).public())]);
        } else {
            assert_eq!(w.node(node).hellos().len(), 0);
            assert_eq!(closed_with(&mut w, node, link), Some(close::BAD_PROOF));
        }
    }
}
