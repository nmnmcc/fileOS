// SPDX-License-Identifier: MIT OR Apache-2.0

//! fileOS fork: a server says when it read a ClientHello and when the client
//! sent back its cookie (`Dtls::client_hello_read`, `Dtls::cookie_returned`).
//! fileos-rtc keeps a WebRTC-direct session whose client sent back the
//! cookie: that client gets the packets sent to its address.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, Output};

#[derive(Clone, Copy, Debug)]
enum Version {
    Dtls12,
    Dtls13,
    Auto,
}

fn end(version: Version, cookie: bool, active: bool, now: Instant) -> Dtls {
    let config = Arc::new(
        Config::builder()
            .use_server_cookie(cookie)
            .resend_cookie_by_timer(false)
            .build()
            .expect("config"),
    );
    let cert = generate_self_signed_certificate().expect("certificate");
    let mut dtls = match version {
        Version::Dtls12 => Dtls::new_12(config, cert, now),
        Version::Dtls13 => Dtls::new_13(config, cert, now),
        Version::Auto => Dtls::new_auto(config, cert, now),
    };
    dtls.set_active(active);
    dtls.handle_timeout(now).expect("first timeout");
    dtls
}

/// Polls until a timeout; gives the packets and whether it connected.
fn drain(dtls: &mut Dtls) -> (Vec<Vec<u8>>, bool) {
    let mut packets = Vec::new();
    let mut connected = false;
    let mut buf = vec![0u8; 4096];
    loop {
        match dtls.poll_output(&mut buf) {
            Output::Packet(p) => packets.push(p.to_vec()),
            Output::Connected => connected = true,
            Output::Timeout(_) => return (packets, connected),
            _ => {}
        }
    }
}

fn deliver(packets: &[Vec<u8>], to: &mut Dtls) {
    for p in packets {
        let _ = to.handle_packet(p);
    }
}

/// The client's first flight goes to the server, and the server answers.
/// Gives the server's answer.
fn first_flight(client: &mut Dtls, server: &mut Dtls) -> Vec<Vec<u8>> {
    let _ = client.handle_packet(&[]);
    let (hello, _) = drain(client);
    assert!(!hello.is_empty(), "the client sends a ClientHello");
    deliver(&hello, server);
    drain(server).0
}

fn handshake(client: &mut Dtls, server: &mut Dtls, mut now: Instant) -> bool {
    let (mut client_up, mut server_up) = (false, false);
    for _ in 0..50 {
        let (to_server, up) = drain(client);
        client_up |= up;
        deliver(&to_server, server);
        let (to_client, up) = drain(server);
        server_up |= up;
        deliver(&to_client, client);
        if client_up && server_up {
            return true;
        }
        now += Duration::from_millis(10);
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
    }
    false
}

#[test]
fn the_cookie_comes_back_only_from_a_client_that_got_it() {
    for version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
        let now = Instant::now();
        let mut client = end(version, false, true, now);
        let mut server = end(version, true, false, now);
        assert!(!server.client_hello_read(), "{version:?}");
        let retry = first_flight(&mut client, &mut server);
        assert!(server.client_hello_read(), "{version:?}");
        assert!(
            !server.cookie_returned(),
            "{version:?}: a ClientHello alone does not show a way back"
        );
        assert!(!retry.is_empty(), "{version:?}: the server sends a cookie");

        // A second ClientHello that did not see the cookie (as a sender
        // with a false address sends) does not bring it back.
        let mut liar = end(version, false, true, now);
        let _ = first_flight(&mut liar, &mut server);
        assert!(!server.cookie_returned(), "{version:?}");

        // The real client gets the cookie and sends it back.
        deliver(&retry, &mut client);
        assert!(handshake(&mut client, &mut server, now), "{version:?}");
        assert!(server.cookie_returned(), "{version:?}");
        assert!(!client.client_hello_read() && !client.cookie_returned());
    }
}

#[test]
fn with_no_server_cookie_nothing_comes_back() {
    for version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
        let now = Instant::now();
        let mut client = end(version, false, true, now);
        let mut server = end(version, false, false, now);
        let answer = first_flight(&mut client, &mut server);
        assert!(server.client_hello_read(), "{version:?}");
        deliver(&answer, &mut client);
        assert!(handshake(&mut client, &mut server, now), "{version:?}");
        assert!(!server.cookie_returned(), "{version:?}");
    }
}

/// With `resend_cookie_by_timer(false)`, the cookie goes once for each
/// ClientHello that comes, never again by a timer: a ClientHello may come
/// from a false address, and the server must not send to that address again
/// and again. When the cookie is lost, the client sends its ClientHello
/// again and gets it again.
#[test]
fn the_cookie_goes_again_only_for_a_new_client_hello() {
    for version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
        let start = Instant::now();
        let mut client = end(version, false, true, start);
        let mut server = end(version, true, false, start);
        let retry = first_flight(&mut client, &mut server);
        assert!(!retry.is_empty(), "{version:?}");
        // The cookie is lost. For a minute, the server's timer sends
        // nothing.
        let mut now = start;
        for _ in 0..600 {
            now += Duration::from_millis(100);
            server.handle_timeout(now).ok();
            let (again, _) = drain(&mut server);
            assert!(
                again.is_empty(),
                "{version:?}: the server sent {} packets again at {:?}",
                again.len(),
                now - start
            );
        }
        // The client sends its ClientHello again, gets the cookie again, and
        // the handshake goes on.
        let mut now = start;
        let mut retry = Vec::new();
        for _ in 0..100 {
            now += Duration::from_millis(100);
            client.handle_timeout(now).expect("client timeout");
            let (hello, _) = drain(&mut client);
            if !hello.is_empty() {
                deliver(&hello, &mut server);
                retry = drain(&mut server).0;
                break;
            }
        }
        assert!(!retry.is_empty(), "{version:?}: the cookie goes again");
        deliver(&retry, &mut client);
        assert!(handshake(&mut client, &mut server, now), "{version:?}");
        assert!(server.cookie_returned(), "{version:?}");
    }
}
