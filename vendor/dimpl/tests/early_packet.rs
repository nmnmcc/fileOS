//! fileOS fork: a client that gets a packet before its first
//! `handle_timeout` returns an error. Upstream panics there (an `unwrap` on
//! the client random in `send_client_hello`), in DTLS 1.2 and DTLS 1.3.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Instant;

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, Error, InvalidStateError};

#[derive(Clone, Copy, Debug)]
enum Version {
    Dtls12,
    Dtls13,
    Auto,
}

fn client(version: Version) -> Dtls {
    let config = Arc::new(Config::default());
    let cert = generate_self_signed_certificate().expect("certificate");
    let now = Instant::now();
    let mut dtls = match version {
        Version::Dtls12 => Dtls::new_12(config, cert, now),
        Version::Dtls13 => Dtls::new_13(config, cert, now),
        Version::Auto => Dtls::new_auto(config, cert, now),
    };
    dtls.set_active(true);
    dtls
}

/// A DTLS 1.2 handshake record header with a few bytes of body: a packet
/// that parses as a record, so the client then tries to make progress.
const RECORD: &[u8] = &[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3];

#[test]
fn an_early_packet_gives_an_error_not_a_panic() {
    for version in [Version::Dtls12, Version::Dtls13, Version::Auto] {
        for packet in [&[][..], RECORD] {
            let mut dtls = client(version);
            let result = catch_unwind(AssertUnwindSafe(|| dtls.handle_packet(packet)));
            let result = result.unwrap_or_else(|_| {
                panic!("{version:?}: handle_packet({packet:?}) before handle_timeout panicked")
            });
            match (version, result) {
                (_, Ok(()) | Err(Error::InvalidState(InvalidStateError::NoClientRandom))) => {}
                // In auto mode a client answers what is not a ServerHello or
                // HelloVerifyRequest with an error of its own.
                (Version::Auto, Err(Error::UnexpectedMessage(_))) => {}
                (_, Err(other)) => panic!("{version:?}: unexpected error {other:?}"),
            }
        }
    }
}

#[test]
fn an_early_empty_packet_is_refused_with_no_client_random() {
    // DTLS 1.2 and 1.3 clients, where upstream panicked. (In auto mode the
    // client is not a DTLS 1.2 or 1.3 client yet, so it has no such state.)
    for version in [Version::Dtls12, Version::Dtls13] {
        let mut dtls = client(version);
        assert_eq!(
            dtls.handle_packet(&[]),
            Err(Error::InvalidState(InvalidStateError::NoClientRandom)),
            "{version:?}"
        );
    }
}

#[test]
fn a_client_that_starts_with_a_timeout_still_works() {
    for version in [Version::Dtls12, Version::Dtls13] {
        let mut dtls = client(version);
        dtls.handle_timeout(Instant::now()).expect("first timeout");
        dtls.handle_packet(&[])
            .expect("an empty packet after the start");
    }
}
