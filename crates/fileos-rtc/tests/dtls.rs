// SPDX-License-Identifier: AGPL-3.0-only

//! The stored DTLS certificate of a node, and a DTLS handshake with it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{Config, Dtls, Output};
use fileos_rtc::dtls::{DtlsIdentity, DtlsVersion};
use fileos_store::Store;

#[test]
fn the_stored_certificate_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = DtlsIdentity::load_or_make(&Store::open(dir.path()).unwrap()).unwrap();
    assert!(dir.path().join("dtls.cert").exists());

    // The node starts again: a new Store on the same directory.
    let again = DtlsIdentity::load_or_make(&Store::open(dir.path()).unwrap()).unwrap();
    assert_eq!(again, first);
    assert_eq!(again.certificate(), first.certificate());
    assert_eq!(again.fingerprint(), first.fingerprint());
    assert_eq!(
        again.dimpl_certificate().private_key,
        first.dimpl_certificate().private_key
    );
}

#[test]
fn each_node_makes_its_own_certificate() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = DtlsIdentity::load_or_make(&Store::open(a.path()).unwrap()).unwrap();
    let b = DtlsIdentity::load_or_make(&Store::open(b.path()).unwrap()).unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
    assert_ne!(
        a.dimpl_certificate().private_key,
        b.dimpl_certificate().private_key
    );
}

#[test]
fn the_fingerprint_is_the_sha256_of_the_certificate() {
    let id = DtlsIdentity::make().unwrap();
    assert_eq!(
        id.fingerprint().to_vec(),
        dimpl::certificate::calculate_fingerprint(id.certificate())
    );
    // The Debug form shows the fingerprint and never the key.
    let shown = format!("{id:?}");
    assert!(shown.contains(&dimpl::certificate::format_fingerprint(&id.fingerprint())));
    assert!(!shown.contains("private_key"));
}

#[test]
fn a_broken_file_is_an_error_and_is_left_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let id = DtlsIdentity::load_or_make(&store).unwrap();
    let path = dir.path().join("dtls.cert");
    let bytes = std::fs::read(&path).unwrap();

    for broken in [&bytes[..bytes.len() - 1], &[][..], b"not cbor"] {
        std::fs::write(&path, broken).unwrap();
        let error = DtlsIdentity::load_or_make(&store).unwrap_err();
        assert!(error.to_string().contains("dtls.cert"), "{error}");
        // No new certificate took its place.
        assert_eq!(std::fs::read(&path).unwrap(), broken);
    }

    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(DtlsIdentity::load_or_make(&store).unwrap(), id);
}

#[test]
fn a_key_and_a_certificate_that_do_not_go_together_are_refused() {
    let (a, b) = (DtlsIdentity::make().unwrap(), DtlsIdentity::make().unwrap());
    let mixed = DtlsIdentity::new(a.certificate().to_vec(), b.dimpl_certificate().private_key);
    let error = mixed.unwrap_err().to_string();
    assert!(error.contains("not for the DTLS key"), "{error}");
    let not_a_key = DtlsIdentity::new(a.certificate().to_vec(), vec![1, 2, 3]);
    let error = not_a_key.unwrap_err().to_string();
    assert!(error.contains("not a P-256 key"), "{error}");
    let not_a_certificate = DtlsIdentity::new(vec![0x30, 0], a.dimpl_certificate().private_key);
    let error = not_a_certificate.unwrap_err().to_string();
    assert!(error.contains("certificate is broken"), "{error}");
}

#[test]
fn another_format_version_is_refused() {
    let id = DtlsIdentity::make().unwrap();
    let mut bytes = id.to_bytes();
    assert_eq!(DtlsIdentity::from_bytes(&bytes).unwrap(), id);
    // CBOR: an array of 3, then the unsigned integer 1 (0x01).
    assert_eq!(&bytes[..2], &[0x83, 0x01]);
    bytes[1] = 0x02;
    let error = DtlsIdentity::from_bytes(&bytes).unwrap_err().to_string();
    assert!(error.contains("format 2"), "{error}");
}

#[test]
fn dtls_1_2_is_the_default() {
    assert_eq!(DtlsVersion::default(), DtlsVersion::Dtls12);
}

/// Two nodes with stored certificates connect with the default version.
/// Each end sees the certificate of the other, with the stored fingerprint.
#[test]
fn two_stored_identities_connect_with_dtls_1_2() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let client_id = DtlsIdentity::load_or_make(&Store::open(a.path()).unwrap()).unwrap();
    let server_id = DtlsIdentity::load_or_make(&Store::open(b.path()).unwrap()).unwrap();

    let config = Arc::new(Config::default());
    let mut now = Instant::now();
    let mut client = client_id.dtls(Arc::clone(&config), DtlsVersion::default(), now);
    let mut server = server_id.dtls(config, DtlsVersion::default(), now);
    client.set_active(true);
    server.set_active(false);

    let mut client_saw = None;
    let mut server_saw = None;
    let (mut client_on, mut server_on) = (false, false);
    let mut buf = vec![0; 4096];
    for _ in 0..100 {
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();
        let to_server = drain(&mut client, &mut buf, &mut client_saw, &mut client_on);
        let to_client = drain(&mut server, &mut buf, &mut server_saw, &mut server_on);
        if client_on && server_on {
            break;
        }
        for packet in to_server {
            server.handle_packet(&packet).unwrap();
        }
        for packet in to_client {
            client.handle_packet(&packet).unwrap();
        }
        now += Duration::from_millis(10);
    }

    assert!(client_on && server_on, "both ends connect");
    assert_eq!(
        client.protocol_version(),
        Some(dimpl::ProtocolVersion::DTLS1_2)
    );
    let client_saw = client_saw.expect("the client sees a certificate");
    let server_saw = server_saw.expect("the server sees a certificate");
    assert_eq!(client_saw, server_id.certificate());
    assert_eq!(server_saw, client_id.certificate());
    assert_eq!(
        dimpl::certificate::calculate_fingerprint(&client_saw),
        server_id.fingerprint().to_vec()
    );
}

fn drain(
    dtls: &mut Dtls,
    buf: &mut [u8],
    peer: &mut Option<Vec<u8>>,
    connected: &mut bool,
) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    loop {
        match dtls.poll_output(buf) {
            Output::Packet(p) => packets.push(p.to_vec()),
            Output::PeerCert(cert) => *peer = Some(cert.to_vec()),
            Output::Connected => *connected = true,
            Output::Timeout(_) => return packets,
            _ => {}
        }
    }
}
