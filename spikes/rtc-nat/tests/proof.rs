// SPDX-License-Identifier: AGPL-3.0-only

//! The signed DTLS fingerprint, and the certificate made from the seed.

use std::time::Instant;

use ed25519_dalek::SigningKey;
use rtc_nat::peer::NodePeer;
use rtc_nat::{cert, proof, seed_for, ws};
use str0m::Candidate;

const NOW: u64 = 1_800_000_000;

fn offer_from(name: &str) -> (String, proof::Proof, SigningKey) {
    let seed = seed_for(name);
    let key = SigningKey::from_bytes(&seed);
    let mut p = NodePeer::new(cert::dtls_cert(&seed), Instant::now());
    p.add_local(Candidate::host("192.0.2.1:5000".parse().unwrap(), "udp").unwrap());
    let (sdp, proof, _) = p.offer(&key, NOW + 60);
    (sdp, proof, key)
}

#[test]
fn cert_from_the_same_seed_is_the_same() {
    let a = cert::dtls_cert(&seed_for("a"));
    let b = cert::dtls_cert(&seed_for("a"));
    let c = cert::dtls_cert(&seed_for("c"));
    assert_eq!(a.certificate, b.certificate);
    assert_eq!(a.private_key, b.private_key);
    assert_ne!(cert::fingerprint(&a), cert::fingerprint(&c));
    // And the SDP carries exactly that fingerprint.
    let (sdp, _, _) = offer_from("a");
    let (fp, _) = proof::sdp_identity(&sdp).unwrap();
    assert_eq!(fp, cert::fingerprint(&a));
}

#[test]
fn a_good_proof_is_taken() {
    let (sdp, p, key) = offer_from("a");
    proof::check(&sdp, &p, &key.verifying_key(), NOW).unwrap();
}

#[test]
fn a_forged_fingerprint_signature_is_refused() {
    let (sdp, mut p, key) = offer_from("a");
    p.sig[0] ^= 1;
    assert!(proof::check(&sdp, &p, &key.verifying_key(), NOW).is_err());
    // And the answerer refuses it before str0m sees the SDP.
    let b = SigningKey::from_bytes(&seed_for("b"));
    let mut peer = NodePeer::new(cert::dtls_cert(&seed_for("b")), Instant::now());
    let e = peer
        .answer(
            Instant::now(),
            &sdp,
            &p,
            &key.verifying_key(),
            &b,
            NOW,
            NOW + 60,
        )
        .unwrap_err();
    assert!(e.contains("bad signature"), "{e}");
}

#[test]
fn a_changed_fingerprint_is_refused() {
    let (sdp, p, key) = offer_from("a");
    let bad = ws::tamper_fingerprint(&sdp);
    assert_ne!(bad, sdp);
    assert!(proof::check(&bad, &p, &key.verifying_key(), NOW).is_err());
}

#[test]
fn a_second_fingerprint_line_is_refused() {
    let (sdp, p, key) = offer_from("a");
    let extra = format!(
        "{sdp}a=fingerprint:sha-256 {}\r\n",
        proof::colon_hex(&[9; 32])
    );
    let e = proof::check(&extra, &p, &key.verifying_key(), NOW).unwrap_err();
    assert!(e.contains("two different"), "{e}");
}

#[test]
fn a_proof_from_another_node_is_refused() {
    let (sdp, _, key) = offer_from("a");
    let mallory = SigningKey::from_bytes(&seed_for("mallory"));
    let p = proof::sign(&mallory, &sdp, NOW + 60).unwrap();
    assert!(proof::check(&sdp, &p, &key.verifying_key(), NOW).is_err());
}

#[test]
fn an_old_proof_is_refused() {
    let (sdp, p, key) = offer_from("a");
    assert!(proof::check(&sdp, &p, &key.verifying_key(), NOW + 61).is_err());
}

#[test]
fn the_expiry_is_signed() {
    let (sdp, mut p, key) = offer_from("a");
    p.expires += 3600;
    assert!(proof::check(&sdp, &p, &key.verifying_key(), NOW).is_err());
}
