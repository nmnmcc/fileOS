// SPDX-License-Identifier: AGPL-3.0-only

//! The node key signs its DTLS fingerprint.
//!
//! Signed text: `"fileos webrtc v1\n" || hex(sha256) || "\n" || ice-ufrag ||
//! "\n" || expires`, with lower-case hex and no colons, and `expires` in Unix
//! seconds as a decimal number. The other side checks the signature BEFORE it
//! gives the SDP to WebRTC. WebRTC then makes the DTLS handshake match the
//! fingerprint, so a signaling server in the middle cannot change it.
//!
//! The browser page (`web/index.html`) makes and checks the same text with
//! WebCrypto Ed25519.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const CONTEXT: &str = "fileos webrtc v1";

#[derive(Clone, Debug)]
pub struct Proof {
    pub key: [u8; 32],
    pub expires: u64,
    pub sig: [u8; 64],
}

/// The one sha-256 fingerprint and the one ice-ufrag of an SDP.
///
/// An SDP with two different fingerprints or two different ufrags is refused:
/// a browser takes a certificate that matches ANY of its fingerprints, so a
/// second line would let someone in the middle add their own.
pub fn sdp_identity(sdp: &str) -> Result<([u8; 32], String), String> {
    let mut fp: Option<[u8; 32]> = None;
    let mut ufrag: Option<String> = None;
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            let (alg, value) = rest.split_once(' ').ok_or("bad fingerprint line")?;
            if !alg.eq_ignore_ascii_case("sha-256") {
                return Err(format!("fingerprint with {alg}: only sha-256 is taken"));
            }
            let f = parse_colon_hex(value.trim())?;
            if fp.is_some_and(|x| x != f) {
                return Err("two different fingerprints".into());
            }
            fp = Some(f);
        } else if let Some(u) = line.strip_prefix("a=ice-ufrag:") {
            let u = u.trim().to_string();
            if ufrag.as_ref().is_some_and(|x| *x != u) {
                return Err("two different ice-ufrag values".into());
            }
            ufrag = Some(u);
        }
    }
    Ok((
        fp.ok_or("no sha-256 fingerprint")?,
        ufrag.ok_or("no ice-ufrag")?,
    ))
}

pub fn transcript(fp: &[u8; 32], ufrag: &str, expires: u64) -> Vec<u8> {
    format!("{CONTEXT}\n{}\n{ufrag}\n{expires}", hex(fp)).into_bytes()
}

pub fn sign(key: &SigningKey, sdp: &str, expires: u64) -> Result<Proof, String> {
    let (fp, ufrag) = sdp_identity(sdp)?;
    let sig = key.sign(&transcript(&fp, &ufrag, expires)).to_bytes();
    Ok(Proof {
        key: key.verifying_key().to_bytes(),
        expires,
        sig,
    })
}

/// `expected` is the key we already know for this peer: from the rendezvous
/// record, an invite, or the family's list of nodes. Never the key in the
/// message itself.
pub fn check(
    sdp: &str,
    proof: &Proof,
    expected: &VerifyingKey,
    now_unix: u64,
) -> Result<(), String> {
    if proof.key != expected.to_bytes() {
        return Err("signed by another key".into());
    }
    if proof.expires < now_unix {
        return Err("proof is too old".into());
    }
    let (fp, ufrag) = sdp_identity(sdp)?;
    expected
        .verify(
            &transcript(&fp, &ufrag, proof.expires),
            &Signature::from_bytes(&proof.sig),
        )
        .map_err(|_| "bad signature on the DTLS fingerprint".to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!("want {} hex digits, got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn parse_colon_hex(s: &str) -> Result<[u8; 32], String> {
    unhex::<32>(&s.replace(':', "").to_ascii_lowercase())
}

/// `AB:CD:...` as SDP writes it.
pub fn colon_hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
