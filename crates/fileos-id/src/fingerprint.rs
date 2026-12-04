// SPDX-License-Identifier: AGPL-3.0-only

//! Fingerprint proofs: a node says which DTLS certificate is its own.
//!
//! WebRTC lines are encrypted with DTLS. Each end has a certificate, and
//! the other end knows it only by the SHA-256 hash of it, the fingerprint,
//! which comes in the SDP (`a=fingerprint:sha-256 AB:CD:…`). The DTLS
//! handshake checks that the other end has the certificate of that
//! fingerprint. A [`FingerprintProof`] says, signed by the node key, that a
//! fingerprint is the one of that node. So when the handshake ends, the
//! other end is the node: no one else has its certificate.
//!
//! A proof may be bound to an ICE user name (`ufrag`). Then it is good only
//! for the session of that user name: answers in signaling use it. A proof
//! with no user name is for any session: address records use it.
//!
//! The signed message is text, so that any program can make it:
//!
//! ```text
//! fileos webrtc v1\n<node hex>\n<sha256 hex>\n<ufrag or nothing>\n<expires>
//! ```
//!
//! `expires` is in milliseconds since 1970, as a decimal number.

use std::fmt::Write as _;

use fileos_core::{Bytes, Error, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The longest time a proof may be good for: 2 days, in milliseconds, as
/// for address records.
pub const MAX_LIFETIME: u64 = crate::address::MAX_LIFETIME;

/// The fewest characters of an ICE user name (RFC 8839).
pub const MIN_UFRAG: usize = 4;

/// The most characters of an ICE user name (RFC 8839).
pub const MAX_UFRAG: usize = 256;

/// The name of the hash in SDP fingerprints.
pub const SDP_HASH: &str = "sha-256";

/// A node key says that a DTLS certificate fingerprint is its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintProof {
    /// The node that signed.
    pub node: PublicKey,
    /// The SHA-256 hash of the DTLS certificate of the node.
    #[serde(with = "bytes32")]
    pub sha256: [u8; 32],
    /// The ICE user name of the one session the proof is for, or `None`
    /// for every session.
    pub ufrag: Option<String>,
    /// The proof is good until this time, in milliseconds since 1970.
    pub expires: u64,
    pub sig: Signature,
}

fn message(node: PublicKey, sha256: &[u8; 32], ufrag: Option<&str>, expires: u64) -> Vec<u8> {
    format!(
        "fileos webrtc v1\n{node}\n{}\n{}\n{expires}",
        hex(sha256),
        ufrag.unwrap_or("")
    )
    .into_bytes()
}

/// Says if `ufrag` is a good ICE user name: 4 to 256 of the characters
/// `A-Z a-z 0-9 + /` (RFC 8839). With this rule, the signed message of a
/// proof can only be read one way.
pub fn is_ufrag(ufrag: &str) -> bool {
    (MIN_UFRAG..=MAX_UFRAG).contains(&ufrag.len())
        && ufrag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn check_ufrag(ufrag: Option<&str>) -> Result<(), Error> {
    match ufrag {
        Some(u) if !is_ufrag(u) => Err(Error::invalid(format!(
            "not an ICE user name: {:?}",
            u.chars().take(40).collect::<String>()
        ))),
        _ => Ok(()),
    }
}

impl FingerprintProof {
    /// The proof of the node with the key `key` that `sha256` is the
    /// fingerprint of its certificate, for the session `ufrag` (or for every
    /// session), good until `expires`.
    ///
    /// # Errors
    ///
    /// When `ufrag` is not a good ICE user name.
    pub fn sign(
        key: &SecretKey,
        sha256: [u8; 32],
        ufrag: Option<String>,
        expires: u64,
    ) -> Result<Self, Error> {
        check_ufrag(ufrag.as_deref())?;
        let node = key.public();
        let sig = key.sign(&message(node, &sha256, ufrag.as_deref(), expires));
        Ok(Self {
            node,
            sha256,
            ufrag,
            expires,
            sig,
        })
    }

    /// Checks that the proof is of `node`, is signed by it, and is good at
    /// the time `now` (milliseconds since 1970).
    ///
    /// # Errors
    ///
    /// When the proof is not good.
    pub fn check(&self, node: &PublicKey, now: u64) -> Result<(), Error> {
        if self.node != *node {
            return Err(Error::invalid("a fingerprint proof of another node".into()));
        }
        check_ufrag(self.ufrag.as_deref())?;
        if !self.node.verify(
            &message(self.node, &self.sha256, self.ufrag.as_deref(), self.expires),
            &self.sig,
        ) {
            return Err(Error::invalid(
                "a fingerprint proof not signed by its node".into(),
            ));
        }
        if self.expires <= now {
            return Err(Error::invalid("a fingerprint proof that ended".into()));
        }
        if self.expires > now.saturating_add(MAX_LIFETIME) {
            return Err(Error::invalid(
                "a fingerprint proof that is good for too long".into(),
            ));
        }
        Ok(())
    }

    /// Checks that the SDP `sdp` is the one this proof is for: every
    /// `a=fingerprint` line in it is this fingerprint (there is at least
    /// one), and, when the proof has a user name, every `a=ice-ufrag` line
    /// is that name (there is at least one). A line with another hash, such
    /// as `sha-384`, is refused too: else the DTLS handshake could take a
    /// certificate that the node did not sign for.
    ///
    /// This does not check the signature: use [`check`](Self::check) too.
    ///
    /// # Errors
    ///
    /// When the SDP does not go with the proof.
    pub fn check_sdp(&self, sdp: &str) -> Result<(), Error> {
        let mut fingerprints = 0;
        let mut ufrags = 0;
        for line in sdp.lines().map(str::trim) {
            if let Some(value) = line.strip_prefix("a=fingerprint:") {
                if from_sdp(value)? != self.sha256 {
                    return Err(Error::invalid(
                        "the SDP has a fingerprint that the proof is not for".into(),
                    ));
                }
                fingerprints += 1;
            } else if let Some(value) = line.strip_prefix("a=ice-ufrag:")
                && let Some(ufrag) = &self.ufrag
            {
                if value != ufrag {
                    return Err(Error::invalid(
                        "the SDP has an ICE user name that the proof is not for".into(),
                    ));
                }
                ufrags += 1;
            }
        }
        if fingerprints == 0 {
            return Err(Error::invalid("the SDP has no fingerprint".into()));
        }
        if self.ufrag.is_some() && ufrags == 0 {
            return Err(Error::invalid("the SDP has no ICE user name".into()));
        }
        Ok(())
    }
}

/// The value of an SDP `a=fingerprint` line for `sha256`:
/// `sha-256 AB:CD:…`.
pub fn to_sdp(sha256: &[u8; 32]) -> String {
    let mut out = String::with_capacity(SDP_HASH.len() + 1 + 32 * 3);
    out.push_str(SDP_HASH);
    out.push(' ');
    for (i, byte) in sha256.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Reads the value of an SDP `a=fingerprint` line (the part after
/// `a=fingerprint:`). Only `sha-256` is taken, as browsers give it.
///
/// # Errors
///
/// When it is not a SHA-256 fingerprint.
pub fn from_sdp(value: &str) -> Result<[u8; 32], Error> {
    let bad = || {
        Error::invalid(format!(
            "not a sha-256 fingerprint: {:?}",
            value.chars().take(120).collect::<String>()
        ))
    };
    let (hash, hex) = value.trim().split_once(' ').ok_or_else(bad)?;
    if !hash.eq_ignore_ascii_case(SDP_HASH) {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    let mut parts = hex.trim().split(':');
    for byte in &mut out {
        let part = parts.next().ok_or_else(bad)?;
        *byte = hex_byte(part).ok_or_else(bad)?;
    }
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok(out)
}

/// Lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Reads 64 hex characters.
pub(crate) fn read_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = hex_byte(&text[i * 2..i * 2 + 2])?;
    }
    Some(out)
}

/// Two hex characters. `u8::from_str_radix` alone also takes `+f`.
fn hex_byte(text: &str) -> Option<u8> {
    if text.len() != 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(text, 16).ok()
}

/// 32 bytes as a CBOR byte string.
pub(crate) mod bytes32 {
    use super::{Bytes, Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(value: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(value)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let bytes = Bytes::deserialize(d)?;
        bytes
            .0
            .try_into()
            .map_err(|_wrong_length| serde::de::Error::custom("not 32 bytes"))
    }
}

/// `Option<[u8; 32]>` with the bytes as a CBOR byte string.
pub(crate) mod option_bytes32 {
    use super::{Bytes, Deserialize as _, Deserializer, Serialize as _, Serializer};

    #[expect(clippy::ref_option, reason = "serde gives a reference to the field")]
    pub(crate) fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(|v| Bytes(v.to_vec())).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<Bytes>::deserialize(d)?
            .map(|bytes| {
                bytes
                    .0
                    .try_into()
                    .map_err(|_wrong_length| serde::de::Error::custom("not 32 bytes"))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sdp(sha256: &[u8; 32], ufrag: &str) -> String {
        format!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
             m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
             a=ice-ufrag:{ufrag}\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n\
             a=fingerprint:{}\r\na=setup:active\r\n",
            to_sdp(sha256)
        )
    }

    #[test]
    fn a_fingerprint_proof_is_bound_to_its_node_and_ufrag() {
        let key = SecretKey::from_seed(&[1; 32]);
        let node = key.public();
        let other = SecretKey::from_seed(&[2; 32]).public();
        let sha256 = [7; 32];
        let now = 1_000_000;
        let proof =
            FingerprintProof::sign(&key, sha256, Some("abcd".into()), now + 60_000).unwrap();
        let back: FingerprintProof = fileos_core::decode(&fileos_core::encode(&proof)).unwrap();
        assert_eq!(back, proof);
        proof.check(&node, now).unwrap();
        // Not for another node, even one that puts its key in.
        proof.check(&other, now).unwrap_err();
        let mut claimed = proof.clone();
        claimed.node = other;
        claimed.check(&other, now).unwrap_err();
        // A changed user name, fingerprint or time does not check.
        for changed in [
            FingerprintProof {
                ufrag: Some("abce".into()),
                ..proof.clone()
            },
            FingerprintProof {
                ufrag: None,
                ..proof.clone()
            },
            FingerprintProof {
                sha256: [8; 32],
                ..proof.clone()
            },
            FingerprintProof {
                expires: now + 120_000,
                ..proof.clone()
            },
        ] {
            changed.check(&node, now).unwrap_err();
        }
        // A proof for every session does not check as one for a session.
        let any = FingerprintProof::sign(&key, sha256, None, now + 60_000).unwrap();
        any.check(&node, now).unwrap();
        assert_ne!(any.sig, proof.sig);
        // User names that are not ICE user names are refused.
        for bad in ["abc", "ab\ncd", "abcd efgh", &"a".repeat(MAX_UFRAG + 1)] {
            FingerprintProof::sign(&key, sha256, Some(bad.into()), now + 1).unwrap_err();
        }
        // The SDP must have this fingerprint and this user name.
        proof.check_sdp(&sdp(&sha256, "abcd")).unwrap();
        proof.check_sdp(&sdp(&sha256, "wxyz")).unwrap_err();
        proof.check_sdp(&sdp(&[8; 32], "abcd")).unwrap_err();
        proof.check_sdp("v=0\r\na=ice-ufrag:abcd\r\n").unwrap_err();
        any.check_sdp(&sdp(&sha256, "wxyz")).unwrap();
        // One more fingerprint with another hash is refused.
        let more = format!(
            "{}a=fingerprint:sha-384 {}\r\n",
            sdp(&sha256, "abcd"),
            ["AA"; 48].join(":")
        );
        proof.check_sdp(&more).unwrap_err();
    }

    #[test]
    fn an_old_proof_is_refused_after_it_expires() {
        let key = SecretKey::from_seed(&[3; 32]);
        let node = key.public();
        let proof = FingerprintProof::sign(&key, [1; 32], None, 10_000).unwrap();
        proof.check(&node, 9_999).unwrap();
        proof.check(&node, 10_000).unwrap_err();
        proof.check(&node, 50_000).unwrap_err();
        // It may not be good for too long.
        let long = FingerprintProof::sign(&key, [1; 32], None, MAX_LIFETIME + 10).unwrap();
        long.check(&node, 5).unwrap_err();
        long.check(&node, 10).unwrap();
    }

    #[test]
    fn sdp_fingerprints_round_trip() {
        let sha256: [u8; 32] = std::array::from_fn(|i| i as u8 * 7);
        let text = to_sdp(&sha256);
        assert!(text.starts_with("sha-256 00:07:0E:"));
        assert_eq!(from_sdp(&text).unwrap(), sha256);
        assert_eq!(from_sdp(&text.to_lowercase()).unwrap(), sha256);
        assert_eq!(
            from_sdp(&text.replace("sha-256", "SHA-256")).unwrap(),
            sha256
        );
        from_sdp(&text.replace("sha-256", "sha-1")).unwrap_err();
        from_sdp(&text[..text.len() - 3]).unwrap_err();
        from_sdp(&format!("{text}:00")).unwrap_err();
        from_sdp("sha-256").unwrap_err();
        from_sdp(&text.replace("00:", "0:")).unwrap_err();
        assert_eq!(read_hex32(&hex(&sha256)), Some(sha256));
        assert_eq!(read_hex32("00"), None);
        assert_eq!(read_hex32(&format!("+f{}", "0".repeat(62))), None);
        from_sdp(&text.replace("00:", "+0:")).unwrap_err();
    }
}
