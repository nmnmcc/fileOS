// SPDX-License-Identifier: AGPL-3.0-only

//! Address records: where a node is now.
//!
//! An address record says: node `N`, these addresses, number `seq`, good
//! until time `expires`. It is signed by `N`. A record with a bigger `seq`
//! takes the place of one with a smaller `seq`. Records are not kept in any
//! log: they change often, and only the newest counts.
//!
//! Any node can pass a record on, but no node can make a false one.
//!
//! There are two formats. [`AddressRecord`] (version 1) has libp2p
//! multiaddrs. [`AddressRecord2`] (version 2) is for WebRTC: ICE
//! candidates, a proof of the DTLS fingerprint of the node, and the
//! rendezvous nodes where it waits for signaling. Version 1 stays until the
//! network moves to WebRTC.

use fileos_core::{Error, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

use crate::fingerprint::FingerprintProof;
use crate::reach::{Candidate, Reach};

/// The version of the address record format.
pub const VERSION: u64 = 1;

/// The most addresses in one record.
pub const MAX_ADDRS: usize = 8;

/// The most bytes of one address.
pub const MAX_ADDR_BYTES: usize = 256;

/// The most bytes of one record.
pub const MAX_RECORD_BYTES: usize = 3072;

/// The longest time a record may be good for: 2 days, in milliseconds.
pub const MAX_LIFETIME: u64 = 2 * 24 * 60 * 60 * 1000;

/// Where node `node` is, signed by it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord {
    pub version: u64,
    pub node: PublicKey,
    /// libp2p multiaddrs, the best first.
    pub addrs: Vec<String>,
    /// A bigger number takes the place of a smaller one.
    pub seq: u64,
    /// The record is good until this time, in milliseconds since 1970.
    pub expires: u64,
    pub sig: Signature,
}

fn message(version: u64, node: PublicKey, addrs: &[String], seq: u64, expires: u64) -> Vec<u8> {
    encode(&("fileOS address record", version, node, addrs, seq, expires))
}

impl AddressRecord {
    /// The record of the node with the key `key`.
    ///
    /// # Errors
    ///
    /// When there are too many addresses, or one is too long.
    pub fn sign(
        key: &SecretKey,
        addrs: Vec<String>,
        seq: u64,
        expires: u64,
    ) -> Result<Self, Error> {
        check_addrs(&addrs)?;
        let node = key.public();
        let sig = key.sign(&message(VERSION, node, &addrs, seq, expires));
        Ok(Self {
            version: VERSION,
            node,
            addrs,
            seq,
            expires,
            sig,
        })
    }

    /// Checks the signature and the limits, and that the record is good at
    /// the time `now` (milliseconds since 1970).
    ///
    /// # Errors
    ///
    /// When the record is not good.
    pub fn check(&self, now: u64) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::invalid(format!(
                "an address record of version {}",
                self.version
            )));
        }
        check_addrs(&self.addrs)?;
        if !self.node.verify(
            &message(self.version, self.node, &self.addrs, self.seq, self.expires),
            &self.sig,
        ) {
            return Err(Error::invalid(
                "an address record not signed by its node".into(),
            ));
        }
        if self.expires <= now {
            return Err(Error::invalid("an address record that ended".into()));
        }
        if self.expires > now.saturating_add(MAX_LIFETIME) {
            return Err(Error::invalid(
                "an address record that is good for too long".into(),
            ));
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    /// # Errors
    ///
    /// When the bytes are too many, or are not a record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::invalid(format!(
                "an address record has at most {MAX_RECORD_BYTES} bytes"
            )));
        }
        decode(bytes)
    }
}

fn check_addrs(addrs: &[String]) -> Result<(), Error> {
    if addrs.len() > MAX_ADDRS {
        return Err(Error::invalid(format!(
            "an address record has at most {MAX_ADDRS} addresses"
        )));
    }
    if addrs.iter().any(|a| a.len() > MAX_ADDR_BYTES) {
        return Err(Error::invalid(format!(
            "an address has at most {MAX_ADDR_BYTES} bytes"
        )));
    }
    Ok(())
}

/// The version of the second address record format.
pub const VERSION_2: u64 = 2;

/// The most ICE candidates in one [`AddressRecord2`]: IPv4 and IPv6, each
/// as host, server reflexive and relay, on UDP and TCP, with room left.
pub const MAX_CANDIDATES: usize = 16;

/// The most rendezvous nodes in one [`AddressRecord2`].
pub const MAX_RENDEZVOUS: usize = 4;

/// The most bytes of one [`AddressRecord2`], as for version 1. A record
/// with every limit at its top fits.
pub const MAX_RECORD_2_BYTES: usize = MAX_RECORD_BYTES;

/// Where node `node` is, for WebRTC, signed by it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord2 {
    /// [`VERSION_2`].
    pub version: u64,
    pub node: PublicKey,
    /// ICE candidates, the best first.
    pub candidates: Vec<Candidate>,
    /// The proof that the DTLS fingerprint of the node is its own, for
    /// every session (with no ICE user name). With it and a candidate,
    /// others can connect with no signaling.
    pub proof: FingerprintProof,
    /// The rendezvous nodes where the node waits for signaling.
    pub rendezvous: Vec<Reach>,
    /// A bigger number takes the place of a smaller one.
    pub seq: u64,
    /// The record is good until this time, in milliseconds since 1970.
    pub expires: u64,
    pub sig: Signature,
}

fn message_2(
    version: u64,
    node: PublicKey,
    candidates: &[Candidate],
    proof: &FingerprintProof,
    rendezvous: &[Reach],
    seq: u64,
    expires: u64,
) -> Vec<u8> {
    encode(&(
        "fileOS address record",
        version,
        node,
        candidates,
        proof,
        rendezvous,
        seq,
        expires,
    ))
}

fn check_limits_2(
    candidates: &[Candidate],
    proof: &FingerprintProof,
    rendezvous: &[Reach],
) -> Result<(), Error> {
    if proof.ufrag.is_some() {
        return Err(Error::invalid(
            "an address record with a fingerprint proof for one session".into(),
        ));
    }
    if candidates.len() > MAX_CANDIDATES {
        return Err(Error::invalid(format!(
            "an address record has at most {MAX_CANDIDATES} candidates"
        )));
    }
    if rendezvous.len() > MAX_RENDEZVOUS {
        return Err(Error::invalid(format!(
            "an address record has at most {MAX_RENDEZVOUS} rendezvous nodes"
        )));
    }
    rendezvous.iter().try_for_each(Reach::check)
}

impl AddressRecord2 {
    /// The record of the node with the key `key`, with the proof of its
    /// fingerprint.
    ///
    /// # Errors
    ///
    /// When the proof is of another node or for one session only, a limit
    /// is not kept, or the record is too big.
    pub fn sign(
        key: &SecretKey,
        candidates: Vec<Candidate>,
        proof: FingerprintProof,
        rendezvous: Vec<Reach>,
        seq: u64,
        expires: u64,
    ) -> Result<Self, Error> {
        check_limits_2(&candidates, &proof, &rendezvous)?;
        let node = key.public();
        if proof.node != node {
            return Err(Error::invalid(
                "the fingerprint proof is of another node".into(),
            ));
        }
        let sig = key.sign(&message_2(
            VERSION_2,
            node,
            &candidates,
            &proof,
            &rendezvous,
            seq,
            expires,
        ));
        let record = Self {
            version: VERSION_2,
            node,
            candidates,
            proof,
            rendezvous,
            seq,
            expires,
            sig,
        };
        if record.to_bytes().len() > MAX_RECORD_2_BYTES {
            return Err(Error::invalid(format!(
                "an address record has at most {MAX_RECORD_2_BYTES} bytes"
            )));
        }
        Ok(record)
    }

    /// Checks the signature, the limits and the fingerprint proof, and that
    /// the record is good at the time `now` (milliseconds since 1970).
    ///
    /// # Errors
    ///
    /// When the record is not good.
    pub fn check(&self, now: u64) -> Result<(), Error> {
        if self.version != VERSION_2 {
            return Err(Error::invalid(format!(
                "an address record of version {}, not {VERSION_2}",
                self.version
            )));
        }
        check_limits_2(&self.candidates, &self.proof, &self.rendezvous)?;
        if !self.node.verify(
            &message_2(
                self.version,
                self.node,
                &self.candidates,
                &self.proof,
                &self.rendezvous,
                self.seq,
                self.expires,
            ),
            &self.sig,
        ) {
            return Err(Error::invalid(
                "an address record not signed by its node".into(),
            ));
        }
        if self.expires <= now {
            return Err(Error::invalid("an address record that ended".into()));
        }
        if self.expires > now.saturating_add(MAX_LIFETIME) {
            return Err(Error::invalid(
                "an address record that is good for too long".into(),
            ));
        }
        self.proof.check(&self.node, now)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    /// # Errors
    ///
    /// When the bytes are too many, or are not a record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_2_BYTES {
            return Err(Error::invalid(format!(
                "an address record has at most {MAX_RECORD_2_BYTES} bytes"
            )));
        }
        decode(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reach::CandidateKind;

    fn candidates(n: usize) -> Vec<Candidate> {
        (0..n)
            .map(|i| Candidate {
                kind: [
                    CandidateKind::Host,
                    CandidateKind::Srflx,
                    CandidateKind::Prflx,
                    CandidateKind::Relay,
                ][i % 4],
                addr: format!("[2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}]:65535")
                    .parse()
                    .unwrap(),
                tcp: i % 2 == 1,
            })
            .collect()
    }

    fn rendezvous(n: usize) -> Vec<Reach> {
        (0..n)
            .map(|i| Reach {
                node: SecretKey::from_seed(&[50 + i as u8; 32]).public(),
                addrs: vec![
                    "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
                        .parse()
                        .unwrap();
                    crate::reach::MAX_REACH_ADDRS
                ],
                fingerprint: Some([0xff; 32]),
            })
            .collect()
    }

    #[test]
    fn address_records_v2_are_signed_by_their_node() {
        let key = SecretKey::from_seed(&[1; 32]);
        let node = key.public();
        let now = 5_000;
        let proof = FingerprintProof::sign(&key, [9; 32], None, 20_000).unwrap();
        let record =
            AddressRecord2::sign(&key, candidates(3), proof.clone(), rendezvous(1), 7, 10_000)
                .unwrap();
        let back = AddressRecord2::from_bytes(&record.to_bytes()).unwrap();
        assert_eq!(back, record);
        back.check(now).unwrap();
        // It ends.
        back.check(10_000).unwrap_err();
        // It may not be good for too long.
        let long = AddressRecord2::sign(
            &key,
            Vec::new(),
            FingerprintProof::sign(&key, [9; 32], None, MAX_LIFETIME + 10).unwrap(),
            Vec::new(),
            7,
            MAX_LIFETIME + 10,
        )
        .unwrap();
        long.check(5).unwrap_err();
        // A changed record does not check.
        let mut forged = record.clone();
        forged.candidates[0].addr = "203.0.113.9:1".parse().unwrap();
        forged.check(now).unwrap_err();
        let mut forged = record.clone();
        forged.proof = FingerprintProof::sign(&key, [10; 32], None, 20_000).unwrap();
        forged.check(now).unwrap_err();
        let mut forged = record.clone();
        forged.rendezvous.clear();
        forged.check(now).unwrap_err();
        let mut other = record.clone();
        other.node = SecretKey::from_seed(&[2; 32]).public();
        other.check(now).unwrap_err();
        // The proof must be of the node, and good now.
        let stranger = SecretKey::from_seed(&[3; 32]);
        let their_proof = FingerprintProof::sign(&stranger, [9; 32], None, 20_000).unwrap();
        AddressRecord2::sign(&key, Vec::new(), their_proof, Vec::new(), 1, 10_000).unwrap_err();
        let short = FingerprintProof::sign(&key, [9; 32], None, 6_000).unwrap();
        let record = AddressRecord2::sign(&key, Vec::new(), short, Vec::new(), 1, 10_000).unwrap();
        record.check(now).unwrap();
        record.check(6_000).unwrap_err();
        // Version 1 bytes are not a version 2 record.
        let v1 = AddressRecord::sign(&key, vec!["/ip4/192.0.2.1/tcp/1".into()], 1, 10_000).unwrap();
        AddressRecord2::from_bytes(&v1.to_bytes()).unwrap_err();
        assert_eq!(proof.node, node);
    }

    #[test]
    fn address_records_v2_have_limits() {
        let key = SecretKey::from_seed(&[1; 32]);
        let proof = FingerprintProof::sign(&key, [9; 32], None, u64::MAX).unwrap();
        // Every limit at its top fits.
        let full = AddressRecord2::sign(
            &key,
            candidates(MAX_CANDIDATES),
            proof.clone(),
            rendezvous(MAX_RENDEZVOUS),
            u64::MAX,
            u64::MAX,
        )
        .unwrap();
        assert!(full.to_bytes().len() <= MAX_RECORD_2_BYTES);
        AddressRecord2::sign(
            &key,
            candidates(MAX_CANDIDATES + 1),
            proof.clone(),
            Vec::new(),
            1,
            2,
        )
        .unwrap_err();
        AddressRecord2::sign(
            &key,
            Vec::new(),
            proof.clone(),
            rendezvous(MAX_RENDEZVOUS + 1),
            1,
            2,
        )
        .unwrap_err();
        let mut empty = rendezvous(1);
        empty[0].addrs.clear();
        AddressRecord2::sign(&key, Vec::new(), proof, empty, 1, 2).unwrap_err();
        // A proof for one session is not for a record.
        let session = FingerprintProof::sign(&key, [9; 32], Some("abcd".into()), 2).unwrap();
        AddressRecord2::sign(&key, Vec::new(), session, Vec::new(), 1, 2).unwrap_err();
        AddressRecord2::from_bytes(&vec![0; MAX_RECORD_2_BYTES + 1]).unwrap_err();
    }

    #[test]
    fn records_are_signed_by_their_node() {
        let key = SecretKey::from_seed(&[1; 32]);
        let addrs = vec!["/ip4/192.0.2.1/tcp/4001".to_string()];
        let record = AddressRecord::sign(&key, addrs.clone(), 7, 10_000).unwrap();
        let back = AddressRecord::from_bytes(&record.to_bytes()).unwrap();
        back.check(5_000).unwrap();
        // It ends.
        back.check(10_000).unwrap_err();
        // It may not be good for too long.
        let long = AddressRecord::sign(&key, addrs.clone(), 7, MAX_LIFETIME + 10).unwrap();
        long.check(5).unwrap_err();
        // A changed record does not check.
        let mut forged = record.clone();
        forged.addrs = vec!["/ip4/203.0.113.9/tcp/1".into()];
        forged.check(5_000).unwrap_err();
        let mut other = record;
        other.node = SecretKey::from_seed(&[2; 32]).public();
        other.check(5_000).unwrap_err();
        // Limits.
        AddressRecord::sign(&key, vec![String::new(); MAX_ADDRS + 1], 1, 2).unwrap_err();
        AddressRecord::sign(&key, vec!["x".repeat(MAX_ADDR_BYTES + 1)], 1, 2).unwrap_err();
    }
}
