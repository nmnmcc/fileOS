// SPDX-License-Identifier: AGPL-3.0-only

//! Address records: where a node is now.
//!
//! An address record says: node `N`, these addresses, number `seq`, good
//! until time `expires`. It is signed by `N`. A record with a bigger `seq`
//! takes the place of one with a smaller `seq`. Records are not kept in any
//! log: they change often, and only the newest counts.
//!
//! Any node can pass a record on, but no node can make a false one.

use fileos_core::{Error, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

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

#[cfg(test)]
mod tests {
    use super::*;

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
