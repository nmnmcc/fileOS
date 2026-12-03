// SPDX-License-Identifier: AGPL-3.0-only

//! The journal of the authority: one chain of records, in one order.
//!
//! The tree on the authority is the truth. The journal only says what
//! changed lately: it is for sync and for getting back after a crash, and it
//! can be cut (like the journal of ext4 or the WAL of a database) once a
//! snapshot holds the state. Every record names the hash of the record
//! before it, so a changed, lost or forked record is found.

use fileos_content::Content;
use fileos_core::{Hash, PublicKey, SecretKey, Signature, encode};
use serde::{Deserialize, Serialize};

use crate::entry::{AccountAct, Change, Id, Pos, VersionId};
use crate::outcome::{Effects, Extras, Refusal};

/// One record of the journal.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Record {
    pub pos: Pos,
    /// The hash of the record before it ([`Record::hash`]). The genesis
    /// record has the zero hash.
    pub prev: Hash,
    /// The time of the authority when it wrote the record, in milliseconds
    /// since 1970.
    pub time: u64,
    pub what: What,
}

impl Record {
    /// The hash of the record, which the next record names.
    pub fn hash(&self) -> Hash {
        Hash::of_value(&("fileOS record", self))
    }
}

/// What a record says.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum What {
    /// A change was taken, with what it did and the keys the authority made
    /// for it.
    Taken {
        change: Change,
        effects: Effects,
        extras: Extras,
    },
    /// A change was refused. The record keeps the number of the device in
    /// order, and the reason goes to the devices of the author.
    Refused {
        author: PublicKey,
        number: u64,
        change: Hash,
        reason: Refusal,
    },
    /// The authority did something itself.
    System { act: SystemAct, effects: Effects },
}

/// Something the authority does itself.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SystemAct {
    /// The first record. Its hash names the tree. It makes the top dir, the
    /// admin's account with its home dir, and the admin's first device.
    /// The authority picks the IDs at random.
    Genesis {
        top: Id,
        admin: Id,
        name: String,
        home: Id,
        device: PublicKey,
        label: String,
        /// The node key of the authority, which signs batch heads.
        authority: PublicKey,
    },
    /// An act on accounts that no known device could sign: the credentials
    /// of a new device or an invited person, after `fileos-auth` checked
    /// the ceremony. Acts by devices that are known come in changes
    /// ([`Act::Account`](crate::entry::Act::Account)).
    Account { act: AccountAct, ceremony: Ceremony },
    /// Retention: versions and nodes that are no longer kept. Their data
    /// keys are dropped.
    Expire {
        nodes: Vec<Id>,
        versions: Vec<VersionId>,
    },
    /// A server node that keeps a copy. A copy that is not `trusted` gets
    /// only sealed data.
    ReplicaAdded { key: PublicKey, trusted: bool },
    /// Another node is the authority from here.
    Handover(Handover),
}

/// How a person showed who they are before the authority wrote a
/// [`SystemAct::Account`]. `fileos-auth` checks it; the journal keeps which
/// one it was.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Ceremony {
    /// The pairing code shown by the box, at setup.
    Pairing,
    /// An invite, by the hash of its code.
    Invite { code: Hash },
    /// A sign-in with this passkey, on a device that is new.
    Passkey { credential: fileos_core::Bytes },
}

fn signed<T: Serialize>(purpose: &str, value: &T) -> Vec<u8> {
    encode(&(purpose, value))
}

/// The newest record of a batch, signed by the node key of the authority.
/// It goes with every feed and journal message, so a reader finds a fork
/// or a rollback.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct BatchHead {
    pub tree: Hash,
    pub pos: Pos,
    /// The hash of the record at `pos`.
    pub hash: Hash,
    pub sig: Signature,
}

impl BatchHead {
    pub fn sign(key: &SecretKey, tree: Hash, pos: Pos, hash: Hash) -> Self {
        let sig = key.sign(&signed("fileOS batch head", &(tree, pos, hash)));
        Self {
            tree,
            pos,
            hash,
            sig,
        }
    }

    /// Says if `authority` signed it.
    pub fn check(&self, authority: &PublicKey) -> bool {
        authority.verify(
            &signed("fileOS batch head", &(self.tree, self.pos, self.hash)),
            &self.sig,
        )
    }
}

/// The state at a record, kept so that the journal before it can be cut.
/// The state is in sorted CBOR, cut into chunks like any content.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub pos: Pos,
    pub record_hash: Hash,
    pub state_root: Content,
    pub sig: Signature,
}

impl Snapshot {
    pub fn sign(key: &SecretKey, pos: Pos, record_hash: Hash, state_root: Content) -> Self {
        let sig = key.sign(&signed("fileOS snapshot", &(pos, record_hash, state_root)));
        Self {
            pos,
            record_hash,
            state_root,
            sig,
        }
    }

    /// Says if `authority` signed it.
    pub fn check(&self, authority: &PublicKey) -> bool {
        authority.verify(
            &signed(
                "fileOS snapshot",
                &(self.pos, self.record_hash, self.state_root),
            ),
            &self.sig,
        )
    }
}

/// A move of the authority to another node, signed by an admin device key
/// or the recovery key. The new term starts after `from`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Handover {
    pub tree: Hash,
    pub term: u32,
    /// The node key of the new authority.
    pub authority: PublicKey,
    /// The last record of the old term that stays, and its hash.
    pub from: (Pos, Hash),
    /// Why, for people.
    pub reason: String,
    /// The key that signed it. Whether it may is checked against the
    /// accounts in the state (package D7).
    pub admin: PublicKey,
    pub sig: Signature,
}

impl Handover {
    pub fn sign(
        key: &SecretKey,
        tree: Hash,
        term: u32,
        authority: PublicKey,
        from: (Pos, Hash),
        reason: String,
    ) -> Self {
        let admin = key.public();
        let sig = key.sign(&signed(
            "fileOS handover",
            &(tree, term, authority, from, &reason, admin),
        ));
        Self {
            tree,
            term,
            authority,
            from,
            reason,
            admin,
            sig,
        }
    }

    /// Says if the signature is good. It does not say if `admin` may sign
    /// a handover.
    pub fn signature_is_good(&self) -> bool {
        self.admin.verify(
            &signed(
                "fileOS handover",
                &(
                    self.tree,
                    self.term,
                    self.authority,
                    self.from,
                    &self.reason,
                    self.admin,
                ),
            ),
            &self.sig,
        )
    }
}

/// A broken chain, at the index of the first bad record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChainError {
    /// The record does not name the hash of the record before it.
    Link { at: usize },
    /// The record is not the next place: its number is not one more than
    /// the number before it, or its term is older.
    Order { at: usize },
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Link { at } => write!(f, "record {at} does not name the record before it"),
            Self::Order { at } => write!(f, "record {at} is not in order"),
        }
    }
}

impl std::error::Error for ChainError {}

/// Checks that `records` follow the record with hash `prev`, and each other,
/// in order. Gives the hash of the last one (or `prev` when there are
/// none).
///
/// # Errors
///
/// The first record that does not follow.
pub fn verify_chain(prev: Hash, records: &[Record]) -> Result<Hash, ChainError> {
    let mut hash = prev;
    let mut last: Option<Pos> = None;
    for (at, record) in records.iter().enumerate() {
        if record.prev != hash {
            return Err(ChainError::Link { at });
        }
        if let Some(last) = last
            && (Some(record.pos.seq) != last.seq.checked_add(1) || record.pos.term < last.term)
        {
            return Err(ChainError::Order { at });
        }
        last = Some(record.pos);
        hash = record.hash();
    }
    Ok(hash)
}
