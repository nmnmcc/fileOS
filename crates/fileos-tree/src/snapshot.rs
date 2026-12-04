// SPDX-License-Identifier: AGPL-3.0-only

//! Snapshots of the state, and replay of the journal after one.
//!
//! A snapshot is the state at one record: [`State::encode`] (sorted CBOR)
//! cut into chunks like any content (see [`fileos_content::content`]), with
//! the root of the chunks signed by the authority in a [`Snapshot`]. Two
//! snapshots of states that are close share most of their chunks, so
//! keeping a few of them costs little more than keeping one.
//!
//! - [`make`] makes a snapshot and the pieces to keep.
//! - [`open`] gets the state back from the pieces, and checks them.
//! - [`replay`] puts the records after a snapshot (the tail) on top.
//! - [`check_tail`] checks records against a signed [`BatchHead`], so a
//!   fork is found.

use fileos_content::{Contents, content};
use fileos_core::{Hash, PublicKey, SecretKey};

use crate::journal::{BatchHead, ChainError, Record, Snapshot, verify_chain};
use crate::rules::apply;
use crate::state::State;

/// Pieces of content to keep by their hash: chunks, and a list of chunks.
pub type Pieces = Vec<(Hash, Vec<u8>)>;

/// Why a snapshot cannot be made or opened.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SnapshotError {
    /// The state has no records yet, so there is nothing to name.
    NoHead,
    /// The authority did not sign it.
    BadSignature,
    /// A piece is missing, or is not the bytes that its hash names.
    Pieces,
    /// The bytes are not a state.
    NotAState(String),
    /// The state in the pieces is not at the record the snapshot names.
    WrongHead,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHead => write!(f, "the state has no records yet"),
            Self::BadSignature => write!(f, "the snapshot is not signed by the authority"),
            Self::Pieces => write!(f, "a piece of the snapshot is missing or changed"),
            Self::NotAState(e) => write!(f, "the snapshot is not a state: {e}"),
            Self::WrongHead => write!(f, "the state is not at the record the snapshot names"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Makes a snapshot of `state`, signed by `key` (the node key of the
/// authority). Gives the snapshot and the pieces to keep.
///
/// # Errors
///
/// [`SnapshotError::NoHead`] for a state with no records.
pub fn make(state: &State, key: &SecretKey) -> Result<(Snapshot, Pieces), SnapshotError> {
    let (pos, record_hash) = state.head().ok_or(SnapshotError::NoHead)?;
    let (root, pieces) = content::split(&state.encode());
    Ok((Snapshot::sign(key, pos, record_hash, root), pieces))
}

/// The state in a snapshot. It checks the signature of `authority`, the
/// hash of every piece, and that the state is at the record that the
/// snapshot names.
///
/// # Errors
///
/// The first check that fails.
pub fn open(
    snapshot: &Snapshot,
    authority: &PublicKey,
    contents: &dyn Contents,
) -> Result<State, SnapshotError> {
    if !snapshot.check(authority) {
        return Err(SnapshotError::BadSignature);
    }
    let bytes = content::join(&snapshot.state_root, contents).ok_or(SnapshotError::Pieces)?;
    let state = State::decode(&bytes).map_err(|e| SnapshotError::NotAState(e.to_string()))?;
    if state.head() != Some((snapshot.pos, snapshot.record_hash)) {
        return Err(SnapshotError::WrongHead);
    }
    Ok(state)
}

/// Puts `tail` on top of `state`.
///
/// The state comes from a snapshot, or is [`State::new`] for the whole
/// journal. It checks that the tail comes right after the head of the
/// state and that its records follow each other, then applies them.
///
/// # Errors
///
/// The first record that does not follow, by its index in `tail`. Nothing
/// is applied then.
///
/// # Panics
///
/// As [`apply`] does, for a record whose body is not built yet.
pub fn replay(mut state: State, tail: &[Record]) -> Result<State, ChainError> {
    let prev = match state.head() {
        Some((last, hash)) => {
            if let Some(first) = tail.first()
                && (Some(first.pos.seq) != last.seq.checked_add(1) || first.pos.term < last.term)
            {
                return Err(ChainError::Order { at: 0 });
            }
            hash
        }
        None => Hash::default(),
    };
    verify_chain(prev, tail)?;
    for record in tail {
        apply(&mut state, record);
    }
    Ok(state)
}

/// Why records do not fit a batch head.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TailError {
    /// The authority did not sign the head.
    BadSignature,
    /// The head is for another tree.
    WrongTree,
    /// The records do not follow each other.
    Chain(ChainError),
    /// The records have another record at the place of the head: the
    /// authority signed two journals.
    Fork { at: usize },
}

impl std::fmt::Display for TailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadSignature => write!(f, "the batch head is not signed by the authority"),
            Self::WrongTree => write!(f, "the batch head is for another tree"),
            Self::Chain(e) => e.fmt(f),
            Self::Fork { at } => write!(f, "record {at} is not the one the batch head names"),
        }
    }
}

impl std::error::Error for TailError {}

/// Checks records against a batch head, so a fork is found.
///
/// `records` follow the record with hash `prev`; the head must be of the
/// tree `tree` and signed by `authority`. When the records have the place
/// of the head, the record there must be the one it names. Gives the hash
/// of the last record (or `prev` when there are none).
///
/// # Errors
///
/// The first check that fails.
pub fn check_tail(
    head: &BatchHead,
    authority: &PublicKey,
    tree: Hash,
    prev: Hash,
    records: &[Record],
) -> Result<Hash, TailError> {
    if !head.check(authority) {
        return Err(TailError::BadSignature);
    }
    if head.tree != tree {
        return Err(TailError::WrongTree);
    }
    let last = verify_chain(prev, records).map_err(TailError::Chain)?;
    if let Some(at) = records.iter().position(|r| r.pos.seq == head.pos.seq)
        && (records[at].pos != head.pos || records[at].hash() != head.hash)
    {
        return Err(TailError::Fork { at });
    }
    Ok(last)
}

#[cfg(test)]
mod tests;
