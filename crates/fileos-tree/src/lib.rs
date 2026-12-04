// SPDX-License-Identifier: AGPL-3.0-only

//! Files and dirs on an authority, with no I/O: signed changes, one
//! journal in one order, one tree, grants, accounts and keys by dir.
//!
//! This is the planned data model (see the docs page "Self-hosting: the
//! authority, access and accounts"). It will take the place of
//! `fileos-dir`. Nothing uses it yet.
//!
//! - [`entry`]: a [`Change`] that a device signs, with its [`Act`]s, and
//!   the IDs, permissions and policies in them.
//! - [`outcome`]: a change is taken with its [`Effects`], refused with a
//!   [`Refusal`], or waits for what it [`Lack`]s.
//! - [`journal`]: the chain of [`Record`]s of the authority.
//! - [`snapshot`]: the [`State`] at a record, in chunks, and [`replay`] of
//!   the records after it.
//! - [`cut`]: when the journal may be cut, as a [`CutPolicy`].
//! - [`state`]: the [`State`] that the records make, and its queries.
//! - [`keys`]: a key for every dir, wrapped under its dir's key.
//! - [`rules`]: [`take`] judges a change, and [`apply`] puts a record in
//!   the state.
//! - [`roles`]: the [`Authority`], a device ([`Client`]) and a copy
//!   ([`Replica`]).
//! - [`msg`]: the [`Msg`]s between them.
//!
//! Many bodies are not built yet. They panic with "not built yet" and the
//! name of the package that builds them, so no test passes on an empty
//! answer by mistake.
//!
//! This crate is portable: no threads, files, sockets or clocks.

pub mod cut;
pub mod entry;
pub mod journal;
pub mod keys;
pub mod msg;
pub mod outcome;
pub mod roles;
pub mod rules;
pub mod snapshot;
pub mod state;

#[doc(inline)]
pub use cut::{CutFacts, CutPolicy, DefaultCut};
#[doc(inline)]
pub use entry::{AccountAct, Act, Change, Header, Id, Pos, Principal, VersionId};
#[doc(inline)]
pub use journal::{BatchHead, Record, Snapshot, SystemAct, What, verify_chain};
#[doc(inline)]
pub use msg::{Msg, Peer};
#[doc(inline)]
pub use outcome::{Effects, Extras, Lack, Outcome, Refusal};
#[doc(inline)]
pub use roles::{Authority, Client, Replica, Step};
#[doc(inline)]
pub use rules::{apply, take};
#[doc(inline)]
pub use snapshot::{SnapshotError, TailError, check_tail, replay};
#[doc(inline)]
pub use state::State;

/// Stops with a clear message: this part of the contract has its final
/// signature, but no body yet.
#[track_caller]
pub(crate) fn not_built(what: &str) -> ! {
    panic!("not built yet: {what}")
}

#[cfg(test)]
mod tests;
