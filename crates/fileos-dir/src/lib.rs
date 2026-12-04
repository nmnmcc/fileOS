// SPDX-License-Identifier: AGPL-3.0-only

//! Files and dirs, with no I/O: signed logs in a causal graph, files and
//! dirs with fixed IDs in one tree, grants with strong removal, and keys
//! that follow dirs.
//!
//! This is the data model of the kernel (see the docs pages "The model",
//! "Data" and "Files and dirs"). A [`Log`] is the unit of sync, owners and
//! keys, and holds one top dir and what is under it. Every writer signs its
//! own chain of entries, and the chains make one causal graph. There
//! is no ordering node: every node can write at any time, also when offline,
//! and every node that has the same entries gets the same state.
//!
//! - [`Entry`] holds signed acts such as a write or a grant.
//! - [`content`]: content in chunks, cut at points the content picks.
//! - [`Log`] gives the state that comes from its entries: files, dirs, the
//!   tree and grants.
//! - [`Node`] moves entries and content between nodes.
//! - [`work`]: which node handles each event of an app, with fallback.
//!
//! This crate is portable: no threads, files, sockets or clocks.

pub mod crypto;
mod entry;
mod log;
mod sync;
pub mod work;

/// Content in chunks. It is in `fileos-content`, which `fileos-tree` uses too.
pub use fileos_content::content;

#[doc(inline)]
pub use entry::{
    Act, Adopted, AdoptedGrant, AdoptedGroup, Content, Effect, Entry, FileKind, Head, Header, Id,
    KeyRef, NAME_MAX, Permission, Principal, Resource, Retention, Sealed, good_name,
};
#[doc(inline)]
pub use log::{
    EPOCH_MAX_AGE, File, Given, Grant, Keyring, Leave, Leaving, LocalState, Log, Move, Snapshot,
    Summary, Unsettled, Version,
};
#[doc(inline)]
pub use sync::{Contents, Event, Msg, Node, Sealing, Step};

#[cfg(test)]
mod tests;
