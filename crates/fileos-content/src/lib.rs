// SPDX-License-Identifier: AGPL-3.0-only

//! Content of files, with no I/O: bytes cut into chunks at points the
//! content picks, chunks named by their BLAKE3 hash, lists of chunks, and
//! chunks encrypted with the data key of a file.
//!
//! - [`content`]: cut, put together and check content; seal and open it.
//! - [`crypto`]: XChaCha20-Poly1305 and the public commitment to a key.
//! - [`Content`] names the bytes of a version; [`Contents`] is where the
//!   chunks are kept.
//!
//! The old data model (`fileos-dir`) and the new one (`fileos-tree`) both
//! use this crate, so there is one copy of this code.
//!
//! This crate is portable: no threads, files, sockets or clocks.

pub mod content;
pub mod crypto;

use fileos_core::Hash;
use serde::{Deserialize, Serialize};

/// The bytes of a version. The bytes themselves are kept apart, in the
/// content store, in chunks (see [`content`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct Content {
    /// The hash of the bytes when there is one chunk; the hash of the list
    /// of chunks when there are more.
    pub hash: Hash,
    pub size: u64,
    /// True when `hash` names a list of chunks.
    pub chunks: bool,
}

impl Content {
    /// The content with no bytes: the content of every dir.
    pub fn empty() -> Self {
        Self {
            hash: Hash::of(&[]),
            size: 0,
            chunks: false,
        }
    }

    /// The content of `bytes`, cut into chunks as [`content::split`]
    /// does. The caller keeps the pieces that `split` gives.
    pub fn of(bytes: &[u8]) -> Self {
        content::split(bytes).0
    }
}

/// The content store, as the data model sees it: chunks and lists by hash.
pub trait Contents {
    fn has(&self, hash: Hash) -> bool;
    fn get(&self, hash: Hash) -> Option<Vec<u8>>;
}
