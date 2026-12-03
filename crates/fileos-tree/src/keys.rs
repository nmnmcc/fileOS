// SPDX-License-Identifier: AGPL-3.0-only

//! Keys that follow dirs, with no epochs.
//!
//! - Every dir has a random key, kept **wrapped** under the key of the dir
//!   it is in. The top dir's key is a secret of the authority, not in the
//!   tree. Whoever has the key of a dir can open the keys of everything under
//!   it, but not of the dirs above it or beside it (as in Cryptree).
//! - Every file has a random **data key**. Its chunks are sealed with it
//!   (see `fileos_content::content::seal`), and it is wrapped under the key
//!   of the dir the file is in.
//! - A move wraps only the key of the node that moved again, under its new
//!   dir. Dropping a wrap of a data key deletes the file for good
//!   (crypto-shredding).
//!
//! The authority makes and keeps the keys: it sees the plain data, as any
//! home NAS does. Keys are against copies that are not fully trusted. So
//! no keys go to devices, and there are no epochs or HPKE here.
//!
//! A wrap names the dir whose key wraps it and the node it is the key of,
//! and both are in its associated data, so a wrap cannot be copied to
//! another place. It has a public commitment to the key, so every node can
//! check, with no keys, that two wraps hold the same key.

use fileos_content::crypto::{self, Key, commit};
use fileos_core::{Bytes, Hash};
use serde::{Deserialize, Serialize};

use crate::entry::Id;

/// The key of a dir, or the data key of a file, wrapped under the key of
/// the dir it is in.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Wrapped {
    /// The dir whose key wraps it.
    pub dir: Id,
    /// The file or dir it is the key of.
    pub to: Id,
    /// The commitment to the key (see `fileos_content::crypto::commit`).
    pub commit: Hash,
    pub nonce: Bytes,
    pub sealed: Bytes,
}

fn aad(dir: &Id, to: &Id) -> Vec<u8> {
    fileos_core::encode(&("fileOS tree key", dir, to))
}

/// Wraps `key`, the key of `to`, with `kek`, the key of the dir `dir`.
/// `fill` gives random bytes for the nonce; the caller has the source of
/// randomness, so a simulation is the same every time.
pub fn wrap(kek: &Key, dir: Id, to: Id, key: &Key, fill: &mut dyn FnMut(&mut [u8])) -> Wrapped {
    let mut nonce = [0; 24];
    fill(&mut nonce);
    Wrapped {
        dir,
        to,
        commit: commit(key),
        nonce: Bytes(nonce.to_vec()),
        sealed: Bytes(crypto::seal(kek, &nonce, key, &aad(&dir, &to))),
    }
}

/// Unwraps a key with `kek`, the key of its dir. `None` when the key is
/// wrong, the wrap was changed or moved, or the key is not the one its
/// commitment says.
pub fn unwrap(kek: &Key, wrapped: &Wrapped) -> Option<Key> {
    let nonce: [u8; 24] = wrapped.nonce.0.as_slice().try_into().ok()?;
    let key = crypto::open(
        kek,
        &nonce,
        &wrapped.sealed.0,
        &aad(&wrapped.dir, &wrapped.to),
    )?;
    let key: Key = key.try_into().ok()?;
    (commit(&key) == wrapped.commit).then_some(key)
}
