// SPDX-License-Identifier: AGPL-3.0-only

//! The state signed by a checkpoint.

use fileos_core::{Bytes, Hash, PublicKey};
use serde::Serialize;

use super::{FileKind, Given, Id, Principal, Sealed, Version, Wrapped};

/// The state that a checkpoint signs: the newest versions of every file and
/// dir, the links between them, the grants in place, and the last entry of
/// each author.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, serde::Deserialize)]
pub struct Summary {
    /// Every file and dir that is kept, with its kind and newest versions.
    pub files: Vec<(Id, FileKind, Vec<Version>)>,
    /// Every live link: (the act that made it, the dir, the child). Links
    /// with no effect by the tree rule are here too.
    pub links: Vec<(Id, Id, Id)>,
    /// The live links of files that can be the home dir of the file (see
    /// the docs page "Files and dirs"), by the ID of the act that made them.
    pub full_links: Vec<Id>,
    /// For each file and dir that was taken out of a dir, the time of the
    /// latest entry that did it: when it is in the trash, it went there
    /// then.
    pub unlinked: Vec<(Id, u64)>,
    pub grants: Vec<Given>,
    /// Every group, with its owner.
    pub groups: Vec<(Id, Principal)>,
    /// For each identity: the operations of its DID log, and the node
    /// certificates that are still good.
    pub identities: Vec<(Hash, Vec<Bytes>, Vec<Bytes>)>,
    /// Node revocations that are good.
    pub revocations: Vec<Bytes>,
    /// For each author: its last entry and the place of it.
    pub logs: Vec<(PublicKey, Hash, u64)>,
    /// The newest epochs.
    pub epochs: Vec<Hash>,
    /// The sealed keys that the newest versions and the newest epochs still
    /// need. Keys that nothing needs are left out, so content that is gone
    /// cannot be opened again (crypto-shredding).
    pub sealed: Vec<Sealed>,
    /// Keys of files and dirs wrapped under the keys of dirs, in the newest
    /// epochs.
    pub wraps: Vec<(Id, Wrapped)>,
    /// The newest recipient key of each device, with the time it was made.
    pub recipients: Vec<(PublicKey, Bytes, u64)>,
}

impl Summary {
    /// The hash that a checkpoint signs.
    pub fn hash(&self) -> Hash {
        Hash::of_value(self)
    }
}
