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
    /// Every live place: (the act that made it, the dir, the child).
    /// Places with no effect by the tree rule are here too.
    pub links: Vec<(Id, Id, Id)>,
    /// Every live reference: (the act that made it, the dir, the child).
    pub refs: Vec<(Id, Id, Id)>,
    /// Every live link to a file or dir in another log: (the act that made
    /// it, the dir, the child, the log of the child, a place).
    pub outside: Vec<(Id, Id, Id, Hash, bool)>,
    /// Files and dirs that went to another log, with the log: those that
    /// links name, and the top dir when this log goes on in another.
    pub moved: Vec<(Id, Hash)>,
    /// The moves out of this log, kept as long as deleted files are, so
    /// acts made at the same time as one still go where the files went
    /// after a checkpoint: (a file or dir that went, the log it went to,
    /// the `Moved` act, the node that moved, the time of the move).
    pub moves: Vec<(Id, Hash, Id, Id, u64)>,
    /// The `Again` marks of entries that took effect, kept as long as the
    /// moves are, so a node does not do again what they say is done after
    /// a checkpoint: (the author, an act it names, the act that writes it
    /// again, when there is one, the log of the mark, the time).
    pub again: Vec<(PublicKey, Id, Option<Id>, Hash, u64)>,
    /// The files and dirs in `files` that a `Create` of this log made
    /// (not brought by an `Adopt`), and that every checkpoint since kept.
    /// An adopt of an ID from the same entry as one of them has no effect.
    pub made_here: Vec<Id>,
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
    /// The key commitments that the `Create` of a dir or the start of an
    /// epoch made, in the newest epochs: (the file or dir, the epoch, the
    /// commitment).
    pub commits: Vec<(Id, Hash, Hash)>,
    /// The newest recipient key of each device, with the time it was made.
    pub recipients: Vec<(PublicKey, Bytes, u64)>,
}

impl Summary {
    /// The hash that a checkpoint signs.
    pub fn hash(&self) -> Hash {
        Hash::of_value(self)
    }
}
