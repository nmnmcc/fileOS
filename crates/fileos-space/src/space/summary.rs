// SPDX-License-Identifier: AGPL-3.0-only

//! The state signed by a checkpoint.

use fileos_core::{Bytes, Hash, PublicKey};
use serde::Serialize;

use super::{Given, Id, Principal, Sealed, Version, Wrapped};

/// The state that a checkpoint signs: the newest versions of every file,
/// the grants in place, and the last entry of each log.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, serde::Deserialize)]
pub struct Summary {
    pub files: Vec<(Id, Vec<Version>)>,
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
    /// The data keys of files, wrapped again under the newest epochs.
    pub rewrap: Vec<(Id, Wrapped)>,
    /// The newest recipient key of each device, with the time it was made.
    pub recipients: Vec<(PublicKey, Bytes, u64)>,
}

impl Summary {
    /// The hash that a checkpoint signs.
    pub fn hash(&self) -> Hash {
        Hash::of_value(self)
    }
}
