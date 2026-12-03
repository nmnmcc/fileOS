// SPDX-License-Identifier: AGPL-3.0-only

//! Messages between devices, copies and the authority. They are CBOR, and
//! travel as bytes on the tree channel of a line.

use fileos_content::Content;
use fileos_core::{Bytes, Error, Hash, PublicKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

use crate::entry::{Change, FileKind, Id, Pos, VersionId};
use crate::journal::{BatchHead, Handover, Record};
use crate::outcome::Outcome;

/// A line to another node or browser: the `Link` handle of `fileos-net`.
pub type Peer = u64;

/// A message.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Msg {
    /// Changes of a device, in number order.
    Submit(Vec<Change>),
    /// The answer to the change of the device with this number.
    Outcome {
        number: u64,
        outcome: Outcome,
    },
    /// Content that the authority needs before it can judge.
    Lacks(Vec<Hash>),
    /// Asks for changes under `dir`, after `after`.
    Subscribe {
        dir: Id,
        after: Option<Pos>,
    },
    Feed {
        dir: Id,
        items: Vec<FeedItem>,
        head: BatchHead,
    },
    /// What is in `dir` now, for a reader that is too far behind (the
    /// journal before it was cut). With `more`, another page comes.
    Listing {
        dir: Id,
        rows: Vec<Row>,
        at: Pos,
        more: bool,
    },
    WantContent(Vec<Hash>),
    Content {
        hash: Hash,
        bytes: Bytes,
    },
    /// A copy asks for the journal after `after`.
    Follow {
        after: Pos,
    },
    Journal {
        records: Vec<Record>,
        head: BatchHead,
    },
    WantSnapshot {
        pos: Pos,
    },
    SnapshotPage {
        root: Hash,
        bytes: Bytes,
    },
    /// The authority checks that a copy still has these pieces.
    Check {
        nonce: [u8; 32],
        pieces: Vec<Hash>,
    },
    /// A keyed hash of each piece, with the nonce as the key.
    CheckAnswer {
        nonce: [u8; 32],
        macs: Vec<Hash>,
    },
    Charter(Charter),
    Handover(Handover),
}

impl Msg {
    /// The bytes of the message.
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// The message in `bytes`.
    ///
    /// # Errors
    ///
    /// When the bytes are not a message.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

/// One thing in a feed of a dir.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum FeedItem {
    Record(Box<Record>),
    /// A node came under the dir (a move in, or access given).
    Appear {
        node: Id,
        under: Id,
    },
    /// A node is no longer under the dir, or may no longer be seen.
    Gone {
        node: Id,
    },
    /// The reader's access changed: it must ask again.
    AccessChanged,
}

/// One file or dir in a [`Msg::Listing`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Row {
    pub id: Id,
    pub kind: FileKind,
    pub name: String,
    pub heads: Vec<(VersionId, Content)>,
}

/// The server nodes of a tree in a term: the authority, and the copies
/// that wait to take over or only vote. Signed by the authority. Package D7
/// may add fields.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Charter {
    pub tree: Hash,
    pub term: u32,
    pub authority: PublicKey,
    pub standbys: Vec<PublicKey>,
    pub witnesses: Vec<PublicKey>,
    pub sig: Signature,
}
