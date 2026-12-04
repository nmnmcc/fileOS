// SPDX-License-Identifier: AGPL-3.0-only

//! What happens to a change: it is taken (with its effects), refused (with
//! a reason), or not judged yet (something is missing).

use fileos_core::{Error, Hash};
use serde::{Deserialize, Serialize};

use crate::entry::{FileKind, Id, Permission, Pos, Principal, Resource, VersionId};

/// Why the authority refused a change. Every reason has a stable code
/// ([`Refusal::code`]) for programs, and the device keeps the change with
/// its reason, so no write is lost without a word.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Refusal {
    /// The change is not well made. The text is for people.
    BadForm(String),
    BadSignature,
    /// The change is for another tree.
    WrongTree,
    /// The change is too large: its body is over
    /// [`CHANGE_MAX`](crate::entry::CHANGE_MAX), or it has more acts than
    /// fit, or its checks of access need more work than one change may
    /// take. Send it again in smaller parts.
    TooLarge,
    /// Dirs are nested too deep.
    TooDeep,
    /// The authority does not know the key that signed it.
    UnknownDevice,
    /// The device was taken back.
    DeviceTakenBack,
    /// The account of the device is turned off.
    AccountOff,
    Denied {
        permission: Permission,
        on: Id,
    },
    NotThere {
        id: Id,
    },
    /// An earlier change of the same device, that this one needs, was
    /// refused.
    DependsOnRefused {
        number: u64,
    },
    BadName,
    NameTaken {
        dir: Id,
        name: String,
    },
    /// The move would put a dir under itself.
    Cycle {
        dir: Id,
        child: Id,
    },
    NotADir,
    IsADir,
    /// The top dir cannot be moved, deleted or put in the trash.
    TopDir,
    NotEmpty,
    /// The file has newer versions than the one the device wrote from.
    ChangedSinceSeen {
        file: Id,
        now: Vec<VersionId>,
    },
    QuotaFull {
        on: Resource,
        used: u64,
        limit: u64,
    },
    /// An ID that the change makes is in use already.
    IdTaken,
    /// Another node is the authority now, from this term.
    AuthorityChanged {
        term: u32,
    },
    /// The authority has too much to do. Send again later.
    Busy {
        retry_after_ms: u64,
    },
}

impl Refusal {
    /// The stable code of the reason. It never changes for a reason, so
    /// programs and translations can use it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadForm(_) => "bad-form",
            Self::BadSignature => "bad-signature",
            Self::WrongTree => "wrong-tree",
            Self::TooLarge => "too-large",
            Self::TooDeep => "too-deep",
            Self::UnknownDevice => "unknown-device",
            Self::DeviceTakenBack => "device-taken-back",
            Self::AccountOff => "account-off",
            Self::Denied { .. } => "denied",
            Self::NotThere { .. } => "not-there",
            Self::DependsOnRefused { .. } => "depends-on-refused",
            Self::BadName => "bad-name",
            Self::NameTaken { .. } => "name-taken",
            Self::Cycle { .. } => "cycle",
            Self::NotADir => "not-a-dir",
            Self::IsADir => "is-a-dir",
            Self::TopDir => "top-dir",
            Self::NotEmpty => "not-empty",
            Self::ChangedSinceSeen { .. } => "changed-since-seen",
            Self::QuotaFull { .. } => "quota-full",
            Self::IdTaken => "id-taken",
            Self::AuthorityChanged { .. } => "authority-changed",
            Self::Busy { .. } => "busy",
        }
    }

    /// The error for callers such as the gateway: its kind says what to do
    /// (fix the request, ask for access, look again, or wait), and its text
    /// starts with the code.
    pub fn error(&self) -> Error {
        let text = format!("refused ({}): {self:?}", self.code());
        match self {
            Self::UnknownDevice
            | Self::DeviceTakenBack
            | Self::AccountOff
            | Self::Denied { .. }
            | Self::BadSignature => Error::denied(text),
            Self::NotThere { .. } => Error::not_found(text),
            Self::AuthorityChanged { .. } | Self::Busy { .. } => Error::unavailable(text),
            _ => Error::invalid(text),
        }
    }
}

/// What a change, or a record of the authority, did to the tree. The
/// authority keeps it in the journal, so feeds and replicas do not have to
/// work it out again.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Effects {
    pub touched: Vec<Touch>,
    /// The IDs made.
    pub made: Vec<Id>,
    /// The heads of files after the change.
    pub heads: Vec<(Id, Vec<VersionId>)>,
    /// Bytes used, more or less, for each account or dir with a quota.
    pub usage: Vec<(Id, i64)>,
    /// Whose access changed: feeds look again at what they may see.
    pub access: Vec<Principal>,
}

/// One file or dir that a change touched.
///
/// It has where the node was and where it is now (dir and name), and the
/// dirs above it before and after. The lists of dirs above are never longer
/// than the depth limit ([`Refusal::TooDeep`]).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Touch {
    pub node: Id,
    pub kind: FileKind,
    pub before: Option<(Id, String)>,
    pub after: Option<(Id, String)>,
    pub version: Option<VersionId>,
    pub above_before: Vec<Id>,
    pub above_after: Vec<Id>,
}

/// What the authority adds to a change that it takes: the keys it made, and
/// the sealed copies of new content for replicas that are not trusted.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Extras {
    /// New keys of dirs and data keys of files, each wrapped under the key
    /// of the dir it is in.
    pub wraps: Vec<crate::keys::Wrapped>,
    /// Plain content to its sealed content (by hash).
    pub sealed: Vec<(Hash, Hash)>,
}

/// What is missing before a change can be judged. It is not a refusal: the
/// device sends what is missing, and the change again.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Lack {
    /// The authority has the changes of the device up to `expected - 1`.
    Gap { expected: u64 },
    /// Chunks or lists of chunks that the authority does not have.
    Content(Vec<Hash>),
}

/// The answer to one change.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Outcome {
    Taken { pos: Pos, effects: Effects },
    Refused(Refusal),
    NotYet(Lack),
}
