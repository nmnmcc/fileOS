// SPDX-License-Identifier: AGPL-3.0-only

//! Signed changes, and the acts in them.
//!
//! A device signs a [`Change`]: a small [`Header`] (the tree, the device,
//! its number, and the hash of the body) and a body (a list of [`Act`]s).
//! The authority takes the whole change or refuses it with a reason. The
//! files, dirs and grants that a change makes are named by the change's
//! [`Header::make`] and the index of the act, so their IDs are known when
//! the change is written, also offline, and they stay when the change is
//! signed again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fileos_core::{Bytes, Error, Hash, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

pub use fileos_content::Content;

use crate::outcome::Refusal;

/// A place in the journal: the term of the authority and the number of
/// the record. Records are in the order of `Pos`.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct Pos {
    pub term: u32,
    pub seq: u64,
}

/// The ID of a file, dir, version, grant, group or account: the `make` of
/// the change that made it and the index of the act in that change.
///
/// Things that the authority makes itself (the top dir, accounts made at
/// an invite) get IDs that the authority picks; see
/// [`SystemAct`](crate::journal::SystemAct).
///
/// The text form is `<64 lowercase hex digits>-<index>`, for example
/// `0f…9a-3`. It is the one text form: it is used in URLs, HTTP headers,
/// the `sub` of OpenID Connect and file names, so it has no `:` and no `/`.
/// [`FromStr`](std::str::FromStr) takes only this form, so one ID has one
/// text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct Id {
    pub entry: Hash,
    pub index: u32,
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.entry, self.index)
    }
}

impl std::str::FromStr for Id {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let bad = || {
            Error::invalid(format!(
                "not an ID (64 hex digits, '-', a number): {text:?}"
            ))
        };
        let (entry, index) = text.split_once('-').ok_or_else(bad)?;
        if entry.len() != 64
            || !entry
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(bad());
        }
        let canonical = index == "0" || (!index.starts_with('0') && !index.is_empty());
        if !canonical || !index.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        Ok(Self {
            entry: entry.parse()?,
            index: index.parse().map_err(|e| bad().with_source(e))?,
        })
    }
}

/// The ID of a version of a file. A write act makes a version, and its ID
/// is the place of that act.
pub type VersionId = Id;

/// Someone who acts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Principal {
    /// A key: a device of an account, a server node or an app. It signs
    /// changes.
    Key(PublicKey),
    /// An account. Its devices act for it.
    Account(Id),
    /// A group, by the act that made it. Its members act for it.
    Group(Id),
}

/// An exact permission. Templates such as "read", "read and write" and
/// "manage" are lists of these, made by the interface; the authority sees
/// only the list.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "files.list")]
    FilesList,
    #[serde(rename = "files.read")]
    FilesRead,
    #[serde(rename = "files.create")]
    FilesCreate,
    #[serde(rename = "files.change")]
    FilesChange,
    #[serde(rename = "files.delete")]
    FilesDelete,
    #[serde(rename = "files.history")]
    FilesHistory,
    #[serde(rename = "files.watch")]
    FilesWatch,
    #[serde(rename = "access.view")]
    AccessView,
    #[serde(rename = "access.give")]
    AccessGive,
    #[serde(rename = "access.take")]
    AccessTake,
    #[serde(rename = "rules.set")]
    RulesSet,
    #[serde(rename = "share.send")]
    ShareSend,
    /// On a group: being in it.
    #[serde(rename = "member")]
    Member,
}

/// Allow or deny. A deny wins over every allow.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

/// What a grant or a quota is on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Resource {
    /// A file, or a dir and everything under it. It follows the file or dir
    /// when it is renamed or moved.
    Node(Id),
    /// A group. A grant of `member` on it puts someone in it.
    Group(Id),
    /// An account: for a quota on all of its files.
    Account(Id),
}

/// What a file is. It is set when the file is made and never changes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum FileKind {
    File,
    Dir,
}

/// What a create or a move does when the name is taken in the dir.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum IfExists {
    /// Refuse the change with [`Refusal::NameTaken`]. This wins over the
    /// policy of the dir.
    Fail,
    /// Take a free name, as [`Conflicts::name_taken`] says.
    Rename,
    /// Put the old file in the trash.
    Replace,
}

/// What happens to a write from an old version, when the file has a newer
/// one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum StaleWrite {
    /// Both versions stay as heads, and a person picks (with
    /// [`Act::Resolve`]).
    #[default]
    KeepBoth,
    Refuse,
    LastWins,
}

/// What happens to a create or a move to a name that is taken, with
/// [`IfExists::Rename`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum NameTaken {
    #[default]
    Refuse,
    Rename,
}

/// What happens to a delete of a version that is not the newest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum DeleteStale {
    #[default]
    Refuse,
    DeleteAnyway,
}

/// What happens to a write to a file in the trash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum WriteToTrashed {
    /// The file comes back from the trash with the new version. This is
    /// only for a file that was put in the trash itself: a write to a file
    /// in a dir that is in the trash is refused, because only a
    /// [`Act::Restore`] brings back a dir.
    #[default]
    Restore,
    KeepInTrash,
}

/// The conflict policy of a dir (a policy, with defaults). It is set with
/// [`Act::SetPolicy`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub struct Conflicts {
    pub stale_write: StaleWrite,
    pub name_taken: NameTaken,
    pub delete_stale: DeleteStale,
    pub write_to_trashed: WriteToTrashed,
}

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// How long old versions and deleted files are kept: thinner with age, as
/// Time Machine and restic's `forget --keep-…` do.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Retention {
    /// Keep one version for each of the last this many hours.
    pub hours: u32,
    /// Then one for each of this many days.
    pub days: u32,
    /// Then one for each of this many weeks.
    pub weeks: u32,
    /// Keep deleted files (the trash) for this many days.
    pub deleted_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            hours: 24,
            days: 30,
            weeks: 52,
            deleted_days: 30,
        }
    }
}

impl Retention {
    /// The versions to keep, of `versions` (each with its time), at `now`:
    /// the newest in each hour, day and week that is still kept.
    pub fn keep(&self, versions: &[(VersionId, u64)], now: u64) -> BTreeSet<VersionId> {
        let mut keep = BTreeSet::new();
        for (size, count) in [(HOUR, self.hours), (DAY, self.days), (WEEK, self.weeks)] {
            let mut newest: BTreeMap<u64, (u64, Id)> = BTreeMap::new();
            for (id, time) in versions {
                if now.saturating_sub(*time) >= size * u64::from(count) {
                    continue;
                }
                let slot = newest.entry(time / size).or_insert((*time, *id));
                if (*time, *id) > *slot {
                    *slot = (*time, *id);
                }
            }
            keep.extend(newest.values().map(|(_, id)| *id));
        }
        keep
    }

    /// Says if a file deleted at `time` is still kept at `now`.
    pub fn keeps_deleted(&self, time: u64, now: u64) -> bool {
        now.saturating_sub(time) < DAY * u64::from(self.deleted_days)
    }
}

/// One thing that a change does. A change is atomic: all of its acts are
/// taken, or none.
///
/// An act that makes something (a file, a version, a grant, a group) gives
/// it the ID `Id { entry: header.make, index: <index of the act> }`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Act {
    /// Makes a file or a dir in `dir`. A file with `content` also gets its
    /// first version, with the same ID as the file.
    Create {
        kind: FileKind,
        dir: Id,
        name: String,
        content: Option<Content>,
        if_exists: IfExists,
    },
    /// A new version of `file`, after `base` (`None`: the file had no
    /// version when the device wrote it).
    Write {
        file: Id,
        base: Option<VersionId>,
        content: Content,
    },
    /// Moves or renames `node` from the dir `from` to the dir `to`. A file
    /// or dir has one place only.
    Move {
        node: Id,
        from: Id,
        to: Id,
        name: String,
        if_exists: IfExists,
    },
    /// Shows `child` in `dir` by its ID, like a symlink. It gives no rights
    /// and no key.
    Ref {
        dir: Id,
        child: Id,
        name: String,
    },
    /// Takes a reference of `child` out of `dir`.
    Unref {
        dir: Id,
        child: Id,
    },
    /// Puts `node` (and what is under it) from `from` into the trash.
    /// `base` is the version the device saw, for a file.
    Delete {
        node: Id,
        from: Id,
        base: Option<VersionId>,
    },
    /// Takes `node` out of the trash, to its old dir or to `to`.
    Restore {
        node: Id,
        to: Option<Id>,
    },
    /// Deletes `node` from the trash for good: its data key is dropped.
    Purge {
        node: Id,
    },
    /// Ends a conflict: `keep` is the one head of `file` from now on.
    Resolve {
        file: Id,
        keep: VersionId,
    },
    /// Gives a grant. Its ID is the place of this act.
    Give {
        to: Principal,
        on: Resource,
        permissions: Vec<Permission>,
        effect: Effect,
    },
    /// Takes back a grant, and with it every grant that was given on from
    /// it.
    Take {
        grant: Id,
    },
    /// Makes a group (when `group` is the place of this act) or sets its
    /// members and owner.
    Group {
        group: Id,
        members: Vec<Principal>,
        owner: Principal,
    },
    SetRetention {
        dir: Id,
        retention: Retention,
    },
    /// A quota in bytes, or no quota with `None`.
    SetQuota {
        on: Resource,
        bytes: Option<u64>,
    },
    SetPolicy {
        dir: Id,
        conflicts: Conflicts,
    },
    /// An act on accounts, signed by a device that the authority knows
    /// already (an admin, or an account for itself). Credentials of a new
    /// device or of an invited person come in a record that the authority
    /// writes: [`SystemAct::Account`](crate::journal::SystemAct::Account).
    Account(AccountAct),
}

/// An act on accounts and their credentials.
///
/// It comes in one of two ways:
///
/// - In a [`Change`] ([`Act::Account`]), signed by a device that is known
///   already: the admin, or an account for itself (for example to take back
///   one of its own devices).
/// - In a record that the authority writes
///   ([`SystemAct::Account`](crate::journal::SystemAct::Account)), after
///   `fileos-auth` checks an invite, a pairing code or a passkey sign-in.
///   A new device or an invited person has no device key that the authority
///   knows, so it cannot sign the act itself.
///
/// A session is a device key added with [`AccountAct::AddDevice`]. The
/// refresh tokens of a session are only a cache in `fileos-auth`. Passkey
/// sign counters are not in the journal.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum AccountAct {
    Add {
        account: Id,
        name: String,
        home: Id,
    },
    Off {
        account: Id,
    },
    On {
        account: Id,
    },
    Admin {
        account: Id,
        on: bool,
    },
    AddDevice {
        account: Id,
        key: PublicKey,
        label: String,
        /// A signature by `key` of [`AccountAct::device_proof`]: the one who
        /// adds the device holds its key, so no one makes a key of another
        /// (an app key, say) a device of their own. A change needs it. A
        /// record of the authority may leave it out: `fileos-auth` checked
        /// the new key in the pairing or the sign-in.
        proof: Option<Signature>,
    },
    RemoveDevice {
        key: PublicKey,
    },
    AddPasskey {
        account: Id,
        credential: Bytes,
        public_key: Bytes,
        /// The COSE algorithm number.
        alg: i32,
    },
    RemovePasskey {
        credential: Bytes,
    },
    AddAppPassword {
        account: Id,
        id: Id,
        /// The BLAKE3 hash of a random secret of 128 bits. The secret is
        /// shown one time and never kept.
        hash: Hash,
        label: String,
        scopes: Vec<String>,
    },
    RemoveAppPassword {
        id: Id,
    },
}

impl AccountAct {
    /// What a new device key signs for [`AccountAct::AddDevice`]: the tree,
    /// the account and the key.
    pub fn device_proof(tree: Hash, account: Id, key: PublicKey) -> Vec<u8> {
        encode(&("fileOS device", tree, account, key))
    }

    /// [`AccountAct::AddDevice`] for the device key `key`, with its proof.
    pub fn add_device(tree: Hash, account: Id, key: &SecretKey, label: &str) -> Self {
        let public = key.public();
        Self::AddDevice {
            account,
            key: public,
            label: label.to_string(),
            proof: Some(key.sign(&Self::device_proof(tree, account, public))),
        }
    }
}

/// The most bytes in the body of one change.
pub const CHANGE_MAX: usize = 1 << 20;

/// The signed part of a change.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Header {
    /// The tree: the hash of its genesis record.
    pub tree: Hash,
    /// The device or app key that signs.
    pub author: PublicKey,
    /// The number of this change of the author, from 1, with no gaps.
    pub number: u64,
    /// What the IDs that this change makes come from. It is
    /// [`Header::make_of`] the author and number of the first signature,
    /// and is kept when the change is signed again (by a new device key,
    /// with a new number).
    pub make: Hash,
    /// The newest record the device had seen. Only for reasons and for
    /// people; never for access.
    pub seen: Pos,
    /// The time the device says it wrote this, in milliseconds since 1970.
    /// Only for people and for retention; never for access.
    pub time: u64,
    /// The hash of the body.
    pub body: Hash,
}

impl Header {
    /// The `make` of a change first signed by `author` as its `number`.
    pub fn make_of(author: PublicKey, number: u64) -> Hash {
        Hash::of_value(&("fileOS make", author, number))
    }

    /// The ID of the thing that act `index` of this change makes.
    pub fn id(&self, index: u32) -> Id {
        Id {
            entry: self.make,
            index,
        }
    }
}

/// A signed change.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Change {
    pub header: Header,
    pub sig: Signature,
    /// The CBOR form of a list of acts.
    pub body: Bytes,
}

impl Change {
    /// Makes and signs a change.
    pub fn sign(
        key: &SecretKey,
        tree: Hash,
        number: u64,
        make: Hash,
        seen: Pos,
        time: u64,
        acts: &[Act],
    ) -> Self {
        let body = encode(&acts);
        let header = Header {
            tree,
            author: key.public(),
            number,
            make,
            seen,
            time,
            body: Hash::of(&body),
        };
        let sig = key.sign(&encode(&("fileOS change", &header)));
        Self {
            header,
            sig,
            body: Bytes(body),
        }
    }

    /// The hash of the signed header, which names the change.
    pub fn hash(&self) -> Hash {
        Hash::of_value(&self.header)
    }

    /// Checks the size, the signature and the body, and gives back the
    /// acts.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLarge`] for a body over [`CHANGE_MAX`],
    /// [`Refusal::BadSignature`], and [`Refusal::BadForm`] when the body
    /// is not the one the header names or not a list of acts.
    pub fn open(&self) -> Result<Vec<Act>, Refusal> {
        if self.body.0.len() > CHANGE_MAX {
            return Err(Refusal::TooLarge);
        }
        if !self
            .header
            .author
            .verify(&encode(&("fileOS change", &self.header)), &self.sig)
        {
            return Err(Refusal::BadSignature);
        }
        if Hash::of(&self.body.0) != self.header.body {
            return Err(Refusal::BadForm(
                "the body is not the one the header names".into(),
            ));
        }
        decode(&self.body.0).map_err(|e| Refusal::BadForm(format!("the body: {e}")))
    }
}

/// The most bytes in a name.
pub const NAME_MAX: usize = 255;

/// Says if `name` is a good name for a file or a dir: one part, not empty,
/// not `.` or `..`, with no `/` and no NUL, and at most [`NAME_MAX`] bytes.
pub fn good_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
}

/// The key that two names in one dir are compared by.
///
/// It is the name in Unicode NFC, after full case folding (the status C
/// and F lines of `CaseFolding.txt`, with no Turkish rules). Two names with
/// the same key are the same name, so nothing goes wrong on macOS, Windows
/// or `WebDAV`. This is the one place that does it.
///
/// It is the canonical caseless match of Unicode (D145): the name is put in
/// NFD first, so that a fold that changes a mark is the same in every form,
/// then folded, then put in NFC. The tables are those of ICU4X
/// (`icu_normalizer` and `icu_casemap`).
pub fn name_key(name: &str) -> String {
    use icu_casemap::CaseMapper;
    use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
    let nfd = DecomposingNormalizerBorrowed::new_nfd().normalize(name);
    let folded = CaseMapper::new().fold_string(&nfd);
    ComposingNormalizerBorrowed::new_nfc()
        .normalize(&folded)
        .into_owned()
}
