// SPDX-License-Identifier: AGPL-3.0-only

//! Signed entries, and the acts in them.
//!
//! An entry has a small header (the log, the writer, its place in the
//! writer's own chain, the entries it depends on, and the hash of the body) and a
//! body (a list of [`Act`]s). The writer signs the header. The header names
//! the body by its hash, so a body can be deleted later and the chain of
//! hashes stays good.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::crypto::Wrapped;
use fileos_core::{Bytes, Error, Hash, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

/// The place of an act: the hash of its entry and its index in that entry.
///
/// Files, versions and grants are named by the act that made them, so their
/// IDs prove themselves, as the ID of a log and a `did:fileos` do.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct Id {
    pub entry: Hash,
    pub index: u32,
}

impl Id {
    /// In a `Create`, and in the wrap of its key: the act `index` of the
    /// same entry, whose hash is not known before it is signed. Only a dir
    /// that an earlier `Create` of the entry makes may be named so.
    pub const fn this_entry(index: u32) -> Self {
        Self {
            entry: Hash([0; 32]),
            index,
        }
    }

    /// Says if this names an act of the same entry (see
    /// [`this_entry`](Self::this_entry)).
    pub fn is_this_entry(&self) -> bool {
        self.entry == Hash([0; 32])
    }

    /// This ID, with an act of the same entry named as an act of `entry`.
    #[must_use]
    pub fn in_entry(self, entry: Hash) -> Self {
        if self.is_this_entry() {
            Self {
                entry,
                index: self.index,
            }
        } else {
            self
        }
    }
}

impl Act {
    /// Says if this act names an act of its own entry (see
    /// [`Id::this_entry`]) anywhere but in the dir of a `Create` and the
    /// wrap of its key: that is never allowed.
    pub fn names_this_entry(&self) -> bool {
        let id = |i: &Id| i.is_this_entry();
        let wrap =
            |w: &Wrapped| id(&w.dir) || matches!(w.to, crate::crypto::For::Node(i) if id(&i));
        let who = |p: &Principal| matches!(p, Principal::Group(i) if id(i));
        let on = |r: &Resource| match r {
            Resource::Node(i) | Resource::Group(i) => id(i),
        };
        match self {
            Self::Genesis { owner, dir, .. } => who(owner) || dir.as_ref().is_some_and(id),
            Self::Create { key, .. } => key
                .as_ref()
                .is_some_and(|w| matches!(w.to, crate::crypto::For::Node(i) if id(&i))),
            Self::Change {
                file, parents, key, ..
            } => id(file) || parents.iter().any(id) || key.as_ref().is_some_and(wrap),
            Self::Link {
                dir, child, key, ..
            } => id(dir) || id(child) || key.as_ref().is_some_and(wrap),
            Self::Unlink { dir, child } => id(dir) || id(child),
            Self::Moved { node, .. } => id(node),
            Self::Adopt {
                moved,
                nodes,
                grants,
                groups,
                ..
            } => {
                id(moved)
                    || nodes.iter().any(|n| {
                        id(&n.id)
                            || n.dirs.iter().any(id)
                            || n.keys.iter().any(wrap)
                            || n.heads
                                .iter()
                                .any(|h| id(&h.version) || h.key.as_ref().is_some_and(wrap))
                    })
                    || grants
                        .iter()
                        .any(|g| id(&g.was) || who(&g.giver) || who(&g.to) || on(&g.on))
                    || groups.iter().any(|g| id(&g.id) || who(&g.owner))
            }
            Self::Again { of, .. } => of.iter().any(id),
            Self::Give { to, on: r, .. } => who(to) || on(r),
            Self::Take { grant } => id(grant),
            Self::Group { owner } => who(owner),
            Self::Keys { sealed, rewrap, .. } => {
                rewrap.iter().any(|(i, w)| id(i) || wrap(w))
                    || sealed.iter().any(|x| {
                        x.refs.iter().any(|r| match r {
                            KeyRef::Dir(_, i) | KeyRef::File(i, _) => id(i),
                        })
                    })
            }
            Self::Vouch { .. }
            | Self::Unvouch { .. }
            | Self::Recipient { .. }
            | Self::Checkpoint { .. } => false,
        }
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.entry, self.index)
    }
}

impl std::str::FromStr for Id {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (entry, index) = text
            .split_once(':')
            .ok_or_else(|| Error::invalid(format!("not an entry and index: {text:?}")))?;
        Ok(Self {
            entry: entry.parse()?,
            index: index
                .parse()
                .map_err(|e| Error::invalid(format!("not an index: {index:?}")).with_source(e))?,
        })
    }
}

/// Someone who acts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Principal {
    /// A key: a device, a node or an app. It signs entries.
    Key(PublicKey),
    /// A group, by the act that made it. It has no key: its members act for
    /// it.
    Group(Id),
    /// A person: a `did:fileos` identity, by the hash of the first operation of
    /// its DID log. Its nodes act for it, once a `Vouch` in the log shows
    /// that they are its nodes.
    Identity(Hash),
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(key) => key.fmt(f),
            Self::Group(id) => write!(f, "group:{id}"),
            Self::Identity(did) => f.write_str(&fileos_id::did_of(*did)),
        }
    }
}

/// An exact permission. Templates such as "Read and write" are lists of
/// these, made by the interface; the kernel sees only the list.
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
    #[serde(rename = "data.keep")]
    DataKeep,
    #[serde(rename = "data.checkpoint")]
    DataCheckpoint,
    /// On a group: being in it.
    #[serde(rename = "member")]
    Member,
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FilesList => "files.list",
            Self::FilesRead => "files.read",
            Self::FilesCreate => "files.create",
            Self::FilesChange => "files.change",
            Self::FilesDelete => "files.delete",
            Self::FilesHistory => "files.history",
            Self::FilesWatch => "files.watch",
            Self::AccessView => "access.view",
            Self::AccessGive => "access.give",
            Self::AccessTake => "access.take",
            Self::RulesSet => "rules.set",
            Self::ShareSend => "share.send",
            Self::DataKeep => "data.keep",
            Self::DataCheckpoint => "data.checkpoint",
            Self::Member => "member",
        })
    }
}

impl std::str::FromStr for Permission {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        match text {
            "files.list" => Ok(Self::FilesList),
            "files.read" => Ok(Self::FilesRead),
            "files.create" => Ok(Self::FilesCreate),
            "files.change" => Ok(Self::FilesChange),
            "files.delete" => Ok(Self::FilesDelete),
            "files.history" => Ok(Self::FilesHistory),
            "files.watch" => Ok(Self::FilesWatch),
            "access.view" => Ok(Self::AccessView),
            "access.give" => Ok(Self::AccessGive),
            "access.take" => Ok(Self::AccessTake),
            "rules.set" => Ok(Self::RulesSet),
            "share.send" => Ok(Self::ShareSend),
            "data.keep" => Ok(Self::DataKeep),
            "data.checkpoint" => Ok(Self::DataCheckpoint),
            "member" => Ok(Self::Member),
            _ => Err(Error::invalid(format!("not a permission: {text:?}"))),
        }
    }
}

/// What a grant is on.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Resource {
    /// A file, or a dir and everything under it in the tree of this log.
    /// It follows the file or dir when it is renamed or moved.
    Node(Id),
    /// A group. A grant of `member` on it puts someone in it; `access.give`
    /// on it lets someone put others in it.
    Group(Id),
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node(id) => write!(f, "{id}"),
            Self::Group(id) => write!(f, "group {id}"),
        }
    }
}

/// A key that a device may be given.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum KeyRef {
    /// The key of a dir in an epoch, which opens everything under it.
    /// `Dir(epoch, top dir)` is the root key of the epoch.
    Dir(Hash, Id),
    /// The data key of one file, as it is in an epoch (a file gets a new
    /// data key in a new epoch).
    File(Id, Hash),
}

/// What a file is. It is set when the file is made and never changes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum FileKind {
    /// A file with bytes.
    File,
    /// A dir: its children are the files and dirs linked into it.
    Dir,
}

/// Keys sealed to one device with HPKE. Which keys they are is in the
/// open, so every node can see who has which keys; the keys are not.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Sealed {
    pub to: PublicKey,
    pub refs: Vec<KeyRef>,
    /// The HPKE encapsulated key.
    pub enc: Bytes,
    /// The keys, in the order of `refs`, one after the other.
    pub keys: Bytes,
    /// The recipient key of the device that they were sealed to (see
    /// [`Act::Recipient`]). With none, they were sealed to the X25519 form of
    /// the device key itself.
    pub recipient: Option<Bytes>,
}

/// Allow or deny. A deny wins over every allow.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

/// The bytes of a version. The bytes themselves are kept apart, in the
/// content store, in chunks (see [`crate::content`]).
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

    /// The content of `bytes`, cut into chunks as [`crate::content::split`]
    /// does. The caller keeps the pieces that `split` gives.
    pub fn of(bytes: &[u8]) -> Self {
        crate::content::split(bytes).0
    }
}

/// One thing that an entry does.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Act {
    /// The first act of a log. Its entry's hash is the ID of the log. It
    /// makes the top dir of the log, with the ID `Id { entry: <this entry>,
    /// index: 0 }` and the empty name.
    Genesis {
        owner: Principal,
        /// So that two logs made at the same time are different.
        nonce: u64,
        /// `None`: a new top dir, with the ID `Id { entry: <this entry>,
        /// index: 0 }`. `Some(x)`: this log takes over the dir `x` of
        /// another log (a split): `x` is its top dir, and an
        /// [`Act::Adopt`] brings what is under it.
        dir: Option<Id>,
    },
    /// Makes a file or a dir in the dir `dir` of this log, with a name of
    /// one part. The ID is the place of this act, and the act is also the
    /// first link of the new file into `dir`.
    Create {
        kind: FileKind,
        dir: Id,
        name: String,
        /// [`Content::empty`] for a dir.
        content: Content,
        /// For a file: its data key, when the content is encrypted. For a
        /// dir: its own key. Wrapped under the key of `dir`, in a newest
        /// epoch, for [`For::New`](crate::crypto::For::New) with the
        /// author. This act says what the key is.
        key: Option<Wrapped>,
    },
    /// Makes a new version of a file or a dir, after the versions in
    /// `parents`. It can change the name (one part), the content, or both.
    /// A rename in the same dir is only this act.
    Change {
        file: Id,
        parents: Vec<Id>,
        name: String,
        content: Content,
        /// The data key of a file, wrapped under the key of the dir it is
        /// in, in a newest epoch. This act says what the key is. `None` for
        /// a dir.
        key: Option<Wrapped>,
    },
    /// Puts `child` into the dir `dir` of this log.
    ///
    /// With `place`, this is where `child` is: its parent (a move, or
    /// putting it back from the trash). Every file and dir has at most one
    /// place, and its rights and keys follow it. Without `place`, it is a
    /// reference by ID, like a symlink: it shows `child` in `dir`, and
    /// gives no rights and no key.
    Link {
        dir: Id,
        child: Id,
        /// The log that holds `child`, when it is not this log. A link to
        /// another log is not part of the tree of this log, gives no
        /// rights here, and has no key.
        log: Option<Hash>,
        /// A place, not a reference.
        place: bool,
        /// For a place: the key of `child` (the key of a dir, or the data
        /// key of a file) wrapped under the key of `dir` in a newest epoch,
        /// when the log is encrypted. Its commitment must be one that the
        /// act that made the key says. `None` for a reference, and for a
        /// mover who does not hold the key: a node that holds it wraps it
        /// later.
        key: Option<Wrapped>,
    },
    /// Takes `child` out of `dir`: every link of `child` into `dir` that is
    /// in the causal past of this entry. Taking it out of the place that
    /// has effect takes it out of every place it has, in the same entry.
    /// One entry takes one child out of one dir once.
    Unlink { dir: Id, child: Id },
    /// Takes `node` and everything under it out of this log: they go to
    /// the log `to`, which adopts them (see [`Act::Adopt`]). IDs do not
    /// change.
    ///
    /// With `genesis`, this is a **split**: the first entry of `to`, which
    /// is owned by the owner of this log and takes over `node`. The links
    /// to `node` stay, and now name `to`. With no `genesis`, this is a
    /// **move** to another log: the same entry takes `node` out of every
    /// place it has. A `Moved` of the top dir means "this log goes on in
    /// `to`".
    Moved {
        node: Id,
        to: Hash,
        genesis: Option<Box<Entry>>,
    },
    /// Brings the files and dirs that the act `moved` took out of the log
    /// `from` into this log, as they were in the causal past of that act.
    /// The first of `nodes` is the node that moved: for a split it is the
    /// top dir of this log; for a move, a place `Link` of it in the same
    /// entry puts it into a dir here. Every ID must be new here.
    Adopt {
        from: Hash,
        moved: Id,
        nodes: Vec<Adopted>,
        /// The grants on them in the old log, given again here.
        grants: Vec<AdoptedGrant>,
        /// For a split: the groups that the grants name, with the grants
        /// that make their members, so the members keep their access.
        /// Their IDs do not change. Empty for a move: the groups that its
        /// grants name must be in this log already.
        groups: Vec<AdoptedGroup>,
    },
    /// Says that acts of the author that had no effect, because of a move
    /// between logs at the same time, were written again, so that no node
    /// writes them again a second time (also after it starts again). It
    /// changes nothing else, and anyone may write it.
    ///
    /// - With other acts in the entry, it comes last: the other acts write
    ///   again the acts `of` of the log `log`, one for one (`of[i]` for act
    ///   `i`; a take-back of a grant that came in twice is written twice).
    /// - Alone in its entry: the acts `of` of this log were written again in
    ///   the log `log`, or could not be.
    Again { log: Hash, of: Vec<Id> },
    /// Gives a grant. Its ID is the place of this act.
    Give {
        to: Principal,
        effect: Effect,
        permissions: Vec<Permission>,
        on: Resource,
    },
    /// Takes back a grant, and with it every grant that was given on from it.
    Take { grant: Id },
    /// Makes a group. Its ID is the place of this act. The owner never
    /// changes, and may be a group (owned by a group, and so on).
    Group { owner: Principal },
    /// Shows that a node is a node of an identity: the operations of the DID
    /// log, and a node certificate signed by the signing key of the identity.
    /// Every node checks it with nothing else, so anyone may write it.
    Vouch { ops: Vec<Bytes>, cert: Bytes },
    /// Shows that a node is no longer a node of an identity: a revocation
    /// signed by the signing key of the identity. Anyone may write it.
    Unvouch { revocation: Bytes },
    /// The X25519 key that the author, a device, gets keys with now. A device
    /// changes it from time to time and destroys the old secret.
    Recipient { key: Bytes },
    /// Keys. With `epoch`, starts a new epoch with that ID (random); only
    /// the owner, or a principal with `data.checkpoint` on the top dir, may.
    /// `sealed` sends keys to devices. `rewrap` wraps keys again: with a new
    /// epoch, the key of each file and dir under its parent (this act says
    /// what the keys of the epoch are); with no new epoch, a key under the
    /// dir its file or dir is in now (after a move at the same time as a new
    /// epoch, or by a mover with no key), with a commitment that the act
    /// that made the key says.
    Keys {
        epoch: Option<Hash>,
        sealed: Vec<Sealed>,
        rewrap: Vec<(Id, Wrapped)>,
    },
    /// Makes the state in the past of this entry final, and signs its hash
    /// (see `log::Summary`). Made by the owner, or by a principal with
    /// `data.checkpoint` on the top dir. It is alone in its entry.
    Checkpoint { state: Hash, retention: Retention },
}

/// A file or dir that an [`Act::Adopt`] brings into a log.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Adopted {
    pub id: Id,
    pub kind: FileKind,
    /// Its newest versions. They have no parents here: the history stays
    /// in the old log.
    pub heads: Vec<Head>,
    /// The dir among the adopted nodes that it is placed in: one dir, or
    /// none for the first node (the node that moved). The place counts as
    /// made by the `Adopt` act.
    pub dirs: Vec<Id>,
    /// For a dir: its new key, wrapped under the key of the dir it is
    /// placed in (for the first node of a move: the dir of the `Link`), in
    /// a newest epoch of this log. This act says what the key is. Empty for
    /// a file (its data keys are in `heads`), and for the top dir of a
    /// split (its key is the root key of the epoch).
    pub keys: Vec<Wrapped>,
}

/// One newest version of an adopted file or dir.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Head {
    /// The ID of the version in the old log.
    pub version: Id,
    pub name: String,
    pub content: Content,
    /// Who wrote it, and when, as the old log says. Only a split (which
    /// the owner writes) keeps them: in a move, the new log cannot check
    /// them, so the version counts as written by the author of the
    /// `Adopt`, at its time, and these are only a note.
    pub author: PublicKey,
    pub time: u64,
    /// For a file with encrypted content: its data key, wrapped under the
    /// key of the dir it is placed in, in a newest epoch of this log.
    pub key: Option<Wrapped>,
}

/// A grant that an [`Act::Adopt`] gives again in the new log.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AdoptedGrant {
    /// The ID of the grant in the old log, so that a take-back made there
    /// at the same time can be made here too.
    pub was: Id,
    /// Who gave it in the old log. For a split, it is the giver here too:
    /// the owner, who writes the `Adopt`, vouches for it. So a grant gives
    /// only what its giver still has here, and taking back the grant of a
    /// giver takes back what it gave on, as in the old log. For a move, it
    /// must be the author of the `Adopt`: no one else is known to vouch.
    pub giver: Principal,
    pub to: Principal,
    pub effect: Effect,
    pub permissions: Vec<Permission>,
    /// What it is on: an adopted node (the node it was on, or the first
    /// node when it was on a dir above it), or an adopted group (a grant
    /// that makes a member).
    pub on: Resource,
}

/// A group that an [`Act::Adopt`] of a split brings, with the ID it has in
/// the old log.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AdoptedGroup {
    pub id: Id,
    pub owner: Principal,
}

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// How long old versions and deleted files are kept: thinner with age, as
/// Time Machine and restic's `forget --keep-…` do. A checkpoint says which
/// retention it uses, so every node keeps the same.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Retention {
    /// Keep one version for each of the last this many hours.
    pub hours: u32,
    /// Then one for each of this many days.
    pub days: u32,
    /// Then one for each of this many weeks.
    pub weeks: u32,
    /// Keep deleted files (the bin) for this many days.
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
    pub fn keep(&self, versions: &[(Id, u64)], now: u64) -> BTreeSet<Id> {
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

/// The signed part of an entry.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Header {
    /// The log. `None` only in the first entry, whose hash is the ID.
    pub log: Option<Hash>,
    pub author: PublicKey,
    /// The place in the author's chain of entries in this log, from 0.
    pub seq: u64,
    /// The author's entry before this one (with `seq - 1`).
    pub prev: Option<Hash>,
    /// Entries of other logs that this one comes after.
    pub deps: Vec<Hash>,
    /// The time the author says it wrote this, in milliseconds since 1970.
    /// Only for people and for retention; never for access.
    pub time: u64,
    /// The hash of the body.
    pub body: Hash,
}

impl Header {
    /// The entries this one comes after: `prev` and `deps`.
    pub fn parents(&self) -> impl Iterator<Item = Hash> + '_ {
        self.prev.iter().copied().chain(self.deps.iter().copied())
    }
}

/// A signed entry.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub header: Header,
    pub signature: Signature,
    /// The CBOR form of a list of acts.
    pub body: Bytes,
}

impl Entry {
    /// Makes and signs an entry.
    pub fn sign(
        log: Option<Hash>,
        seq: u64,
        prev: Option<Hash>,
        deps: Vec<Hash>,
        time: u64,
        acts: &[Act],
        key: &SecretKey,
    ) -> Self {
        let body = encode(&acts);
        let header = Header {
            log,
            author: key.public(),
            seq,
            prev,
            deps,
            time,
            body: Hash::of(&body),
        };
        let signature = key.sign(&encode(&header));
        Self {
            header,
            signature,
            body: Bytes(body),
        }
    }

    /// The hash of the header, which names the entry.
    pub fn hash(&self) -> Hash {
        Hash::of_value(&self.header)
    }

    /// Checks the signature and the body, and gives back the acts.
    ///
    /// # Errors
    ///
    /// When the signature or the hash of the body is wrong, or the body is
    /// not a list of acts.
    pub fn open(&self) -> Result<Vec<Act>, Error> {
        if !self
            .header
            .author
            .verify(&encode(&self.header), &self.signature)
        {
            return Err(Error::invalid("the signature of the entry is wrong".into()));
        }
        if Hash::of(&self.body.0) != self.header.body {
            return Err(Error::invalid(
                "the body is not the one the header names".into(),
            ));
        }
        decode(&self.body.0)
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
