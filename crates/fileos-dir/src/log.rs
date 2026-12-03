// SPDX-License-Identifier: AGPL-3.0-only

//! One log, and the state that comes from its entries.
//!
//! The state comes from all the entries, in causal order. When new entries
//! come after every entry here (the common case: a node writes on top of
//! what it has), only the new entries are checked, and the state is made
//! larger step by step. Any other change works the state out again from all
//! the entries. The two ways give the same state; a test in `fileos-sim`
//! makes sure of that for random histories.
//!
//! The steps are:
//!
//! 1. **Causal check.** An entry is valid when its author had the
//!    permissions for every act in it, in the state of its causal past.
//! 2. **Finality.** An entry made at the same time as a valid checkpoint (not
//!    in its past, and not after it) has no effect. Its author's node puts
//!    its acts on top again, as new entries (see [`Log::take_stale`]).
//! 3. **Strong removal.** The causal check again, but a grant also counts as
//!    taken back when a `Take` of it that was valid in step 1 is
//!    *concurrent* with the entry, and a node counts as taken out of its
//!    identity when an `Unvouch` of it is concurrent with the entry. So what
//!    a person or a node did at the same time as their access was taken
//!    away has no effect, and nor does what depends on it. Two managers who take each other's access at the same time both
//!    lose it. The owner can never lose access.
//!
//! The result depends only on the set of entries, never on the order they
//! came in, so every node with the same entries gets the same state.
//!
//! **Checkpoints** keep this small. A checkpoint signs a hash of the state
//! in its past. At an owner-signed checkpoint a node can
//! [`compact`](Log::compact): it keeps the state as a [`Snapshot`] and
//! drops the earlier entries. A new node can check the owner signature
//! and start from that snapshot.
//!
//! **The tree.** Every log has one top dir, made by its first entry. The
//! children of a dir are an add-wins set of links: an `Unlink` takes out
//! only the links in its causal past. Every file and dir has one place (its
//! parent): the live places are taken in the order of their act IDs, and a
//! place takes effect only when its child has no parent yet and it makes no
//! cycle (see [`tree`]). Rights and keys follow places only. A link that is
//! not a place is a reference by ID, like a symlink, and gives nothing. A
//! file or dir that no chain of places leads to from the top dir is in the
//! trash.

use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Error, Hash, PublicKey, SecretKey};
use fileos_id::{NodeCert, NodeRevocation, Op as DidOp};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, Key, Recipient, Wrapped};
use crate::entry::{
    Act, Content, Effect, Entry, FileKind, Id, KeyRef, Permission, Principal, Resource, Retention,
    Sealed,
};

/// The place of what came from the base, before every entry.
const BASE: usize = usize::MAX;

/// Why a stale entry has no effect.
const STALE: &str = "made at the same time as a checkpoint; it is put on top again";

/// An epoch older than this is changed for a new one, so that keys of
/// deleted data and old secrets stop being of use (a policy, with a
/// default: 30 days, the time deleted files stay in the bin).
pub const EPOCH_MAX_AGE: u64 = 30 * 24 * 60 * 60 * 1000;

/// One version of a file or a dir.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Version {
    pub id: Id,
    /// The name of one part. The top dir of a log has the empty name until
    /// a change gives it one.
    pub name: String,
    pub content: Content,
    pub author: PublicKey,
    /// The time the author says it was made, in milliseconds since 1970.
    /// Only for people and for retention; never for access.
    pub time: u64,
    pub parents: Vec<Id>,
    /// The data key of a file, or the key of a dir, wrapped.
    pub key: Option<Wrapped>,
}

/// A file or a dir, and its newest versions. There is more than one when
/// people changed it at the same time; all are kept, side by side, in the
/// order of their IDs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct File {
    pub id: Id,
    pub kind: FileKind,
    pub versions: Vec<Version>,
}

impl File {
    /// The name it has in paths: the name of the newest version with the
    /// lowest ID.
    pub fn name(&self) -> &str {
        self.versions.first().map_or("", |v| v.name.as_str())
    }

    /// The names of the newest versions.
    pub fn names(&self) -> BTreeSet<&str> {
        self.versions.iter().map(|v| v.name.as_str()).collect()
    }

    pub fn is_dir(&self) -> bool {
        self.kind == FileKind::Dir
    }
}

/// A grant as it was given.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Given {
    pub id: Id,
    pub giver: Principal,
    pub to: Principal,
    pub effect: Effect,
    pub permissions: Vec<Permission>,
    pub on: Resource,
}

/// A grant that is in place.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Grant {
    pub given: Given,
    /// False when the giver no longer has what it gave (taken back above it).
    pub in_effect: bool,
}

/// What a node needs to start a space at a checkpoint.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub genesis: Entry,
    /// The checkpoint, which signs the hash of `summary`.
    pub checkpoint: Entry,
    pub summary: Summary,
    /// Signed entries with older versions that the retention policy keeps.
    /// They are not in the hash: history is kept as each node has it.
    pub history: Vec<Entry>,
}

/// An entry that is in the graph.
#[derive(Clone, Debug)]
struct Known {
    entry: Entry,
    acts: Vec<Act>,
}

mod moves;
mod past;
mod summary;
mod tree;
mod view;

#[doc(inline)]
pub use moves::{Leave, Leaving, Move, Unsettled};
#[doc(inline)]
pub use summary::Summary;

use past::Past;
use tree::Tree;
use view::View;

/// A version, with the place of its entry in causal order.
#[derive(Clone, Debug)]
struct Ver {
    at: usize,
    file: Id,
    version: Version,
    /// An older version kept by retention in the base: history only.
    old: bool,
}

/// A link of `child` into `dir`, made by the act `id`, with the place of its
/// entry in causal order. A `Create` is the first place of what it makes.
#[derive(Clone, Debug)]
struct Lnk {
    at: usize,
    id: Id,
    dir: Id,
    child: Id,
    /// A place (the parent of `child`), not a reference.
    place: bool,
    /// The log of `child`, for a link to another log.
    log: Option<Hash>,
}

/// A `Moved` act, with the place of its entry in causal order.
#[derive(Clone, Debug)]
struct Mov {
    at: usize,
    act: Id,
    node: Id,
    to: Hash,
    /// A split: the links to `node` stay, and name `to`.
    split: bool,
    /// The files and dirs that move: `node` and everything under it in the
    /// causal past of the act, as step 1 finds them (`causal`) and as step
    /// 3 finds them (`valid`). Empty while the act has no effect.
    causal: BTreeSet<Id>,
    valid: BTreeSet<Id>,
}

/// A grant, with the place of its entry in causal order.
#[derive(Clone, Debug)]
struct Giv {
    at: usize,
    given: Given,
}

/// A cache of `Summary::made_here` for each checkpoint. It is not part of
/// what the state is, so it is not shown.
#[derive(Clone, Default)]
struct Made(std::cell::RefCell<BTreeMap<usize, std::sync::Arc<BTreeSet<Id>>>>);

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Made")
    }
}

/// The state worked out from the base and the entries.
#[derive(Clone, Debug, Default)]
struct State {
    /// Hashes in causal order (ties by hash).
    order: Vec<Hash>,
    place: BTreeMap<Hash, usize>,
    /// The strict causal past of each entry.
    past: Vec<Past>,
    versions: Vec<Ver>,
    by_file: BTreeMap<Id, Vec<usize>>,
    /// The kind of each file and dir, with the place of each act that made
    /// it or brought it in (a file can leave the log and come back).
    kinds: BTreeMap<Id, Vec<(usize, FileKind)>>,
    /// The `Moved` acts.
    moves: Vec<Mov>,
    /// The `Adopt` acts: (place of the entry, the act, the IDs it brings).
    adopts: Vec<(usize, Id, Vec<Id>)>,
    /// From the base: files and dirs that went to another log, and links
    /// still name.
    away: BTreeMap<Id, Hash>,
    /// From the base: the moves out of this log (see `Summary::moves`).
    base_moves: Vec<(Id, Hash, Id, Id, u64)>,
    /// From the base: the `Again` marks (see `Summary::again`).
    base_again: Vec<(PublicKey, Id, Option<Id>, Hash, u64)>,
    /// For each checkpoint (by place): the files and dirs made here that
    /// its summary keeps (see `Summary::made_here`). Worked out when first
    /// needed; what comes after a checkpoint does not change it.
    made: Made,
    links: Vec<Lnk>,
    /// Places in `links`, by child.
    by_child: BTreeMap<Id, Vec<usize>>,
    /// Places in `links`, by dir.
    by_dir: BTreeMap<Id, Vec<usize>>,
    /// Places in `links` that are places (not references).
    places: Vec<usize>,
    /// (place of the entry, dir, child)
    unlinks: Vec<(usize, Id, Id)>,
    /// Places in `unlinks`, by (dir, child).
    by_pair: BTreeMap<(Id, Id), Vec<usize>>,
    /// From the base: for each file and dir that was taken out of a dir,
    /// the time of the latest entry that did it.
    unlinked: BTreeMap<Id, u64>,
    gives: Vec<Giv>,
    /// (place of the entry, the grant taken back)
    takes: Vec<(usize, Id)>,
    /// (place of the entry, the ID of a new epoch)
    epochs: Vec<(usize, Hash)>,
    /// (place of the entry, keys sealed to a device)
    sealed: Vec<(usize, Sealed)>,
    /// (place of the entry, a file or dir, its key wrapped under a dir):
    /// from `Create`, `Change`, `Link` and `Keys`.
    wraps: Vec<(usize, Id, Wrapped)>,
    /// For each file or dir: (place of the entry, an epoch, a key
    /// commitment), for the keys that a `Create` of a dir and a `Keys` act
    /// that starts an epoch make. Other wraps of the key in that epoch must
    /// have one of these commitments.
    commits: BTreeMap<Id, Vec<(usize, Hash, Hash)>>,
    /// (place of the entry, a device, its recipient key, the time)
    recipients: Vec<(usize, PublicKey, Key, u64)>,
    /// (place of the entry, the group, its owner)
    groups: Vec<(usize, Id, Principal)>,
    /// (place of the entry, the identity, its DID operations, a certificate)
    vouches: Vec<(usize, Hash, Vec<DidOp>, Option<NodeCert>)>,
    /// (place of the entry, the identity, a node revocation)
    unvouches: Vec<(usize, Hash, NodeRevocation)>,
    /// The result of step 1.
    causal: Vec<bool>,
    /// Entries made at the same time as a checkpoint (step 2).
    stale: Vec<bool>,
    /// The result of step 3: the entries that have effect.
    valid: Vec<bool>,
    /// Why entries have no effect.
    why: BTreeMap<Hash, String>,
    /// The entries that no other entry comes after.
    heads: BTreeSet<Hash>,
    /// For each author, its last entry that is not stale: (seq, hash).
    last: BTreeMap<PublicKey, (u64, Hash)>,
    /// The tree after every entry.
    tree: Tree,
}

/// The base of a compacted log.
#[derive(Clone, Debug)]
struct Base {
    snapshot: Snapshot,
    /// Hashes that entries may come after although they are not here: the
    /// past of the checkpoint, as far as new entries name it.
    gone: BTreeSet<Hash>,
    /// Stale entries that a compaction dropped, with their authors, numbers
    /// and times: they had no effect, so only this stays, for as long as the
    /// checkpoint keeps deleted files. One that comes again is not taken
    /// (its acts were put on top already), entries after it may come in,
    /// and it counts as had, so peers do not send it again and again.
    stale: BTreeMap<Hash, Dropped>,
}

/// What a node keeps of a log besides its entries and snapshot.
///
/// It is of this node only, and not in the signed summary. A node saves it
/// with the log and gives it back after a restart, so that it never writes
/// the acts of a stale entry two times.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalState {
    /// The stale entries that a compaction dropped: (hash, author, number,
    /// time).
    pub stale: Vec<(Hash, PublicKey, u64, u64)>,
    /// The acts of dropped stale entries that were not put on top again
    /// yet: (author, time, acts).
    pub dropped: Vec<(PublicKey, u64, Vec<Act>)>,
    /// The stale entries here whose acts were put on top again.
    pub rebased: Vec<Hash>,
}

/// A stale entry that a compaction dropped.
#[derive(Clone, Copy, Debug)]
struct Dropped {
    author: PublicKey,
    seq: u64,
    time: u64,
}

/// One log: its entries and the state that comes from them. A log holds
/// one top dir and the files and dirs under it.
#[derive(Clone, Debug)]
pub struct Log {
    id: Hash,
    owner: Principal,
    genesis: Entry,
    /// The state at the last compaction, if any.
    base: Option<Base>,
    known: BTreeMap<Hash, Known>,
    /// Entries that wait for entries they come after.
    waiting: BTreeMap<Hash, Entry>,
    /// Stale entries of this node whose acts were already put on top again.
    rebased: BTreeSet<Hash>,
    /// The acts of the stale entries that the last compaction dropped
    /// before they were put on top again, by author, for
    /// [`take_stale`](Self::take_stale). The next compaction puts new ones
    /// in their place.
    dropped: Vec<(PublicKey, u64, Vec<Act>)>,
    /// The top dir: made by the first entry, or the dir it takes over.
    top: Id,
    state: State,
}

impl Log {
    /// Makes a new log owned by `owner`, with its top dir. `author` signs the first entry.
    /// `nonce` should be random.
    ///
    /// # Panics
    ///
    /// Never: the first entry it makes is always good.
    pub fn create(owner: Principal, author: &SecretKey, time: u64, nonce: u64) -> (Self, Entry) {
        let entry = Entry::sign(
            None,
            0,
            None,
            Vec::new(),
            time,
            &[Act::Genesis {
                owner,
                nonce,
                dir: None,
            }],
            author,
        );
        let log = Self::from_genesis(&entry).expect("a genesis entry that was just made");
        (log, entry)
    }

    /// Makes a new log owned by `owner` that takes over the dir `dir` of
    /// another log (a split). Its top dir is `dir`, which has no versions
    /// until an [`Act::Adopt`] brings them. `author` signs the first entry.
    ///
    /// # Panics
    ///
    /// Never: the first entry it makes is always good.
    pub fn create_split(
        owner: Principal,
        author: &SecretKey,
        time: u64,
        nonce: u64,
        dir: Id,
    ) -> (Self, Entry) {
        let entry = Entry::sign(
            None,
            0,
            None,
            Vec::new(),
            time,
            &[Act::Genesis {
                owner,
                nonce,
                dir: Some(dir),
            }],
            author,
        );
        let log = Self::from_genesis(&entry).expect("a genesis entry that was just made");
        (log, entry)
    }

    fn owner_of(entry: &Entry) -> Result<Principal, Error> {
        Self::genesis_of(entry).map(|(owner, _)| owner)
    }

    /// The owner and the top dir that a first entry says.
    pub(crate) fn genesis_of(entry: &Entry) -> Result<(Principal, Id), Error> {
        let acts = entry.open()?;
        let h = &entry.header;
        match acts.as_slice() {
            [Act::Genesis { owner, dir, .. }]
                if h.log.is_none() && h.seq == 0 && h.prev.is_none() && h.deps.is_empty() =>
            {
                let top = dir.unwrap_or(Id {
                    entry: entry.hash(),
                    index: 0,
                });
                Ok((*owner, top))
            }
            _ => Err(Error::invalid("not the first entry of a log".into())),
        }
    }

    /// The first entry of this log.
    pub fn genesis(&self) -> Option<&Entry> {
        self.known
            .get(&self.id)
            .map(|k| &k.entry)
            .or_else(|| self.base().map(|b| &b.genesis))
    }

    /// Starts a log from its first entry, as a node that follows it does.
    ///
    /// # Errors
    ///
    /// When the entry is not a good first entry.
    pub fn from_genesis(entry: &Entry) -> Result<Self, Error> {
        let (owner, top) = Self::genesis_of(entry)?;
        let id = entry.hash();
        let mut space = Self {
            id,
            owner,
            genesis: entry.clone(),
            base: None,
            known: BTreeMap::new(),
            waiting: BTreeMap::new(),
            rebased: BTreeSet::new(),
            dropped: Vec::new(),
            top,
            state: State::default(),
        };
        space.known.insert(
            id,
            Known {
                entry: entry.clone(),
                acts: entry.open()?,
            },
        );
        space.work_out();
        Ok(space)
    }

    /// Starts a log from a snapshot signed by its original owner key.
    ///
    /// # Errors
    ///
    /// When the snapshot is invalid or lacks an owner signature.
    pub fn from_snapshot(snapshot: Snapshot) -> Result<Self, Error> {
        let owner = Self::owner_of(&snapshot.genesis)?;
        if owner != Principal::Key(snapshot.checkpoint.header.author) {
            return Err(Error::invalid(
                "a new snapshot needs the signature of the owner of the log".into(),
            ));
        }
        Self::with_base(snapshot, owner)
    }

    /// Restores a snapshot this node already checked and saved on disk.
    ///
    /// # Errors
    ///
    /// When the saved snapshot is invalid.
    pub fn restore_local_snapshot(snapshot: Snapshot) -> Result<Self, Error> {
        let owner = Self::owner_of(&snapshot.genesis)?;
        Self::with_base(snapshot, owner)
    }

    fn with_base(snapshot: Snapshot, owner: Principal) -> Result<Self, Error> {
        let id = snapshot.genesis.hash();
        let (_, top) = Self::genesis_of(&snapshot.genesis)?;
        let mut space = Self {
            id,
            owner,
            genesis: snapshot.genesis.clone(),
            base: None,
            known: BTreeMap::new(),
            waiting: BTreeMap::new(),
            rebased: BTreeSet::new(),
            dropped: Vec::new(),
            top,
            state: State::default(),
        };
        space.set_base(snapshot)?;
        Ok(space)
    }

    /// Makes `snapshot` the base, with only its checkpoint as an entry.
    fn set_base(&mut self, snapshot: Snapshot) -> Result<(), Error> {
        let checkpoint = &snapshot.checkpoint;
        if checkpoint.header.log != Some(self.id) {
            return Err(Error::invalid("a checkpoint of another log".into()));
        }
        let acts = checkpoint.open()?;
        let [Act::Checkpoint { state, .. }] = acts.as_slice() else {
            return Err(Error::invalid("not a checkpoint".into()));
        };
        if snapshot.summary.hash() != *state {
            return Err(Error::invalid(
                "the snapshot is not the one the checkpoint signs".into(),
            ));
        }
        let mut gone: BTreeSet<Hash> = checkpoint.header.parents().collect();
        gone.extend(snapshot.summary.logs.iter().map(|(_, h, _)| *h));
        let hash = checkpoint.hash();
        let entry = checkpoint.clone();
        self.base = Some(Base {
            snapshot,
            gone,
            stale: BTreeMap::new(),
        });
        self.known = BTreeMap::from([(hash, Known { entry, acts })]);
        self.work_out();
        if !self.state.valid.first().copied().unwrap_or(false) {
            return Err(Error::invalid(format!(
                "the checkpoint is not valid: {}",
                self.state.why.get(&hash).cloned().unwrap_or_default()
            )));
        }
        Ok(())
    }

    /// The ID of the log: the hash of its first entry.
    pub fn id(&self) -> Hash {
        self.id
    }

    /// The ID of the top dir: the first act of the log, or the dir it took
    /// over in a split.
    pub fn top(&self) -> Id {
        self.top
    }

    pub fn owner(&self) -> Principal {
        self.owner
    }

    /// The number of entries in the graph (not counting the base).
    pub fn len(&self) -> usize {
        self.known.len()
    }

    /// Never true: a log always has its first entry or a checkpoint.
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    pub fn has(&self, entry: Hash) -> bool {
        self.known.contains_key(&entry)
    }

    /// The checkpoint that the base is at, if the log was compacted.
    pub fn base(&self) -> Option<&Snapshot> {
        self.base.as_ref().map(|b| &b.snapshot)
    }

    /// The entries that no other entry comes after.
    pub fn heads(&self) -> Vec<Hash> {
        self.state.heads.iter().copied().collect()
    }

    /// What this node keeps of the log besides its entries and snapshot
    /// (see [`LocalState`]).
    pub fn local_state(&self) -> LocalState {
        LocalState {
            stale: self
                .base
                .iter()
                .flat_map(|b| b.stale.iter())
                .map(|(h, d)| (*h, d.author, d.seq, d.time))
                .collect(),
            dropped: self.dropped.clone(),
            rebased: self.rebased.iter().copied().collect(),
        }
    }

    /// Gives back what [`local_state`](Self::local_state) gave, after a
    /// restart: before the entries go in again.
    ///
    /// # Errors
    ///
    /// When it has dropped stale entries and this log has no base: only a
    /// compaction drops them.
    pub fn set_local_state(&mut self, state: LocalState) -> Result<(), Error> {
        let none = state.stale.is_empty();
        let stale = state
            .stale
            .into_iter()
            .map(|(h, author, seq, time)| (h, Dropped { author, seq, time }));
        match self.base.as_mut() {
            Some(base) => base.stale = stale.collect(),
            None if none => {}
            None => {
                return Err(Error::invalid(
                    "dropped stale entries for a log with no base".into(),
                ));
            }
        }
        self.dropped = state.dropped;
        self.rebased = state.rebased.into_iter().collect();
        Ok(())
    }

    /// For each author, the number of its entries here, with the base.
    pub fn lengths(&self) -> BTreeMap<PublicKey, u64> {
        let mut logs: BTreeMap<PublicKey, u64> = self
            .base()
            .map(|b| b.summary.logs.iter().map(|(k, _, s)| (*k, s + 1)).collect())
            .unwrap_or_default();
        // A stale entry does not stand for its number: its author's node
        // writes another entry at that number on top, which peers must
        // still send.
        for (i, h) in self.state.order.iter().enumerate() {
            if self.state.stale[i] {
                continue;
            }
            let header = &self.known[h].entry.header;
            let n = logs.entry(header.author).or_insert(0);
            *n = (*n).max(header.seq + 1);
        }
        logs
    }

    /// Like [`lengths`](Self::lengths), but also counting entries that came
    /// and wait for entries they come after, as far as each author has no
    /// gap.
    /// Asking a node again for such entries gives nothing new: they wait
    /// for other entries, which may never come (for example when they are
    /// in the past of the base here).
    pub fn lengths_with_waiting(&self) -> BTreeMap<PublicKey, u64> {
        let mut logs = self.lengths();
        // Stale entries, here or dropped, count as had here: asking for them
        // again gives nothing new.
        let stale = self
            .state
            .order
            .iter()
            .enumerate()
            .filter(|(i, _)| self.state.stale[*i])
            .map(|(_, h)| {
                (
                    self.known[h].entry.header.author,
                    self.known[h].entry.header.seq,
                )
            })
            .chain(
                self.base
                    .iter()
                    .flat_map(|b| b.stale.values())
                    .map(|d| (d.author, d.seq)),
            );
        for (author, seq) in stale {
            let n = logs.entry(author).or_insert(0);
            *n = (*n).max(seq + 1);
        }
        let waiting: BTreeSet<(PublicKey, u64)> = self
            .waiting
            .values()
            .map(|e| (e.header.author, e.header.seq))
            .collect();
        for (author, seq) in &waiting {
            let n = logs.entry(*author).or_insert(0);
            if *n == *seq {
                *n += 1;
            }
        }
        logs
    }

    /// The entries that wait for entries they come after.
    pub(crate) fn waiting_entries(&self) -> impl Iterator<Item = &Entry> {
        self.waiting.values()
    }

    /// The entries that waiting entries come after and that are not here,
    /// and do not wait either.
    pub fn lacking(&self) -> BTreeSet<Hash> {
        self.waiting
            .values()
            .flat_map(|e| e.header.parents())
            .filter(|p| !self.is_here(*p) && !self.waiting.contains_key(p))
            .collect()
    }

    /// Says if a node with `logs` lacks entries that are only in the base
    /// here, so that it needs the snapshot.
    pub fn needs_base(&self, logs: &BTreeMap<PublicKey, u64>) -> bool {
        self.base().is_some_and(|b| {
            b.summary
                .logs
                .iter()
                .any(|(k, _, s)| logs.get(k).copied().unwrap_or(0) <= *s)
        })
    }

    /// The entries that a node with `logs` does not have, in causal order.
    pub fn missing(&self, logs: &BTreeMap<PublicKey, u64>) -> Vec<Entry> {
        self.iter()
            .filter(|e| e.header.seq >= logs.get(&e.header.author).copied().unwrap_or(0))
            .cloned()
            .collect()
    }

    /// Every entry here, in causal order: the first entry, or the checkpoint
    /// of the base, and the entries after it.
    pub fn entries(&self) -> Vec<Entry> {
        self.iter().cloned().collect()
    }

    /// Borrows the entries in causal order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.state.order.iter().map(|hash| &self.known[hash].entry)
    }

    /// Takes entries from another node. Entries that come after entries this
    /// log does not have yet wait for them. Gives back the hashes of the
    /// entries that were added to the graph.
    ///
    /// # Errors
    ///
    /// When an entry is bad (a wrong signature, another log, a broken chain).
    /// The good entries are still taken.
    ///
    /// # Panics
    ///
    /// Never: only entries that were made ready are taken out.
    pub fn insert(&mut self, entries: Vec<Entry>) -> Result<Vec<Hash>, Error> {
        let (added, error) = self.insert_batch(entries);
        error.map_or(Ok(added), Err)
    }

    /// Takes in entries, as [`insert`](Self::insert) does, and compacts at
    /// once when an owner checkpoint that counts came in with them (see
    /// [`compact`](Self::compact)). Then every node has the same state after
    /// the checkpoint: its summary and the entries after it.
    pub(crate) fn insert_batch(&mut self, entries: Vec<Entry>) -> (Vec<Hash>, Option<Error>) {
        let out = self.take_in(entries);
        if !out.0.is_empty() {
            self.compact();
        }
        out
    }

    fn take_in(&mut self, entries: Vec<Entry>) -> (Vec<Hash>, Option<Error>) {
        let mut first_error = None;
        for entry in entries {
            let hash = entry.hash();
            if self.known.contains_key(&hash)
                || self
                    .base
                    .as_ref()
                    .is_some_and(|b| b.stale.contains_key(&hash))
            {
                continue;
            }
            if self.base_has(&entry) {
                // In the past of the checkpoint: entries after it may come
                // in, as on every node that had it.
                if self.check_form(&entry).is_ok()
                    && let Some(base) = self.base.as_mut()
                {
                    base.gone.insert(hash);
                }
                continue;
            }
            if let Err(e) = self.check_form(&entry) {
                first_error.get_or_insert(e);
                continue;
            }
            self.waiting.insert(hash, entry);
        }
        // Take the waiting entries whose parents are here, and then the
        // entries that waited for them, in causal order.
        let mut children: BTreeMap<Hash, Vec<Hash>> = BTreeMap::new();
        let mut ready = BTreeSet::new();
        for (h, e) in &self.waiting {
            let mut all_here = true;
            for p in e.header.parents() {
                if !self.is_here(p) {
                    all_here = false;
                    children.entry(p).or_default().push(*h);
                }
            }
            if all_here {
                ready.insert(*h);
            }
        }
        let mut added = Vec::new();
        while let Some(hash) = ready.pop_first() {
            let entry = self.waiting.remove(&hash).expect("a waiting entry");
            let taken = if self.drop_after_dropped(&entry) {
                Ok(())
            } else {
                self.check_log(&entry).map(|acts| {
                    self.known.insert(hash, Known { entry, acts });
                    added.push(hash);
                })
            };
            match taken {
                Ok(()) => {
                    for c in children.remove(&hash).unwrap_or_default() {
                        if self
                            .waiting
                            .get(&c)
                            .is_some_and(|e| e.header.parents().all(|p| self.is_here(p)))
                        {
                            ready.insert(c);
                        }
                    }
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        // Step by step while each new entry comes after every entry here,
        // else all again. `extend` changes nothing when it gives back false.
        if !added.iter().all(|h| self.extend(*h)) {
            self.work_out();
        }
        (added, first_error)
    }

    pub(crate) fn entry(&self, hash: Hash) -> Option<&Entry> {
        self.known.get(&hash).map(|known| &known.entry)
    }

    /// Says if `entry` is in the past of the base, as far as the logs say.
    fn base_has(&self, entry: &Entry) -> bool {
        self.base().is_some_and(|b| {
            b.summary
                .logs
                .iter()
                .any(|(k, _, s)| *k == entry.header.author && entry.header.seq <= *s)
        })
    }

    /// Drops `entry`, as a compaction did, when it comes right after a
    /// stale entry that a compaction dropped: it is stale too (see
    /// `work_out`), on every node. Its hash is kept with the dropped ones,
    /// so the entries after it are dropped too and nothing waits for it.
    /// Its author's node puts its acts on top again (an honest node only
    /// writes one before it has the checkpoint). As in step 2, a checkpoint
    /// is never stale. Gives back true when it dropped it.
    fn drop_after_dropped(&mut self, entry: &Entry) -> bool {
        let h = &entry.header;
        if !self.after_dropped(entry)
            || self.check_chain(entry).is_err()
            || !matches!(entry.open().as_deref(), Ok(acts) if !matches!(acts, [Act::Checkpoint { .. }]))
        {
            return false;
        }
        let Some(base) = self.base.as_mut() else {
            return false;
        };
        base.stale.insert(
            entry.hash(),
            Dropped {
                author: h.author,
                seq: h.seq,
                time: h.time,
            },
        );
        true
    }

    /// Says if `entry` comes right after a stale entry that a compaction
    /// dropped.
    fn after_dropped(&self, entry: &Entry) -> bool {
        self.base
            .as_ref()
            .is_some_and(|b| entry.header.parents().any(|p| b.stale.contains_key(&p)))
    }

    fn is_here(&self, hash: Hash) -> bool {
        self.known.contains_key(&hash)
            || self
                .base
                .as_ref()
                .is_some_and(|b| b.gone.contains(&hash) || b.stale.contains_key(&hash))
    }

    /// The checks that need no other entry.
    fn check_form(&self, entry: &Entry) -> Result<(), Error> {
        let h = &entry.header;
        if h.log != Some(self.id) {
            return Err(Error::invalid(format!(
                "an entry that is not of log {}",
                self.id
            )));
        }
        if (h.seq == 0) != h.prev.is_none() {
            return Err(Error::invalid(
                "an entry whose place in its log is wrong".into(),
            ));
        }
        if h.prev.is_none() && h.deps.is_empty() {
            return Err(Error::invalid("an entry that comes after nothing".into()));
        }
        if h.deps.len() > 256 {
            return Err(Error::invalid("an entry with too many dependencies".into()));
        }
        entry.open().map(drop)
    }

    /// The checks that need the entries this one comes after.
    fn check_log(&self, entry: &Entry) -> Result<Vec<Act>, Error> {
        self.check_chain(entry)?;
        entry.open()
    }

    /// Checks that `entry` comes right after the entry before it by its
    /// author.
    fn check_chain(&self, entry: &Entry) -> Result<(), Error> {
        let h = &entry.header;
        if let Some(prev) = h.prev {
            let (author, seq) = match self.known.get(&prev) {
                Some(p) => (p.entry.header.author, p.entry.header.seq),
                None => self
                    .base
                    .as_ref()
                    .and_then(|b| {
                        b.snapshot
                            .summary
                            .logs
                            .iter()
                            .find(|(_, x, _)| *x == prev)
                            .map(|(k, _, s)| (*k, *s))
                            .or_else(|| b.stale.get(&prev).map(|d| (d.author, d.seq)))
                    })
                    .ok_or_else(|| Error::invalid("an entry after one that is gone".into()))?,
            };
            if author != h.author || seq + 1 != h.seq {
                return Err(Error::invalid("an entry whose log is broken".into()));
            }
        }
        Ok(())
    }

    /// Works out the state from the base and all entries again.
    fn work_out(&mut self) {
        let mut state = State::default();
        // Causal order, with ties by hash (Kahn's algorithm). Parents in the
        // base are before everything.
        let mut children: BTreeMap<Hash, Vec<Hash>> = BTreeMap::new();
        let mut parents_left: BTreeMap<Hash, usize> = BTreeMap::new();
        for (h, k) in &self.known {
            let parents: BTreeSet<Hash> = k
                .entry
                .header
                .parents()
                .filter(|p| self.known.contains_key(p))
                .collect();
            parents_left.insert(*h, parents.len());
            for p in parents {
                children.entry(p).or_default().push(*h);
            }
        }
        let mut ready: BTreeSet<Hash> = parents_left
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(h, _)| *h)
            .collect();
        while let Some(h) = ready.pop_first() {
            state.place.insert(h, state.order.len());
            state.order.push(h);
            for c in children.get(&h).into_iter().flatten() {
                let n = parents_left.get_mut(c).expect("a known child");
                *n -= 1;
                if *n == 0 {
                    ready.insert(*c);
                }
            }
        }
        let n = state.order.len();
        state.past.reserve(n);
        for i in 0..n {
            let mut past = Past::default();
            for p in self.known[&state.order[i]].entry.header.parents() {
                if let Some(&j) = state.place.get(&p) {
                    past.add_parent(j, &state.past[j]);
                }
            }
            state.past.push(past);
        }
        // What the base and each entry do.
        if let Some(base) = &self.base {
            for (file, kind, versions) in &base.snapshot.summary.files {
                state.kinds.insert(*file, vec![(BASE, *kind)]);
                for version in versions {
                    state.versions.push(Ver {
                        at: BASE,
                        file: *file,
                        version: version.clone(),
                        old: false,
                    });
                }
            }
            for entry in &base.snapshot.history {
                if let Ok(acts) = entry.open() {
                    for (index, act) in acts.iter().enumerate() {
                        if let Some(ver) = version_of(entry, index, act, BASE) {
                            state.versions.push(Ver { old: true, ..ver });
                        }
                    }
                }
            }
            for (id, dir, child) in &base.snapshot.summary.links {
                add_link(&mut state, BASE, *id, (*dir, *child), true, None);
            }
            for (id, dir, child) in &base.snapshot.summary.refs {
                add_link(&mut state, BASE, *id, (*dir, *child), false, None);
            }
            for (id, dir, child, log, place) in &base.snapshot.summary.outside {
                add_link(&mut state, BASE, *id, (*dir, *child), *place, Some(*log));
            }
            state
                .away
                .extend(base.snapshot.summary.moved.iter().copied());
            state
                .base_moves
                .extend(base.snapshot.summary.moves.iter().copied());
            state
                .base_again
                .extend(base.snapshot.summary.again.iter().copied());
            state
                .unlinked
                .extend(base.snapshot.summary.unlinked.iter().copied());
            for (id, owner) in &base.snapshot.summary.groups {
                state.groups.push((BASE, *id, *owner));
            }
            for r in &base.snapshot.summary.revocations {
                if let Ok(r) = NodeRevocation::from_bytes(&r.0)
                    && let Ok(did) = fileos_id::did_hash(&r.did)
                {
                    state.unvouches.push((BASE, did, r));
                }
            }
            for (did, ops, certs) in &base.snapshot.summary.identities {
                let ops: Vec<DidOp> = ops
                    .iter()
                    .filter_map(|o| DidOp::from_bytes(&o.0).ok())
                    .collect();
                state.vouches.push((BASE, *did, ops, None));
                for c in certs {
                    state
                        .vouches
                        .push((BASE, *did, Vec::new(), NodeCert::from_bytes(&c.0).ok()));
                }
            }
            let summary = &base.snapshot.summary;
            state
                .epochs
                .extend(summary.epochs.iter().map(|e| (BASE, *e)));
            state
                .sealed
                .extend(summary.sealed.iter().map(|x| (BASE, x.clone())));
            state.wraps.extend(
                summary
                    .wraps
                    .iter()
                    .map(|(f, w)| (BASE, *f, w.in_entry_of(*f))),
            );
            for (f, e, c) in &summary.commits {
                state.commits.entry(*f).or_default().push((BASE, *e, *c));
            }
            for (device, key, time) in &summary.recipients {
                if let Ok(key) = key.0.as_slice().try_into() {
                    state.recipients.push((BASE, *device, key, *time));
                }
            }
            for given in &base.snapshot.summary.grants {
                state.gives.push(Giv {
                    at: BASE,
                    given: given.clone(),
                });
            }
        }
        // The base first, then each entry.
        for (index, version) in state.versions.iter().enumerate() {
            state.by_file.entry(version.file).or_default().push(index);
        }
        for at in 0..n {
            let h = state.order[at];
            record(&mut state, at, &self.known[&h], (self.top, self.owner));
        }
        // Step 1.
        state.stale = vec![false; n];
        let mut causal = vec![false; n];
        for i in 0..n {
            causal[i] = self.check_at(&state, i, &causal, None).is_ok();
            if causal[i] {
                for (m, set) in self.move_sets(&state, i, &causal, None) {
                    state.moves[m].causal = set;
                }
            }
        }
        // Step 2.
        let checkpoints: Vec<usize> = (0..n)
            .filter(|&i| causal[i] && self.is_checkpoint(&state, i))
            .collect();
        for j in 0..n {
            state.stale[j] = !self.is_checkpoint(&state, j)
                && checkpoints
                    .iter()
                    .any(|&c| c != j && !state.past[c].has(j) && !state.past[j].has(c));
        }
        // An entry after a stale one is stale too: an honest node never
        // writes one (it writes after the entries that count), and a node
        // that dropped the stale entry, or never had it, gives it no effect
        // either. So every node gives it no effect. As in step 2, a
        // checkpoint is never stale.
        let mut after_stale = vec![false; n];
        for j in 0..n {
            let k = &self.known[&state.order[j]];
            if self.is_checkpoint(&state, j) {
                continue;
            }
            after_stale[j] = self.after_dropped(&k.entry)
                || k.entry.header.parents().any(|p| {
                    state
                        .place
                        .get(&p)
                        .is_some_and(|&i| state.stale[i] || after_stale[i])
                });
        }
        for j in 0..n {
            state.stale[j] |= after_stale[j];
        }
        // Step 3.
        let mut valid = vec![false; n];
        for i in 0..n {
            if state.stale[i] {
                state.why.insert(state.order[i], STALE.into());
                continue;
            }
            match self.check_at(&state, i, &valid, Some(&causal)) {
                Ok(()) => {
                    valid[i] = true;
                    for (m, set) in self.move_sets(&state, i, &valid, Some(&causal)) {
                        state.moves[m].valid = set;
                    }
                }
                Err(why) => {
                    state.why.insert(state.order[i], why.to_string());
                }
            }
        }
        state.causal = causal;
        state.valid = valid;
        state.heads = state.order.iter().copied().collect();
        for k in self.known.values() {
            for p in k.entry.header.parents() {
                state.heads.remove(&p);
            }
        }
        for (i, h) in state.order.iter().enumerate() {
            if !state.stale[i] {
                let header = &self.known[h].entry.header;
                let last = state.last.entry(header.author).or_insert((header.seq, *h));
                *last = (*last).max((header.seq, *h));
            }
        }
        self.state = state;
        self.state.tree = self.view_at(None, &self.state.valid, None).tree().clone();
    }

    /// Adds the entry `hash`, which is in `known` but not yet in the state,
    /// step by step: only when it comes after every entry in the state.
    /// Then no entry before it changes. It is last in causal order, it is
    /// not stale, and no take-back or checkpoint is concurrent with it. Gives
    /// back false, and changes nothing, in any other case.
    fn extend(&mut self, hash: Hash) -> bool {
        let n = self.state.order.len();
        let k = &self.known[&hash];
        let mut past = Past::default();
        for p in k.entry.header.parents() {
            if let Some(&j) = self.state.place.get(&p) {
                past.add_parent(j, &self.state.past[j]);
            }
        }
        if !past.is_all(n) {
            return false;
        }
        // Step 2 makes no entry here stale or not stale: every checkpoint
        // here is in its past, and if it is a checkpoint, every entry here
        // is in its past. It is stale only when it comes right after a
        // stale entry (see `work_out`).
        let after_stale = self.after_dropped(&k.entry)
            || k.entry.header.parents().any(|p| {
                self.state
                    .place
                    .get(&p)
                    .is_some_and(|&i| self.state.stale[i])
            });
        let state = &mut self.state;
        state.place.insert(hash, n);
        state.order.push(hash);
        state.past.push(past);
        record(state, n, k, (self.top, self.owner));
        // Steps 1 and 3 for the new entry alone.
        state.stale.push(false);
        state.causal.push(false);
        state.valid.push(false);
        // Step 1 counts no entry as stale, as in `work_out`: stale entries
        // are only known after it. So a stale take-back counts there.
        let stale = if self.state.stale.contains(&true) {
            std::mem::replace(&mut self.state.stale, vec![false; n + 1])
        } else {
            Vec::new()
        };
        let causal = self
            .check_at(&self.state, n, &self.state.causal, None)
            .is_ok();
        if !stale.is_empty() {
            self.state.stale = stale;
        }
        self.state.causal[n] = causal;
        if causal {
            for (m, set) in self.move_sets(&self.state, n, &self.state.causal, None) {
                self.state.moves[m].causal = set;
            }
        }
        let valid = if after_stale && !self.is_checkpoint(&self.state, n) {
            self.state.stale[n] = true;
            Ok(())
        } else {
            self.check_at(&self.state, n, &self.state.valid, Some(&self.state.causal))
        };
        if valid.is_ok() && !self.state.stale[n] {
            self.state.valid[n] = true;
            for (m, set) in
                self.move_sets(&self.state, n, &self.state.valid, Some(&self.state.causal))
            {
                self.state.moves[m].valid = set;
            }
        }
        let state = &mut self.state;
        if state.stale[n] {
            state.why.insert(hash, STALE.into());
        } else if let Err(why) = valid {
            state.why.insert(hash, why.to_string());
        }
        for p in k.entry.header.parents() {
            state.heads.remove(&p);
        }
        state.heads.insert(hash);
        let header = &k.entry.header;
        if !state.stale[n] {
            let last = state
                .last
                .entry(header.author)
                .or_insert((header.seq, hash));
            *last = (*last).max((header.seq, hash));
        }
        self.state.tree = self.view_at(None, &self.state.valid, None).tree().clone();
        true
    }

    /// What each `Moved` act of the entry at `i` takes out of the log, at
    /// that point: (its place in `state.moves`, the IDs).
    fn move_sets(
        &self,
        state: &State,
        i: usize,
        valid: &[bool],
        causal: Option<&[bool]>,
    ) -> Vec<(usize, BTreeSet<Id>)> {
        let mine: Vec<usize> = (0..state.moves.len())
            .filter(|&m| state.moves[m].at == i)
            .collect();
        if mine.is_empty() {
            return Vec::new();
        }
        let view = View {
            log: self,
            state,
            at: Some(i),
            valid,
            causal,
            known_tree: None,
            tree: std::cell::OnceCell::new(),
            chain: std::cell::RefCell::new(Vec::new()),
            away: std::cell::OnceCell::new(),
        };
        mine.into_iter()
            .map(|m| (m, view.moving(state.moves[m].node)))
            .collect()
    }

    fn is_checkpoint(&self, state: &State, i: usize) -> bool {
        matches!(
            self.known[&state.order[i]].acts.as_slice(),
            [Act::Checkpoint { .. }]
        )
    }

    fn check_at(
        &self,
        state: &State,
        i: usize,
        valid: &[bool],
        causal: Option<&[bool]>,
    ) -> Result<(), Error> {
        let h = state.order[i];
        let k = &self.known[&h];
        let view = View {
            log: self,
            state,
            at: Some(i),
            valid,
            causal,
            known_tree: None,
            tree: std::cell::OnceCell::new(),
            chain: std::cell::RefCell::new(Vec::new()),
            away: std::cell::OnceCell::new(),
        };
        view.check(&k.entry, &k.acts, h == self.id)
    }

    /// A view after every entry, that works out its own tree.
    fn view_at<'s>(
        &'s self,
        at: Option<usize>,
        valid: &'s [bool],
        tree: Option<&'s Tree>,
    ) -> View<'s> {
        View {
            log: self,
            state: &self.state,
            at,
            valid,
            causal: Some(&self.state.causal),
            known_tree: tree,
            tree: std::cell::OnceCell::new(),
            chain: std::cell::RefCell::new(Vec::new()),
            away: std::cell::OnceCell::new(),
        }
    }

    fn now(&self) -> View<'_> {
        self.view_at(None, &self.state.valid, Some(&self.state.tree))
    }

    /// The last entry of `author` that is not stale, here or in the base.
    fn last_of(&self, author: PublicKey) -> Option<(Hash, u64)> {
        let here = self.state.last.get(&author).map(|&(s, h)| (h, s));
        let base = self
            .base()
            .into_iter()
            .flat_map(|b| b.summary.logs.iter())
            .filter(|(k, _, _)| *k == author)
            .map(|(_, h, s)| (*h, *s));
        here.into_iter().chain(base).max_by_key(|(h, s)| (*s, *h))
    }

    /// Makes and signs an entry by `author` after every entry here, and
    /// checks it, but does not add it: so a node can check two entries in
    /// two logs before it adds either (a move between logs).
    ///
    /// # Errors
    ///
    /// When `author` may not do these acts now.
    pub fn prepare(&self, author: &SecretKey, time: u64, acts: Vec<Act>) -> Result<Entry, Error> {
        let me = author.public();
        let prev = self.last_of(me);
        let deps: Vec<Hash> = self
            .heads()
            .into_iter()
            .filter(|h| Some(*h) != prev.map(|p| p.0))
            .filter(|h| {
                // Not after stale entries: they are put on top again.
                self.state
                    .place
                    .get(h)
                    .is_none_or(|&i| !self.state.stale[i])
            })
            .collect();
        let entry = Entry::sign(
            Some(self.id),
            prev.map_or(0, |p| p.1 + 1),
            prev.map(|p| p.0),
            deps,
            time,
            &acts,
            author,
        );
        self.now().check(&entry, &acts, false)?;
        Ok(entry)
    }

    /// Makes, signs and adds an entry by `author` after every entry here.
    /// `time` is the time now, in milliseconds since 1970.
    ///
    /// # Errors
    ///
    /// When `author` may not do these acts now. Nothing is added then.
    pub fn write(&mut self, author: &SecretKey, time: u64, acts: Vec<Act>) -> Result<Entry, Error> {
        let entry = self.prepare(author, time, acts)?;
        self.insert(vec![entry.clone()])?;
        Ok(entry)
    }

    /// Makes a checkpoint of the state now, signed by `author`.
    ///
    /// # Errors
    ///
    /// When `author` may not make checkpoints.
    pub fn checkpoint(
        &mut self,
        author: &SecretKey,
        time: u64,
        retention: Retention,
    ) -> Result<Entry, Error> {
        let state = self.now().summary(time, &retention).hash();
        self.write(author, time, vec![Act::Checkpoint { state, retention }])
    }

    /// The acts of `author` that were made at the same time as a checkpoint
    /// and so have no effect, made ready to be written again on top, with
    /// the time they were first made. Each stale entry is given back once.
    pub fn take_stale(&mut self, author: PublicKey) -> Vec<(u64, Vec<Act>)> {
        // Only this node takes stale acts, with its own key: the acts of
        // other authors are never taken here, so they go now.
        let mut out: Vec<(u64, Vec<Act>)> = std::mem::take(&mut self.dropped)
            .into_iter()
            .filter(|(who, _, _)| *who == author)
            .map(|(_, time, acts)| (time, acts))
            .collect();
        out.extend(
            self.stale_acts(|who| who == author)
                .into_iter()
                .map(|(_, time, acts)| (time, acts)),
        );
        out
    }

    /// The acts of the stale entries of the authors that `of` picks that
    /// were not put on top again yet, made ready to be written again, with
    /// their authors and times. Each stale entry is given back once.
    fn stale_acts(&mut self, of: impl Fn(PublicKey) -> bool) -> Vec<(PublicKey, u64, Vec<Act>)> {
        let stale: Vec<Hash> = self
            .state
            .order
            .iter()
            .enumerate()
            .filter(|(i, h)| {
                self.state.stale[*i]
                    && of(self.known[*h].entry.header.author)
                    && !self.rebased.contains(*h)
            })
            .map(|(_, h)| *h)
            .collect();
        let mut out = Vec::new();
        for h in stale {
            let k = &self.known[&h];
            // A move between logs is not written again as it was: what
            // it adopted in the other log is from before. The node sees it
            // in `unsettled`.
            if has_move(&k.acts) {
                continue;
            }
            self.rebased.insert(h);
            let acts: Vec<Act> = k.acts.iter().filter_map(|a| self.again(a)).collect();
            if !acts.is_empty() {
                out.push((k.entry.header.author, k.entry.header.time, acts));
            }
        }
        out
    }

    /// Drops the entries before the newest valid checkpoint of the owner
    /// that every entry here is ordered with, and keeps the state there as
    /// the base. Older versions are kept as the checkpoint's retention says.
    /// Entries made at the same time as the checkpoint (stale) have no
    /// effect: they go, and only their hashes stay for a time, so one that
    /// comes again is not taken. Their acts that were not put on top again
    /// yet are kept for [`take_stale`](Self::take_stale).
    ///
    /// A log does this by itself when such a checkpoint comes in, so this
    /// changes nothing on a log that is already at its newest one. Gives
    /// back false when there is nothing to drop.
    pub fn compact(&mut self) -> bool {
        let n = self.state.order.len();
        let at = self.base().map(|b| b.checkpoint.hash());
        let Some(c) = (0..n).rev().find(|&c| {
            self.state.valid[c]
                && self.is_checkpoint(&self.state, c)
                // Keep the proof of a delegated checkpoint in the log. A
                // node that lacks the log can verify an owner signature.
                && self.owner == Principal::Key(self.known[&self.state.order[c]].entry.header.author)
                && (0..n).all(|j| {
                    j == c
                        || self.state.stale[j]
                        || self.state.past[c].has(j)
                        || self.state.past[j].has(c)
                })
        }) else {
            return false;
        };
        let hash = self.state.order[c];
        if Some(hash) == at {
            return false;
        }
        let checkpoint = self.known[&hash].entry.clone();
        let [Act::Checkpoint { retention, .. }] = self.known[&hash].acts.as_slice() else {
            return false;
        };
        let view = self.view_at(Some(c), &self.state.valid, None);
        let summary = view.summary(checkpoint.header.time, retention);
        // Older versions that the retention keeps, with their signed entries
        // (from this graph, or from the history of the base).
        let heads: BTreeSet<Id> = summary
            .files
            .iter()
            .flat_map(|(_, _, vs)| vs.iter().map(|v| v.id))
            .collect();
        let kept: BTreeSet<Id> = summary.files.iter().map(|(f, _, _)| *f).collect();
        let older: Vec<(Id, u64)> = self
            .state
            .versions
            .iter()
            .filter(|v| view.counts(v.at) && kept.contains(&v.file))
            .filter(|v| !heads.contains(&v.version.id))
            .map(|v| (v.version.id, v.version.time))
            .collect();
        let keep: BTreeSet<Hash> = retention
            .keep(&older, checkpoint.header.time)
            .into_iter()
            .map(|id| id.entry)
            .collect();
        let base_history = self.base().map(|b| b.history.clone()).unwrap_or_default();
        let history: Vec<Entry> = keep
            .iter()
            .filter_map(|h| {
                self.known
                    .get(h)
                    .map(|k| k.entry.clone())
                    .or_else(|| base_history.iter().find(|e| e.hash() == *h).cloned())
            })
            .collect();
        let after: Vec<Entry> = (0..n)
            .filter(|&j| j != c && self.state.past[j].has(c))
            .map(|j| self.known[&self.state.order[j]].entry.clone())
            .collect();
        // The stale entries go: only their hashes (with author and number)
        // stay, as long as deleted files do. Those made at the same time as
        // the checkpoint, and those in its past, which the summary does not
        // count: an entry after one of them still comes in. Their acts that
        // were not put on top again yet are kept for `take_stale`.
        let time = checkpoint.header.time;
        let mut stale: BTreeMap<Hash, Dropped> = self
            .base
            .as_ref()
            .map(|b| b.stale.clone())
            .unwrap_or_default();
        stale.extend(
            (0..n)
                .filter(|&j| {
                    j != c
                        && !self.state.past[j].has(c)
                        && (self.state.stale[j] || !self.state.past[c].has(j))
                })
                .map(|j| {
                    let h = self.state.order[j];
                    let header = &self.known[&h].entry.header;
                    let dropped = Dropped {
                        author: header.author,
                        seq: header.seq,
                        time: header.time,
                    };
                    (h, dropped)
                }),
        );
        stale.retain(|_, d| retention.keeps_deleted(d.time, time));
        let snapshot = Snapshot {
            genesis: self.genesis.clone(),
            checkpoint,
            summary,
            history,
        };
        let Ok(mut compacted) = Self::from_snapshot(snapshot) else {
            return false;
        };
        // The entries it drops stay in the past of the checkpoint, as on a
        // node that starts from the snapshot and gets them (see
        // `insert_batch`): an entry that comes after one of them, made at
        // the same time as the checkpoint, gets in on both. Only those of
        // this compaction are kept.
        if let Some(base) = compacted.base.as_mut() {
            base.gone.extend(
                (0..n)
                    .filter(|&j| self.state.past[c].has(j))
                    .map(|j| self.state.order[j]),
            );
            base.stale = stale;
        }
        let count = after.len();
        if !matches!(compacted.take_in(after), (added, None) if added.len() == count) {
            return false;
        }
        // Added to the acts not taken yet (from an earlier compaction).
        compacted.dropped = std::mem::take(&mut self.dropped);
        let more = self.stale_acts(|_| true);
        compacted.dropped.extend(more);
        std::mem::swap(&mut compacted.waiting, &mut self.waiting);
        std::mem::swap(&mut compacted.rebased, &mut self.rebased);
        *self = compacted;
        let known = &self.known;
        self.rebased.retain(|h| known.contains_key(h));
        true
    }

    /// Takes a snapshot from another node: starts again from it, and keeps
    /// the entries here that come after it. Gives back the acts of `author`
    /// that were lost because they were made at the same time as the
    /// checkpoint, to be written again (see [`take_stale`](Self::take_stale)).
    ///
    /// # Errors
    ///
    /// When the snapshot is not good. Nothing changes then.
    pub fn adopt(
        &mut self,
        snapshot: Snapshot,
        author: PublicKey,
    ) -> Result<Vec<(u64, Vec<Act>)>, Error> {
        if snapshot.genesis.hash() != self.id {
            return Err(Error::invalid("a snapshot of another log".into()));
        }
        if self.has(snapshot.checkpoint.hash())
            || self
                .base()
                .is_some_and(|b| b.checkpoint.hash() == snapshot.checkpoint.hash())
        {
            return Ok(Vec::new());
        }
        if let Some(base) = self.base() {
            let current = &base.checkpoint.header;
            let incoming = &snapshot.checkpoint.header;
            if incoming.author == current.author && incoming.seq <= current.seq {
                return Err(Error::invalid(
                    "a snapshot is older than the current base".into(),
                ));
            }
        }
        let mut fresh = Self::from_snapshot(snapshot)?;
        // The stale entries dropped here stay dropped there, and what this
        // node did about stale acts stays.
        fresh.dropped = std::mem::take(&mut self.dropped);
        fresh.rebased = std::mem::take(&mut self.rebased);
        if let (Some(mine), Some(theirs)) = (self.base.as_ref(), fresh.base.as_mut()) {
            theirs
                .stale
                .extend(mine.stale.iter().map(|(h, d)| (*h, *d)));
        }
        let ours: Vec<Entry> = self.known.values().map(|k| k.entry.clone()).collect();
        // Entries here that the checkpoint covers go into its past (see
        // `insert_batch`): entries that come after them, made at the same
        // time as the checkpoint, get in, stale, so what they say is not
        // lost.
        let _ = fresh.insert(ours);
        // Each of those given back below is put on top once.
        let given: Vec<Hash> = self
            .known
            .keys()
            .filter(|h| !fresh.has(**h))
            .copied()
            .collect();
        // Our own entries that did not get in, or got in stale, were made at
        // the same time as the checkpoint: their acts go on top again.
        let mut out: Vec<(u64, Vec<Act>)> = self
            .known
            .iter()
            .filter(|(h, k)| {
                k.entry.header.author == author
                    && !fresh.has(**h)
                    && !fresh.base_has(&k.entry)
                    && !fresh.rebased.contains(*h)
                    && !fresh
                        .base
                        .as_ref()
                        .is_some_and(|b| b.stale.contains_key(*h))
                    && !has_move(&k.acts)
            })
            .map(|(_, k)| {
                let acts = k.acts.iter().filter_map(|a| fresh.again(a)).collect();
                (k.entry.header.time, acts)
            })
            .filter(|(_, acts): &(u64, Vec<Act>)| !acts.is_empty())
            .collect();
        out.extend(fresh.take_stale(author));
        fresh.rebased.extend(given);
        *self = fresh;
        Ok(out)
    }

    /// `act` made ready to be written again on top: a change comes after the
    /// newest versions now. Checkpoints are not written again.
    fn again(&self, act: &Act) -> Option<Act> {
        let view = self.now();
        let gone = |id: &Id| view.kind(*id).is_none() && view.gone_to(*id).is_some();
        // What is about a file or dir that went to another log goes there
        // (see `unsettled`), not here.
        let away = match act {
            Act::Create { dir, .. } => gone(dir),
            Act::Change { file, .. } => gone(file),
            Act::Link {
                dir,
                child,
                log: None,
                ..
            }
            | Act::Unlink { dir, child } => gone(dir) || gone(child),
            Act::Give {
                on: Resource::Node(id),
                ..
            } => gone(id),
            _ => false,
        };
        if away {
            return None;
        }
        match act {
            Act::Checkpoint { .. }
            | Act::Genesis { .. }
            | Act::Moved { .. }
            | Act::Adopt { .. }
            | Act::Again { .. } => None,
            Act::Change {
                file,
                name,
                content,
                key,
                ..
            } => {
                let parents: Vec<Id> = self.file(*file)?.versions.iter().map(|v| v.id).collect();
                Some(Act::Change {
                    file: *file,
                    parents,
                    name: name.clone(),
                    content: *content,
                    key: key.clone(),
                })
            }
            other => Some(other.clone()),
        }
    }

    /// The newest time that an entry here says.
    pub fn latest_time(&self) -> u64 {
        self.known
            .values()
            .map(|k| k.entry.header.time)
            .max()
            .unwrap_or_default()
    }

    /// The epoch that new content is encrypted under: of the newest epochs,
    /// the one with the highest ID, so every node picks the same one.
    pub fn epoch(&self) -> Option<Hash> {
        self.now().latest_epochs().into_iter().max()
    }

    /// The keys sealed to any of `mine`, opened.
    pub fn keyring(&self, mine: &[&SecretKey]) -> Keyring {
        self.keyring_with(mine, &[])
    }

    /// The keys sealed to any of `mine`, or to any of the recipient keys
    /// that this node still holds, opened, with the keys of every dir that
    /// they open through wrapped keys.
    ///
    /// # Panics
    ///
    /// Never: the keys are cut in pieces of 32 bytes.
    pub fn keyring_with(&self, mine: &[&SecretKey], recipients: &[Recipient]) -> Keyring {
        let view = self.now();
        let mut ring = Keyring::default();
        for (at, x) in &self.state.sealed {
            if !view.counts(*at) || !mine.iter().any(|k| k.public() == x.to) {
                continue;
            }
            let keys = match &x.recipient {
                Some(pk) => recipients
                    .iter()
                    .filter(|r| r.public[..] == pk.0[..])
                    .find_map(|r| crypto::open_with_recipient(r, &self.id.0, &x.enc.0, &x.keys.0)),
                None => mine
                    .iter()
                    .find(|k| k.public() == x.to)
                    .and_then(|me| crypto::open_with(me, &self.id.0, &x.enc.0, &x.keys.0)),
            };
            let Some(keys) = keys else {
                continue;
            };
            for (r, key) in x.refs.iter().zip(keys.as_chunks::<32>().0) {
                let key: Key = *key;
                match r {
                    KeyRef::Dir(e, dir) => {
                        ring.dirs.entry((*e, *dir)).or_insert(key);
                    }
                    KeyRef::File(id, e) => {
                        ring.files.entry((*id, *e)).or_insert(key);
                    }
                }
            }
        }
        // The keys of dirs below: each is wrapped under the key of the dir
        // it is in, in the same epoch. In the newest epochs, wraps under a
        // dir that a dir was moved out of are not followed. In older
        // epochs every wrap is followed, so old versions still open after a
        // move: who has the key of the old dir in an old epoch could open
        // its wraps anyway.
        let newest = view.latest_epochs();
        let mut parents: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        let mut under: BTreeMap<(Hash, Id), Vec<(Id, &Wrapped)>> = BTreeMap::new();
        // The keys of dirs that went to another log are followed too, as
        // in older epochs: what was wrapped under them here still opens.
        for (at, id, w) in &self.state.wraps {
            let here = view.kind(*id) == Some(FileKind::Dir);
            let follow = if here {
                view.wrap_counts(*at, *id, w)
                    && (!newest.contains(&w.epoch)
                        || parents
                            .entry(*id)
                            .or_insert_with(|| view.key_dirs(*id))
                            .contains(&w.dir))
            } else {
                view.counts(*at) && view.was_dir(*id)
            };
            if follow {
                under.entry((w.epoch, w.dir)).or_default().push((*id, w));
            }
        }
        let mut todo: Vec<(Hash, Id)> = ring.dirs.keys().copied().collect();
        while let Some((epoch, dir)) = todo.pop() {
            let kek = ring.dirs[&(epoch, dir)];
            for (child, w) in under.get(&(epoch, dir)).into_iter().flatten() {
                if ring.dirs.contains_key(&(epoch, *child)) {
                    continue;
                }
                if let Some(key) = crypto::unwrap(&kek, w) {
                    ring.dirs.insert((epoch, *child), key);
                    todo.push((epoch, *child));
                }
            }
        }
        ring
    }

    /// The counted wraps of the key of a file or dir under the dir it is
    /// in now, and its wraps in older epochs under any dir (to open old
    /// versions).
    fn wraps_of(&self, id: Id) -> impl Iterator<Item = &Wrapped> {
        let view = self.now();
        let dirs = view.key_dirs(id);
        let newest = view.latest_epochs();
        self.state
            .wraps
            .iter()
            .filter(move |(at, f, w)| {
                *f == id
                    && view.wrap_counts(*at, *f, w)
                    && (dirs.contains(&w.dir) || !newest.contains(&w.epoch))
            })
            .map(|(_, _, w)| w)
    }

    /// The dir whose key the key of a file or dir is wrapped under now: its
    /// parent, or the top dir for one in the trash with no parent.
    pub fn key_dirs(&self, id: Id) -> Vec<Id> {
        self.now().key_dirs(id)
    }

    /// The keys of files and dirs that are not wrapped in the newest epoch
    /// under a dir they are in now, as (the file or dir, the dir): a dir
    /// that has a key in the epoch only under a dir it was moved out of at
    /// the same time, and a file with content that is not under each of its
    /// dirs. A node that holds both keys wraps them again with
    /// [`Act::Keys`] (no new epoch). Until then, and for a dir with no key
    /// at all in the epoch, [`needs_new_epoch`](Self::needs_new_epoch) is
    /// true for a dir.
    pub fn wrap_gaps(&self) -> Vec<(Id, Id)> {
        self.wrap_gaps_with(&Keyring::default())
    }

    /// [`wrap_gaps`](Self::wrap_gaps), where a wrap under a dir whose key
    /// is in `ring` counts only if it opens to the key its commitment
    /// says. A wrap with the right commitment and bad bytes is a gap for a
    /// node that can check it, and that node wraps the key again.
    ///
    /// A file counts as keyed under a dir only when the data key of each of
    /// its newest versions is there (the same commitment): after a change
    /// at the same time as a move, the new data key is under the old dir
    /// only, and that is a gap.
    pub fn wrap_gaps_with(&self, ring: &Keyring) -> Vec<(Id, Id)> {
        let Some(epoch) = self.epoch() else {
            return Vec::new();
        };
        let view = self.now();
        // For each file and dir: the dirs it has a key under in the epoch,
        // with the commitments of those keys.
        let mut have: BTreeMap<Id, BTreeMap<Id, BTreeSet<Hash>>> = BTreeMap::new();
        for (at, id, w) in self.wraps_in(ring, epoch) {
            if view.wrap_counts(at, id, w) {
                have.entry(id)
                    .or_default()
                    .entry(w.dir)
                    .or_default()
                    .insert(w.commit);
            }
        }
        let mut out = Vec::new();
        let ids: Vec<Id> = self.state.kinds.keys().copied().collect();
        for id in ids {
            let Some(kind) = view.kind(id) else {
                continue;
            };
            let keyed = have.get(&id);
            // The commitments that must be under the dir.
            let needed: Vec<Hash> = match kind {
                FileKind::Dir if keyed.is_none() => continue,
                FileKind::Dir => Vec::new(),
                FileKind::File => {
                    let heads = view.heads(id);
                    let sealed = heads
                        .iter()
                        .max_by_key(|v| (v.time, v.id))
                        .is_some_and(|v| v.key.is_some());
                    if !sealed {
                        continue;
                    }
                    heads
                        .iter()
                        .filter_map(|v| v.key.as_ref().map(|w| w.commit))
                        .collect()
                }
            };
            for dir in view.key_dirs(id) {
                let under = keyed.and_then(|k| k.get(&dir));
                let ok = under.is_some_and(|c| needed.iter().all(|n| c.contains(n)));
                if !ok {
                    out.push((id, dir));
                }
            }
        }
        out
    }

    /// The wraps of keys in `epoch` (also the keys of versions), as (place
    /// of the entry, file or dir, wrap), with those left out that are under
    /// a dir whose key is in `ring` and do not open to the key their
    /// commitment says.
    fn wraps_in<'a>(
        &'a self,
        ring: &'a Keyring,
        epoch: Hash,
    ) -> impl Iterator<Item = (usize, Id, &'a Wrapped)> + 'a {
        let wraps = self.state.wraps.iter().map(|(at, id, w)| (*at, *id, w));
        let versions = self
            .state
            .versions
            .iter()
            .filter_map(|v| Some((v.at, v.file, v.version.key.as_ref()?)));
        wraps.chain(versions).filter(move |(_, _, w)| {
            w.epoch == epoch
                && ring
                    .dir(epoch, w.dir)
                    .is_none_or(|kek| crypto::unwrap(&kek, w).is_some())
        })
    }

    /// The commitments of the keys of `id` in the newest epoch under
    /// `dir` that count, checked with `ring` as in
    /// [`wrap_gaps_with`](Self::wrap_gaps_with).
    pub fn keyed_under(&self, ring: &Keyring, id: Id, dir: Id) -> BTreeSet<Hash> {
        let Some(epoch) = self.epoch() else {
            return BTreeSet::new();
        };
        let view = self.now();
        self.wraps_in(ring, epoch)
            .filter(|(at, f, w)| *f == id && w.dir == dir && view.wrap_counts(*at, *f, w))
            .map(|(_, _, w)| w.commit)
            .collect()
    }

    /// Says if, in the newest epoch, a key is wrapped under a dir that its
    /// file or dir is no longer in, and a device that holds the key of that
    /// dir may not read the file or dir now. Then that device could open
    /// what is written there from now on, so the keys must change.
    fn moved_out_of_reach(&self, view: &View<'_>, epoch: Hash) -> bool {
        // The wraps in the epoch, and the keys of versions.
        let mut wraps: Vec<(Id, Id)> = self
            .state
            .wraps
            .iter()
            .filter(|(at, id, w)| w.epoch == epoch && view.wrap_counts(*at, *id, w))
            .map(|(_, id, w)| (*id, w.dir))
            .collect();
        wraps.extend(
            self.state
                .versions
                .iter()
                .filter(|v| view.counts(v.at) && view.fresh(v.file, v.at))
                .filter_map(|v| {
                    let w = v.version.key.as_ref()?;
                    (w.epoch == epoch).then_some((v.file, w.dir))
                }),
        );
        let mut key_dirs: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        let moved: Vec<(Id, Id)> = wraps
            .iter()
            .copied()
            .filter(|(id, dir)| {
                view.kind(*id).is_some()
                    && !key_dirs
                        .entry(*id)
                        .or_insert_with(|| view.key_dirs(*id))
                        .contains(dir)
            })
            .collect();
        if moved.is_empty() {
            return false;
        }
        // The dir keys a device holds: those sealed to it, and every key
        // wrapped under them, also under dirs that keys left.
        let mut below: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for (id, dir) in &wraps {
            if view.kind(*id) == Some(FileKind::Dir) {
                below.entry(*dir).or_default().push(*id);
            }
        }
        let mut devices: BTreeMap<PublicKey, BTreeSet<Id>> = BTreeMap::new();
        for (at, x) in &self.state.sealed {
            if !view.counts(*at) {
                continue;
            }
            for r in &x.refs {
                if let KeyRef::Dir(e, dir) = r
                    && *e == epoch
                    && view.fresh(*dir, *at)
                {
                    devices.entry(x.to).or_default().insert(*dir);
                }
            }
        }
        let whole = view.target(&Resource::Node(self.top()));
        devices.into_iter().any(|(device, sealed)| {
            let who = Principal::Key(device);
            if view.holds(who, Permission::DataCheckpoint, &whole) {
                return false;
            }
            let mut held = sealed.clone();
            let mut todo: Vec<Id> = sealed.into_iter().collect();
            while let Some(dir) = todo.pop() {
                for child in below.get(&dir).into_iter().flatten() {
                    if held.insert(*child) {
                        todo.push(*child);
                    }
                }
            }
            moved.iter().any(|(id, dir)| {
                held.contains(dir)
                    && !view.holds(
                        who,
                        Permission::FilesRead,
                        &view.target(&Resource::Node(*id)),
                    )
            })
        })
    }

    /// The data keys that may open `version` of `file`, with `ring`: from
    /// its own wrap, from other wraps of the file under its dir now (from a
    /// move, and in newer epochs), and from a key of the file that was given. The
    /// caller tries them in order.
    pub fn data_keys(&self, ring: &Keyring, file: Id, version: &Version) -> Vec<Key> {
        let mut keys = Vec::new();
        for w in version.key.iter().chain(self.wraps_of(file)) {
            if let Some(kek) = ring.dir(w.epoch, w.dir)
                && let Some(key) = crypto::unwrap(&kek, w)
                && !keys.contains(&key)
            {
                keys.push(key);
            }
        }
        for ((_, _), key) in ring
            .files
            .range((file, Hash([0; 32]))..=(file, Hash([255; 32])))
        {
            if !keys.contains(key) {
                keys.push(*key);
            }
        }
        keys
    }

    /// The data key of the version `version` of `file`, with `ring`, also
    /// when the file is no longer here: from its wrap where it was written,
    /// when the key has the commitment `commit`.
    pub fn version_key(&self, ring: &Keyring, file: Id, version: Id, commit: Hash) -> Option<Key> {
        self.state
            .versions
            .iter()
            .filter(|v| v.file == file && v.version.id == version)
            .filter_map(|v| v.version.key.as_ref())
            .chain(self.wraps_of(file))
            .filter(|w| w.commit == commit)
            .find_map(|w| crypto::unwrap(&ring.dir(w.epoch, w.dir)?, w))
    }

    /// The data key of `file` in `epoch`, with `ring`: from that key given
    /// on its own, or from a wrap of the file under that epoch (the wrap of
    /// its newest version first).
    pub fn data_key_in(&self, ring: &Keyring, file: Id, epoch: Hash) -> Option<Key> {
        if let Some(key) = ring.files.get(&(file, epoch)) {
            return Some(*key);
        }
        let newest = self
            .file(file)
            .and_then(|f| f.versions.into_iter().max_by_key(|v| (v.time, v.id)))
            .and_then(|v| v.key);
        newest
            .iter()
            .chain(self.wraps_of(file))
            .filter(|w| w.epoch == epoch)
            .find_map(|w| crypto::unwrap(&ring.dir(epoch, w.dir)?, w))
    }

    /// The key of `child` (the key of a dir, or the data key of the newest
    /// version of a file) in `epoch`, with `ring`.
    pub fn key_of(&self, ring: &Keyring, child: Id, epoch: Hash) -> Option<Key> {
        let file = self.file(child)?;
        if file.is_dir() {
            return ring.dir(epoch, child);
        }
        let newest = file.versions.iter().max_by_key(|v| (v.time, v.id))?;
        if let Some(key) = self.data_key_in(ring, child, epoch) {
            return Some(key);
        }
        self.data_keys(ring, child, newest).into_iter().next()
    }

    /// [`key_of`](Self::key_of), and for a dir also through a wrap under a
    /// dir it was moved out of at the same time as the epoch began: to wrap
    /// it again under the dir it is in now.
    pub fn key_moved(&self, ring: &Keyring, child: Id, epoch: Hash) -> Option<Key> {
        if let Some(key) = self.key_of(ring, child, epoch) {
            return Some(key);
        }
        let view = self.now();
        self.state
            .wraps
            .iter()
            .filter(|(at, id, w)| *id == child && w.epoch == epoch && view.wrap_counts(*at, *id, w))
            .find_map(|(_, _, w)| crypto::unwrap(&ring.dir(epoch, w.dir)?, w))
    }

    /// The keys of the principal `who` acts for, as device keys: a key is
    /// itself; a group is the keys in it; a person is their nodes.
    fn devices(&self, view: &View<'_>, who: Principal) -> Vec<PublicKey> {
        match who {
            Principal::Key(k) => vec![k],
            Principal::Group(_) | Principal::Identity(_) => {
                let mut candidates: BTreeSet<PublicKey> =
                    self.known.values().map(|k| k.entry.header.author).collect();
                candidates.extend(
                    self.state
                        .vouches
                        .iter()
                        .filter_map(|(_, _, _, c)| c.as_ref().map(|c| c.node)),
                );
                for g in &self.state.gives {
                    if let Principal::Key(k) = g.given.to {
                        candidates.insert(k);
                    }
                }
                if let Principal::Key(k) = self.owner {
                    candidates.insert(k);
                }
                candidates
                    .into_iter()
                    .filter(|k| view.acts_as(Principal::Key(*k), who, 0))
                    .collect()
            }
        }
    }

    /// The keys that devices should have now and were not given yet: the
    /// key of the top dir (the root key of the epoch) for the owner, and for
    /// each reader the key of what its grant is on.
    pub fn key_gaps(&self) -> Vec<(PublicKey, KeyRef)> {
        let Some(epoch) = self.epoch() else {
            return Vec::new();
        };
        if self.moved_to().is_some() {
            return Vec::new();
        }
        let view = self.now();
        let mut want: BTreeSet<(PublicKey, KeyRef)> = BTreeSet::new();
        // The owner gets the root key: a key itself, or each device of an
        // identity or a group that owns the log.
        for device in self.devices(&view, self.owner) {
            want.insert((device, KeyRef::Dir(epoch, self.top())));
        }
        for g in self.grants() {
            let given = &g.given;
            if !g.in_effect
                || given.effect != Effect::Allow
                || !given.permissions.contains(&Permission::FilesRead)
            {
                continue;
            }
            let r = match &given.on {
                Resource::Node(id) => match self.file(*id) {
                    Some(f) if f.is_dir() => KeyRef::Dir(epoch, *id),
                    Some(f) => {
                        // The epoch of the wrap of the newest version.
                        let Some(e) = f
                            .versions
                            .iter()
                            .max_by_key(|v| (v.time, v.id))
                            .and_then(|v| v.key.as_ref().map(|w| w.epoch))
                        else {
                            continue;
                        };
                        KeyRef::File(*id, e)
                    }
                    None => continue,
                },
                Resource::Group(_) => continue,
            };
            for device in self.devices(&view, given.to) {
                want.insert((device, r.clone()));
            }
        }
        let have: Vec<(PublicKey, &KeyRef)> = self
            .state
            .sealed
            .iter()
            .filter(|(at, _)| view.counts(*at))
            .filter(|(_, x)| {
                x.recipient.as_ref().map(|b| b.0.as_slice())
                    == view.recipient(x.to).as_ref().map(|k| &k[..])
            })
            .flat_map(|(at, x)| {
                x.refs
                    .iter()
                    .filter(|r| match r {
                        KeyRef::Dir(_, id) | KeyRef::File(id, _) => view.fresh(*id, *at),
                    })
                    .map(move |r| (x.to, r))
            })
            .collect();
        let covers = |have: &KeyRef, want: &KeyRef| match (have, want) {
            (KeyRef::Dir(a, d), KeyRef::Dir(b, x)) => {
                a == b && view.tree().above(*x).any(|above| above == *d)
            }
            (KeyRef::File(a, e), KeyRef::File(b, f)) => a == b && e == f,
            _ => false,
        };
        // Keys go only to keys that show a recipient key.
        want.into_iter()
            .filter(|(to, _)| view.recipient(*to).is_some())
            .filter(|(to, r)| !have.iter().any(|(t, h)| t == to && covers(h, r)))
            .collect()
    }

    /// How long before `now` (or the newest time here, if later) the epoch
    /// began.
    fn epoch_age(&self, epoch: Hash, now: u64) -> u64 {
        let started = self
            .state
            .epochs
            .iter()
            .filter(|(_, e)| *e == epoch)
            .map(|(at, _)| {
                if *at == BASE {
                    self.base().map_or(0, |b| b.checkpoint.header.time)
                } else {
                    self.known[&self.state.order[*at]].entry.header.time
                }
            })
            .min()
            .unwrap_or(0);
        self.latest_time().max(now).saturating_sub(started)
    }

    /// The recipient key that keys for `device` should be sealed to now, and
    /// when it was made.
    pub fn recipient_of(&self, device: PublicKey) -> Option<(Key, u64)> {
        self.now()
            .newest_recipients()
            .into_iter()
            .find(|(d, _, _)| *d == device)
            .map(|(_, k, t)| (k, t))
    }

    /// Says if the keys should change: there is no epoch yet, the epoch is
    /// older than [`EPOCH_MAX_AGE`] at `now`, a dir in the tree has no key
    /// in the newest epoch (it was made at the same time as the epoch), a
    /// file or dir was moved out of a dir whose key a device holds that may
    /// not read it now, or
    /// a device that was given a key of the newest epoch may no longer read
    /// what that key opens. This covers every way a device loses access: a
    /// take-back, a device taken away from an identity, a new signing key
    /// of an identity, and a member taken out of a group.
    pub fn needs_new_epoch(&self, now: u64) -> bool {
        self.needs_new_epoch_with(now, &Keyring::default())
    }

    /// [`needs_new_epoch`](Self::needs_new_epoch), where a wrap of the key
    /// of a dir under a dir whose key is in `ring` counts only if it opens
    /// to the key its commitment says. So a dir whose only key does not
    /// open (a creator with no key made it up) gets a key in a new epoch.
    pub fn needs_new_epoch_with(&self, now: u64, ring: &Keyring) -> bool {
        if self.moved_to().is_some() {
            return false;
        }
        let Some(epoch) = self.epoch() else {
            return true;
        };
        if self.epoch_age(epoch, now) >= EPOCH_MAX_AGE {
            return true;
        }
        let view = self.now();
        let top = self.top();
        // A dir is keyed in the epoch by a wrap under its parent now.
        let keyed: BTreeSet<Id> = self
            .state
            .wraps
            .iter()
            .filter(|(at, id, w)| {
                w.epoch == epoch
                    && view.wrap_counts(*at, *id, w)
                    && view.key_dirs(*id).contains(&w.dir)
                    && ring
                        .dir(epoch, w.dir)
                        .is_none_or(|kek| crypto::unwrap(&kek, w).is_some())
            })
            .map(|(_, id, _)| *id)
            .collect();
        if view
            .tree()
            .top_down()
            .into_iter()
            .any(|dir| dir != top && !keyed.contains(&dir))
        {
            return true;
        }
        if self.moved_out_of_reach(&view, epoch) {
            return true;
        }
        let whole = view.target(&Resource::Node(top));
        self.state
            .sealed
            .iter()
            .filter(|(at, _)| view.counts(*at))
            .any(|(at, x)| {
                let who = Principal::Key(x.to);
                // Keys of what went to another log, or of what came back
                // after they were given, are of no use here now.
                x.refs.iter().any(|r| match r {
                    KeyRef::Dir(_, id) | KeyRef::File(id, _)
                        if view.kind(*id).is_none() || !view.fresh(*id, *at) =>
                    {
                        false
                    }
                    KeyRef::Dir(e, dir) => {
                        *e == epoch
                            && !view.holds(
                                who,
                                Permission::FilesRead,
                                &view.target(&Resource::Node(*dir)),
                            )
                            && !(*dir == top && view.holds(who, Permission::DataCheckpoint, &whole))
                    }
                    KeyRef::File(id, e) => {
                        *e == epoch
                            && !view.holds(
                                who,
                                Permission::FilesRead,
                                &view.target(&Resource::Node(*id)),
                            )
                    }
                })
            })
    }

    fn file_in(view: &View<'_>, id: Id) -> Option<File> {
        let kind = view.kind(id)?;
        let mut versions: Vec<Version> = view.heads(id).into_iter().cloned().collect();
        if versions.is_empty() {
            return None;
        }
        versions.sort_by_key(|v| v.id);
        Some(File { id, kind, versions })
    }

    /// One file or dir by its ID, also when it is in the trash.
    pub fn file(&self, id: Id) -> Option<File> {
        Self::file_in(&self.now(), id)
    }

    /// Every file and dir in the tree (not in the trash), the top dir too,
    /// in the order of their IDs.
    pub fn files(&self) -> Vec<File> {
        let view = self.now();
        self.state
            .kinds
            .keys()
            .copied()
            .filter(|id| view.in_tree(*id))
            .filter_map(|id| Self::file_in(&view, id))
            .collect()
    }

    /// The files and dirs in the trash, with the time each went there.
    pub fn trash(&self) -> Vec<(File, u64)> {
        let view = self.now();
        view.trash_times()
            .into_iter()
            .filter_map(|(id, t)| Some((Self::file_in(&view, id)?, t)))
            .collect()
    }

    /// Says if a file or dir is in the tree (not in the trash).
    pub fn in_tree(&self, id: Id) -> bool {
        self.now().in_tree(id)
    }

    /// The files and dirs in the dir `dir`, in the order of their IDs.
    pub fn children(&self, dir: Id) -> Vec<File> {
        let view = self.now();
        view.children(dir)
            .into_iter()
            .filter_map(|id| Self::file_in(&view, id))
            .collect()
    }

    /// The parent of a file or dir, by the tree rule.
    pub fn parent(&self, id: Id) -> Option<Id> {
        self.now().parent(id)
    }

    /// The dir that a file or dir is in (its parent), if any.
    pub fn dirs_of(&self, id: Id) -> Vec<Id> {
        self.now().dirs_of(id)
    }

    /// Every dir where a file or dir has a live place, also places that
    /// have no effect by the tree rule. A move takes it out of all of them.
    pub fn linked_in(&self, id: Id) -> Vec<Id> {
        let dirs: BTreeSet<Id> = self.now().places_of(id).map(|l| l.dir).collect();
        dirs.into_iter().collect()
    }

    /// The files and dirs with a live reference in `dir`.
    pub fn refs_in(&self, dir: Id) -> Vec<Id> {
        self.now().refs_in(dir)
    }

    /// Every dir in the tree, each after its parent, from the top dir.
    pub fn dirs(&self) -> Vec<Id> {
        self.now().tree().top_down()
    }

    /// The files and dirs at `path`, walked from the top dir one part at a
    /// time (`""` is the top dir). Parts are split at `/`, and empty parts
    /// are left out. When two dirs in one dir have the same name, the walk
    /// goes into both, so more than one file can be at one path.
    pub fn lookup(&self, path: &str) -> Vec<File> {
        let view = self.now();
        let mut here: BTreeSet<Id> = BTreeSet::from([self.top()]);
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let mut next = BTreeSet::new();
            for dir in &here {
                if view.kind(*dir) != Some(FileKind::Dir) {
                    continue;
                }
                for child in view.children(*dir) {
                    if Self::file_in(&view, child).is_some_and(|f| f.name() == part) {
                        next.insert(child);
                    }
                }
            }
            here = next;
            if here.is_empty() {
                break;
            }
        }
        here.into_iter()
            .filter_map(|id| Self::file_in(&view, id))
            .collect()
    }

    /// The path of a file or dir from the top dir, with no `/` at the start
    /// (`""` for the top dir), through its places (not references). One in
    /// the trash has none.
    pub fn paths(&self, id: Id) -> Vec<String> {
        let view = self.now();
        let mut out = Vec::new();
        self.paths_in(&view, id, &mut out);
        out.sort();
        out.dedup();
        out
    }

    fn paths_in(&self, view: &View<'_>, id: Id, out: &mut Vec<String>) {
        if id == self.top() {
            out.push(String::new());
            return;
        }
        if !view.in_tree(id) {
            return;
        }
        let Some(name) = Self::file_in(view, id).map(|f| f.name().to_string()) else {
            return;
        };
        for dir in view.dirs_of(id) {
            let mut above = Vec::new();
            self.paths_in(view, dir, &mut above);
            out.extend(above.into_iter().map(|p| {
                if p.is_empty() {
                    name.clone()
                } else {
                    format!("{p}/{name}")
                }
            }));
        }
    }

    /// Every file and dir in the tree but the top dir, with its path, in
    /// the order of the paths. References are not followed.
    pub fn walk(&self) -> Vec<(String, File)> {
        let view = self.now();
        let tree = view.tree();
        let mut out = Vec::new();
        let mut todo = vec![(String::new(), self.top())];
        while let Some((path, dir)) = todo.pop() {
            let placed = tree.child_dirs(dir).iter().chain(tree.child_files(dir));
            for &child in placed {
                let Some(file) = Self::file_in(&view, child) else {
                    continue;
                };
                let at = if path.is_empty() {
                    file.name().to_string()
                } else {
                    format!("{path}/{}", file.name())
                };
                if file.is_dir() {
                    todo.push((at.clone(), child));
                }
                out.push((at, file));
            }
        }
        out.sort_by(|a, b| (&a.0, a.1.id).cmp(&(&b.0, b.1.id)));
        out
    }

    /// Every version of a file that is here, old and new, oldest first.
    pub fn history(&self, id: Id) -> Vec<Version> {
        let view = self.now();
        let mut versions: Vec<Version> = self
            .state
            .by_file
            .get(&id)
            .into_iter()
            .flatten()
            .map(|&i| &self.state.versions[i])
            .filter(|v| view.counts(v.at) && view.fresh(id, v.at))
            .map(|v| v.version.clone())
            .collect();
        versions.sort_by_key(|v| (v.time, v.id));
        versions
    }

    /// Says if `who` has `permission` on `on` now.
    pub fn may(&self, who: Principal, permission: Permission, on: &Resource) -> bool {
        let view = self.now();
        let target = view.target(on);
        view.holds(who, permission, &target)
    }

    /// Says if `who` is in `group` now (also through groups in groups, or
    /// as its owner).
    pub fn is_in(&self, who: Principal, group: Id) -> bool {
        self.now().acts_as(who, Principal::Group(group), 0)
    }

    /// Says if `key` is a node of the identity `did` now, as a `Vouch` in
    /// this log shows.
    pub fn is_node_of(&self, key: PublicKey, did: Hash) -> bool {
        self.now().vouched(key, did)
    }

    /// The identities that this log names: its owner, and the receivers of
    /// its grants.
    pub fn identities(&self) -> BTreeSet<Hash> {
        let mut out = BTreeSet::new();
        if let Principal::Identity(d) = self.owner {
            out.insert(d);
        }
        for g in &self.state.gives {
            if let Principal::Identity(d) = g.given.to {
                out.insert(d);
            }
        }
        out
    }

    /// Says if `who` may read `file` now.
    pub fn may_read(&self, who: Principal, file: Id) -> bool {
        self.may(who, Permission::FilesRead, &Resource::Node(file))
    }

    /// The grants that are in place now (given and not taken back).
    pub fn grants(&self) -> Vec<Grant> {
        let view = self.now();
        view.grants()
            .into_iter()
            .map(|given| {
                let target = view.target(&given.on);
                let in_effect = view.holds(given.giver, Permission::AccessGive, &target);
                Grant {
                    given: given.clone(),
                    in_effect,
                }
            })
            .collect()
    }

    /// The entries that are in the graph but have no effect, and why.
    pub fn rejected(&self) -> &BTreeMap<Hash, String> {
        &self.state.why
    }

    /// The content of every version that has effect, newest or not.
    pub fn contents(&self) -> BTreeSet<Content> {
        let view = self.now();
        self.state
            .versions
            .iter()
            .filter(|v| view.counts(v.at))
            .map(|v| v.version.content)
            .collect()
    }

    /// Says if the state here, made step by step, is the same as the state
    /// worked out again from all the entries. Only for tests: it is slow.
    #[doc(hidden)]
    pub fn matches_full_work_out(&self) -> bool {
        let mut full = self.clone();
        full.work_out();
        format!("{:?}", full.state) == format!("{:?}", self.state)
    }

    /// A hash of the state that has effect, to compare two nodes: the files
    /// and dirs in the tree, the links between them, and the grants. It is
    /// the same before and after compaction.
    pub fn digest(&self) -> Hash {
        type Heads = Vec<(Id, String, Content)>;
        let view = self.now();
        let files: Vec<(Id, FileKind, Heads)> = self
            .files()
            .into_iter()
            .map(|f| {
                (
                    f.id,
                    f.kind,
                    f.versions
                        .into_iter()
                        .map(|v| (v.id, v.name, v.content))
                        .collect(),
                )
            })
            .collect();
        // The tree: every live place of each file and dir in it (also
        // places with no effect, whose dir may be in the trash), and every
        // live reference between two in it, as (the child, the dir, the
        // act).
        let mut links: Vec<(bool, Id, Id, Id)> = self
            .state
            .links
            .iter()
            .filter(|l| view.in_tree(l.child) && (l.place || view.in_tree(l.dir)) && view.live(l))
            .map(|l| (l.place, l.child, l.dir, l.id))
            .collect();
        links.sort();
        links.dedup();
        // Links to other logs from dirs in the tree, with the log they name.
        let mut outside: Vec<(bool, Id, Id, Id, Hash)> = self
            .state
            .links
            .iter()
            .filter(|l| view.in_tree(l.dir) && view.kind(l.child).is_none() && view.live(l))
            .filter_map(|l| Some((l.place, l.child, l.dir, l.id, view.link_log(l)?)))
            .collect();
        outside.sort();
        outside.dedup();
        let moved = self.moved_to();
        // Sorted: the grants of a base come in another order than the same
        // grants from entries.
        let mut grants: Vec<(Id, bool)> = self
            .grants()
            .into_iter()
            .map(|g| (g.given.id, g.in_effect))
            .collect();
        grants.sort();
        Hash::of_value(&(files, links, outside, moved, grants))
    }
}

/// The keys a node has opened in one log.
#[derive(Clone, Default)]
pub struct Keyring {
    /// The keys of dirs, by epoch: those sealed to the node, and those they
    /// open below them.
    pub dirs: BTreeMap<(Hash, Id), Key>,
    /// The data keys of single files that were given.
    pub files: BTreeMap<(Id, Hash), Key>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("dirs", &self.dirs.len())
            .field("files", &self.files.len())
            .finish()
    }
}

impl Keyring {
    /// The key of a dir in an epoch, if this ring has it.
    pub fn dir(&self, epoch: Hash, dir: Id) -> Option<Key> {
        self.dirs.get(&(epoch, dir)).copied()
    }

    /// The key that `r` names, if this ring has it.
    pub fn get(&self, r: &KeyRef) -> Option<Key> {
        match r {
            KeyRef::Dir(e, dir) => self.dir(*e, *dir),
            KeyRef::File(id, e) => self.files.get(&(*id, *e)).copied(),
        }
    }
}

/// Says if `acts` move files or dirs between logs.
fn has_move(acts: &[Act]) -> bool {
    acts.iter()
        .any(|a| matches!(a, Act::Moved { .. } | Act::Adopt { .. }))
}

/// Puts a link into `state`.
fn add_link(
    state: &mut State,
    at: usize,
    id: Id,
    (dir, child): (Id, Id),
    place: bool,
    log: Option<Hash>,
) {
    let i = state.links.len();
    state.links.push(Lnk {
        at,
        id,
        dir,
        child,
        place,
        log,
    });
    state.by_child.entry(child).or_default().push(i);
    state.by_dir.entry(dir).or_default().push(i);
    if place {
        state.places.push(i);
    }
}

/// The ID of the grant `n` of the `Adopt` act `act`. It is made from the
/// act, so it proves itself as other IDs do.
pub(crate) fn adopted_grant_id(act: Id, n: usize) -> Id {
    Id {
        entry: Hash::of_value(&("fileOS adopted grant", act, n as u64)),
        index: 0,
    }
}

/// Puts what the entry at place `at` does into `state`: its versions, links,
/// grants, take-backs, groups, keys and vouches. `log` is the top dir and
/// the owner of the log.
fn record(state: &mut State, at: usize, k: &Known, log: (Id, Principal)) {
    let h = state.order[at];
    let first = state.versions.len();
    for (index, act) in k.acts.iter().enumerate() {
        state
            .versions
            .extend(versions_of(&k.entry, index, act, (at, log.0)));
        let id = Id {
            entry: h,
            index: index as u32,
        };
        match act {
            Act::Genesis { .. } => {
                state
                    .kinds
                    .entry(log.0)
                    .or_default()
                    .push((at, FileKind::Dir));
            }
            Act::Moved { node, to, genesis } => state.moves.push(Mov {
                at,
                act: id,
                node: *node,
                to: *to,
                split: genesis.is_some(),
                causal: BTreeSet::new(),
                valid: BTreeSet::new(),
            }),
            Act::Adopt {
                nodes,
                grants,
                groups,
                ..
            } => {
                for g in groups {
                    state.groups.push((at, g.id, g.owner));
                }
                for n in nodes {
                    state.kinds.entry(n.id).or_default().push((at, n.kind));
                    if let [dir] = n.dirs.as_slice() {
                        add_link(state, at, id, (*dir, n.id), true, None);
                    }
                    for w in &n.keys {
                        state.wraps.push((at, n.id, w.clone()));
                        if n.kind == FileKind::Dir {
                            state
                                .commits
                                .entry(n.id)
                                .or_default()
                                .push((at, w.epoch, w.commit));
                        }
                    }
                }
                state
                    .adopts
                    .push((at, id, nodes.iter().map(|n| n.id).collect()));
                // The grants of a split have the givers they had: the owner,
                // who alone may write it, vouches for them. Those of a move
                // are given by its author, so they give only what the
                // author has.
                let split = nodes.first().is_some_and(|n| n.id == log.0);
                for (n, g) in grants.iter().enumerate() {
                    let giver = if split {
                        g.giver
                    } else {
                        Principal::Key(k.entry.header.author)
                    };
                    state.gives.push(Giv {
                        at,
                        given: Given {
                            id: adopted_grant_id(id, n),
                            giver,
                            to: g.to,
                            effect: g.effect,
                            permissions: g.permissions.clone(),
                            on: g.on.clone(),
                        },
                    });
                }
            }
            Act::Create { kind, dir, key, .. } => {
                state.kinds.entry(id).or_default().push((at, *kind));
                add_link(state, at, id, (dir.in_entry(h), id), true, None);
                if let Some(w) = key {
                    state.wraps.push((at, id, w.in_entry_of(id)));
                    if *kind == FileKind::Dir {
                        state
                            .commits
                            .entry(id)
                            .or_default()
                            .push((at, w.epoch, w.commit));
                    }
                }
            }
            Act::Change { file, key, .. } => {
                if let Some(w) = key {
                    state.wraps.push((at, *file, w.clone()));
                }
            }
            Act::Link {
                dir,
                child,
                key,
                place,
                log,
            } => {
                add_link(state, at, id, (*dir, *child), *place, *log);
                if let Some(w) = key {
                    state.wraps.push((at, *child, w.clone()));
                }
            }
            Act::Unlink { dir, child } => {
                let i = state.unlinks.len();
                state.unlinks.push((at, *dir, *child));
                state.by_pair.entry((*dir, *child)).or_default().push(i);
            }
            Act::Give {
                to,
                effect,
                permissions,
                on,
            } => state.gives.push(Giv {
                at,
                given: Given {
                    id,
                    giver: Principal::Key(k.entry.header.author),
                    to: *to,
                    effect: *effect,
                    permissions: permissions.clone(),
                    on: on.clone(),
                },
            }),
            Act::Take { grant } => state.takes.push((at, *grant)),
            Act::Group { owner } => state.groups.push((at, id, *owner)),
            Act::Unvouch { revocation } => {
                if let Ok(r) = NodeRevocation::from_bytes(&revocation.0)
                    && let Ok(did) = fileos_id::did_hash(&r.did)
                {
                    state.unvouches.push((at, did, r));
                }
            }
            Act::Vouch { ops, cert } => {
                let cert = NodeCert::from_bytes(&cert.0).ok();
                if let Some(did) = cert.as_ref().and_then(|c| fileos_id::did_hash(&c.did).ok()) {
                    let ops = ops
                        .iter()
                        .filter_map(|o| DidOp::from_bytes(&o.0).ok())
                        .collect();
                    state.vouches.push((at, did, ops, cert));
                }
            }
            Act::Recipient { key } => {
                if let Ok(key) = key.0.as_slice().try_into() {
                    state
                        .recipients
                        .push((at, k.entry.header.author, key, k.entry.header.time));
                }
            }
            Act::Keys {
                epoch,
                sealed,
                rewrap,
            } => {
                if let Some(e) = epoch {
                    state.epochs.push((at, *e));
                    for (f, w) in rewrap {
                        state
                            .commits
                            .entry(*f)
                            .or_default()
                            .push((at, *e, w.commit));
                    }
                }
                state.sealed.extend(sealed.iter().map(|x| (at, x.clone())));
                state
                    .wraps
                    .extend(rewrap.iter().map(|(f, w)| (at, *f, w.clone())));
            }
            Act::Checkpoint { .. } | Act::Again { .. } => {}
        }
    }
    for (index, version) in state.versions.iter().enumerate().skip(first) {
        state.by_file.entry(version.file).or_default().push(index);
    }
}

/// The versions that `act` makes.
/// In the `Adopt` of a move, every version counts as written by the
/// author of the entry, at its time: this log cannot check the old one, so
/// the author and time that the act says are only a note in it. In the
/// `Adopt` of a split (into the top dir `top`), the owner vouches for them.
fn versions_of(entry: &Entry, index: usize, act: &Act, (at, top): (usize, Id)) -> Vec<Ver> {
    if let Act::Adopt { nodes, .. } = act {
        let split = nodes.first().is_some_and(|n| n.id == top);
        return nodes
            .iter()
            .flat_map(|n| {
                n.heads.iter().map(|h| Ver {
                    at,
                    file: n.id,
                    old: false,
                    version: Version {
                        id: h.version,
                        name: h.name.clone(),
                        content: h.content,
                        author: if split { h.author } else { entry.header.author },
                        time: if split { h.time } else { entry.header.time },
                        parents: Vec::new(),
                        key: h.key.clone(),
                    },
                })
            })
            .collect();
    }
    version_of(entry, index, act, at).into_iter().collect()
}

/// The version that `act` makes, if it makes one (an `Adopt` makes many:
/// see [`versions_of`]).
fn version_of(entry: &Entry, index: usize, act: &Act, at: usize) -> Option<Ver> {
    let id = Id {
        entry: entry.hash(),
        index: index as u32,
    };
    let (file, name, content, parents, key) = match act {
        Act::Genesis { dir: None, .. } => (id, "", Content::empty(), Vec::new(), None),
        Act::Create {
            name, content, key, ..
        } => (
            id,
            name.as_str(),
            *content,
            Vec::new(),
            key.as_ref().map(|w| w.in_entry_of(id)),
        ),
        Act::Change {
            file,
            parents,
            name,
            content,
            key,
        } => (*file, name.as_str(), *content, parents.clone(), key.clone()),
        _ => return None,
    };
    Some(Ver {
        at,
        file,
        old: false,
        version: Version {
            id,
            name: name.to_string(),
            content,
            author: entry.header.author,
            time: entry.header.time,
            parents,
            key,
        },
    })
}
