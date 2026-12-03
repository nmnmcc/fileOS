// SPDX-License-Identifier: AGPL-3.0-only

//! A node with many logs, and the messages between nodes, with no I/O.
//!
//! A [`Node`] takes messages from peers and gives back messages to send and
//! events for the caller. It never touches the network or the disk itself.
//!
//! The rules:
//!
//! - When two nodes connect, each says which logs it has and how long each
//!   log is (`Have`), but only for logs that the other may keep. Each sends
//!   the other the entries it does not have. A node that sees that the other
//!   has more says what it has, so that the other sends the rest.
//! - A node writes at any time, also when offline. New entries go to every
//!   connected node that may keep the log, and every node that gets new
//!   entries sends them on in the same way.
//! - A node may keep a log when its key has `data.keep` or `files.read` on
//!   the whole log. (Reading part of a log, by prefix or by file, is done
//!   through a node that has it all, until keys follow prefixes.)
//! - Content is asked for from the node that sent the entry, and is given
//!   only to nodes that may keep a log that has it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Bytes, Error, Hash, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::content;
use crate::crypto::{self, For, Key, Random, Recipient, Wrapped};
use crate::entry::{
    Act, Content, Entry, Id, KeyRef, Permission, Principal, Resource, Retention, Sealed,
};
use crate::log::{Keyring, Log, Snapshot, Version};

/// What [`Node::seal`] gives: the content, the data key wrapped under each
/// dir it can be wrapped under (none when the log is not encrypted), and
/// the pieces for the content store.
pub type Sealing = (Content, Vec<Wrapped>, Vec<(Hash, Vec<u8>)>);

/// A message between two nodes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Msg {
    /// The logs I have, with the length of each log.
    Have(Vec<(Hash, BTreeMap<PublicKey, u64>)>),
    /// Send me this log.
    Want(Hash),
    Entries {
        log: Hash,
        entries: Vec<Entry>,
    },
    /// The state at a checkpoint, for a node that lacks entries before it.
    Snapshot {
        log: Hash,
        snapshot: Box<Snapshot>,
    },
    WantContent(Hash),
    Content(Bytes),
    /// I am a node of an identity: its DID operations and my certificate.
    Iam {
        ops: Vec<Bytes>,
        cert: Bytes,
    },
    /// Nodes that are no longer nodes of an identity: revocations signed by
    /// its signing key.
    Revoked(Vec<Bytes>),
    /// Where nodes of my identity are: for each, its node certificate and
    /// its address record. Only nodes of one identity send these to each
    /// other.
    Addresses(Vec<(Bytes, Bytes)>),
    /// Send me these entries of a log, if you have them. A node asks for
    /// entries that its entries come after and that do not come by numbers:
    /// a log can have two entries with one number. At most 64 hashes; a
    /// node that does not know this message drops it.
    WantEntries {
        log: Hash,
        hashes: Vec<Hash>,
    },
}

/// Something the caller acts on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// The state of a log changed.
    Changed(Hash),
    /// Content came. The caller keeps it.
    Content { from: PublicKey, data: Vec<u8> },
    /// Acts of this node made at the same time as a checkpoint had no
    /// effect, and were written again on top: in the same log, or in the
    /// log that what they were about went to at the same time. The person
    /// is told.
    Again { log: Hash, entries: usize },
    /// A move of `node` between logs, or a split, by this node did not
    /// go as asked, in the log `log`:
    ///
    /// - its `Moved` had no effect (a move of the same files at the same
    ///   time came first): what it brought into the other log was taken
    ///   out again when this node could;
    /// - its `Adopt` had no effect while its `Moved` did (an adopt of the
    ///   same IDs came first): what it brought is now a copy with new IDs,
    ///   in the dir it was to go to, or back in the dir it came from;
    /// - a split lost to a move into a log of another owner: the log of
    ///   the split stays a log of its own, with the copy it has.
    ///
    /// The person is told once, and can do it again.
    MoveLost { log: Hash, node: Id },
    /// Acts of this node in the log `log` had no effect because `node`
    /// went to a log of another owner at the same time, so they were not
    /// written there. The person is told, and can do them again there.
    NotCarried { log: Hash, node: Id },
    /// A newer address record of another node of this node's identity
    /// came, and that node is not connected.
    Addresses { node: PublicKey, addrs: Vec<String> },
}

/// The output of one step.
#[derive(Debug, Default)]
pub struct Step {
    pub out: Vec<(PublicKey, Msg)>,
    pub events: Vec<Event>,
}

/// What the node needs to know about the content store.
pub trait Contents {
    fn has(&self, hash: Hash) -> bool;
    fn get(&self, hash: Hash) -> Option<Vec<u8>>;
}

/// What a node shows about its identity: the identity, the operations of
/// its DID log, and the node's certificate.
type Proof = (Hash, Vec<Bytes>, Bytes);

/// The most content requests in flight on one node. Leave room in the
/// transport for entries and for replies to other nodes.
const CONTENT_IN_FLIGHT: usize = 16;
/// A request can take three retry ticks. The host gives a tick every five seconds.
const REQUEST_TICKS: u64 = 3;
/// The most address records a node keeps for the nodes of its identity.
const MAX_ADDRESS_RECORDS: usize = 256;
/// The most hashes in one [`Msg::WantEntries`], and the most entries a node
/// asks one peer for in one log at a time.
pub const WANT_ENTRIES_MAX: usize = 64;
/// The most heads a node sends in answer to [`Msg::Have`], on top of the
/// entries the peer lacks by numbers.
pub(crate) const HEADS_MAX: usize = 64;

/// The newest address record of a node of this node's identity, with the
/// certificate of that node.
#[derive(Clone, Debug)]
struct Known {
    cert: Bytes,
    bytes: Bytes,
    record: fileos_id::address::AddressRecord,
}

#[derive(Debug)]
struct Request {
    from: PublicKey,
    deadline: u64,
    list: Option<Content>,
}

/// The logs on one node, and its peers.
#[derive(Debug)]
pub struct Node {
    key: SecretKey,
    logs: BTreeMap<Hash, Log>,
    /// Logs to get, whose first entry this node does not have yet.
    wanted: BTreeSet<Hash>,
    peers: BTreeSet<PublicKey>,
    /// Peers that have offered entries for a log.
    sources: BTreeMap<PublicKey, BTreeSet<Hash>>,
    asked: BTreeMap<Hash, Request>,
    /// For each log and peer: entries that waiting entries come after and
    /// that were asked of that peer with [`Msg::WantEntries`]. So a peer is
    /// not asked again and again for entries that it does not have. Only
    /// entries that are still lacking stay, at most [`WANT_ENTRIES_MAX`].
    asked_entries: BTreeMap<(Hash, PublicKey), BTreeSet<Hash>>,
    ticks: u64,
    nonce: u64,
    /// The identity this node is a node of: its DID operations and the
    /// certificate of this node.
    identity: Option<Proof>,
    /// What connected peers showed about their identities.
    proofs: BTreeMap<PublicKey, Proof>,
    /// The peers in `proofs`, in the order they first showed it: at a fork
    /// of a DID log, the operation seen first stands.
    proof_order: Vec<PublicKey>,
    /// The vouches and unvouches this node has tried to write, by (log,
    /// node, hash of the certificate or revocation), so each is tried once
    /// and writing one never starts writing it again.
    tried: BTreeSet<(Hash, PublicKey, Hash)>,
    /// Node revocations this node knows: (the identity, the node, the bytes).
    revocations: Vec<(Hash, PublicKey, Bytes)>,
    /// The newest address records of the nodes of this node's identity,
    /// this node's own too.
    addresses: BTreeMap<PublicKey, Known>,
    /// The newest time this node has seen, for what it writes when a
    /// message comes (this crate has no clock).
    time: u64,
    /// Other keys this node signs with, such as the signing key of an
    /// identity that it holds.
    keys: Vec<SecretKey>,
    /// Keys that other nodes hold too, such as app keys.
    shared: Vec<SecretKey>,
    random: Random,
    /// The opened keys of each log, with the heads (and base) they were opened at.
    rings: RefCell<BTreeMap<Hash, (Vec<Hash>, Keyring)>>,
    /// The recipient keys of this node, with the time each was made, the
    /// newest last. Keys are sealed to the newest; the one before is kept
    /// until keys sealed to it are sealed again to the newest.
    recipients: Vec<(u64, Recipient)>,
    /// True while the node settles what moves between logs left, so the
    /// entries it writes then do not start it again. What is left to do is
    /// worked out from the logs each time; nothing else is kept.
    settling: bool,
    /// The lost `Adopt` acts that the person was told of while no way to
    /// keep their data worked yet, so they are told once while this runs.
    /// Only what is said is kept here; what to do comes from the logs.
    told: BTreeSet<Id>,
}

impl Node {
    /// `nonce` should be random, so that logs made after a restart are
    /// different.
    pub fn new(key: SecretKey, nonce: u64) -> Self {
        let random = Random::new(blake3::derive_key(
            "fileOS 2026 node random",
            &[&key.seed()[..], &nonce.to_le_bytes()].concat(),
        ));
        Self {
            keys: Vec::new(),
            shared: Vec::new(),
            random,
            rings: RefCell::new(BTreeMap::new()),
            settling: false,
            told: BTreeSet::new(),
            recipients: Vec::new(),
            key,
            logs: BTreeMap::new(),
            wanted: BTreeSet::new(),
            peers: BTreeSet::new(),
            sources: BTreeMap::new(),
            asked: BTreeMap::new(),
            asked_entries: BTreeMap::new(),
            ticks: 0,
            nonce,
            identity: None,
            proofs: BTreeMap::new(),
            proof_order: Vec::new(),
            revocations: Vec::new(),
            addresses: BTreeMap::new(),
            tried: BTreeSet::new(),
            time: 0,
        }
    }

    pub fn me(&self) -> PublicKey {
        self.key.public()
    }

    /// Lets this node also sign with `key`, and open keys sealed to it.
    pub fn add_key(&mut self, key: SecretKey) {
        let known = self
            .keys
            .iter()
            .chain(&self.shared)
            .any(|k| k.public() == key.public());
        if key.public() != self.me() && !known {
            self.keys.push(key);
        }
    }

    fn mine(&self) -> Vec<SecretKey> {
        std::iter::once(self.key.clone())
            .chain(self.keys.iter().cloned())
            .chain(self.shared.iter().cloned())
            .collect()
    }

    /// Lets this node sign with `key`, a key that other nodes hold too, such
    /// as the key of an app that runs on every node of a person. Keys for it
    /// are sealed to a recipient key made from the key itself, so every
    /// node that holds it can open them.
    pub fn add_shared_key(&mut self, key: SecretKey) {
        if !self.shared.iter().any(|k| k.public() == key.public()) {
            self.shared.push(key);
            self.rings.borrow_mut().clear();
        }
    }

    /// The recipient key of a shared key: the same on every node.
    fn shared_recipient(key: &SecretKey) -> Recipient {
        Recipient::from_secret(blake3::derive_key(
            "fileOS 2026 shared key recipient",
            &key.seed(),
        ))
    }

    /// The recipient key this node shows for `key`.
    fn recipient_for(&self, key: &SecretKey) -> Option<Key> {
        if self.shared.iter().any(|k| k.public() == key.public()) {
            Some(Self::shared_recipient(key).public)
        } else {
            self.recipients.last().map(|(_, r)| r.public)
        }
    }

    /// The keys this node has opened in a log.
    pub fn keyring(&self, log: Hash) -> Keyring {
        let Some(s) = self.logs.get(&log) else {
            return Keyring::default();
        };
        // By heads and base: a compaction drops keys but may keep the heads.
        let mut heads = s.heads();
        heads.extend(s.base().map(|b| b.checkpoint.hash()));
        if let Some((at, ring)) = self.rings.borrow().get(&log)
            && *at == heads
        {
            return ring.clone();
        }
        let mine = self.mine();
        let recipients: Vec<Recipient> = self
            .recipients
            .iter()
            .map(|(_, r)| r.clone())
            .chain(self.shared.iter().map(Self::shared_recipient))
            .collect();
        let ring = s.keyring_with(&mine.iter().collect::<Vec<_>>(), &recipients);
        self.rings.borrow_mut().insert(log, (heads, ring.clone()));
        ring
    }

    /// The recipient keys this node holds, as (time made, secret), to keep
    /// on disk.
    pub fn recipients(&self) -> Vec<(u64, Key)> {
        self.recipients
            .iter()
            .map(|(t, r)| (*t, r.secret()))
            .collect()
    }

    /// Puts the recipient keys kept on disk back in place.
    pub fn set_recipients(&mut self, kept: Vec<(u64, Key)>) {
        self.recipients = kept
            .into_iter()
            .map(|(t, k)| (t, Recipient::from_secret(k)))
            .collect();
        self.rings.borrow_mut().clear();
    }

    /// The time the newest recipient key was made, if there is one.
    pub fn recipient_made(&self) -> Option<u64> {
        self.recipients.last().map(|(t, _)| *t)
    }

    /// Makes a new recipient key, and destroys all but the one before it.
    /// When to do it is the caller's policy (for example every 30 days). The
    /// new key goes into every log this node may read, and other nodes
    /// then seal keys to it.
    pub fn rotate_recipient(&mut self, time: u64) -> Step {
        let new = Recipient::new(&mut self.random);
        self.recipients.push((time, new));
        if self.recipients.len() > 2 {
            self.recipients.drain(..self.recipients.len() - 2);
        }
        self.rings.borrow_mut().clear();
        let mut step = Step::default();
        let ids: Vec<Hash> = self.logs.keys().copied().collect();
        for id in ids {
            self.upkeep_at(id, time, &mut step);
        }
        step
    }

    /// Seals `keys` for the key `to`, to its newest recipient key in the
    /// log. Never to the key itself: it cannot be changed, so whoever
    /// steals it later could open every key ever sealed to it.
    fn seal_for(
        &mut self,
        log: Hash,
        to: PublicKey,
        refs: Vec<KeyRef>,
        keys: &[u8],
    ) -> Option<Sealed> {
        let (recipient, _) = self.logs.get(&log)?.recipient_of(to)?;
        let (enc, sealed) = crypto::seal_to_recipient(&recipient, &log.0, keys, &mut self.random)?;
        Some(Sealed {
            to,
            refs,
            enc,
            keys: sealed,
            recipient: Some(Bytes(recipient.to_vec())),
        })
    }

    /// Makes content for the file `to` (a file, or the new file that a
    /// `Create` by an author makes), in the dirs `dirs`: encrypted under the
    /// newest epoch of the log, with the data key wrapped under the key of
    /// each of those dirs that this node has. Gives back the content, the wraps, and the pieces for the
    /// content store. With no epoch in the log, the content is not
    /// encrypted.
    ///
    /// # Errors
    ///
    /// When the log is not here, or this node has the key of none of the
    /// dirs.
    pub fn seal(&mut self, log: Hash, dirs: &[Id], to: For, data: &[u8]) -> Result<Sealing, Error> {
        let file = match to {
            For::Node(id) => Some(id),
            For::New(_) => None,
        };
        let s = self
            .logs
            .get(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?;
        let Some(epoch) = s.epoch() else {
            let (content, pieces) = content::split(data);
            return Ok((content, Vec::new(), pieces));
        };
        let ring = self.keyring(log);
        let s = &self.logs[&log];
        let keks: Vec<(Id, Key)> = dirs
            .iter()
            .filter_map(|d| Some((*d, ring.dir(epoch, *d)?)))
            .collect();
        if keks.is_empty() {
            return Err(Error::unavailable(
                "this node has no key for the dir yet".into(),
            ));
        }
        // The same data key while the epoch is the same, so chunks that do
        // not change are kept once.
        let same = file
            .and_then(|id| s.file(id))
            .and_then(|f| {
                let v = f.versions.iter().max_by_key(|v| (v.time, v.id))?.clone();
                (v.key.as_ref()?.epoch == epoch).then(|| s.data_keys(&ring, f.id, &v))
            })
            .and_then(|keys| keys.into_iter().next());
        let data_key = same.unwrap_or_else(|| self.random.key());
        let (content, pieces) = content::seal(data, &data_key);
        let wraps = keks
            .into_iter()
            .map(|(dir, kek)| crypto::wrap(&kek, epoch, dir, to, &data_key, &mut self.random))
            .collect();
        Ok((content, wraps, pieces))
    }

    /// Says if [`seal`](Self::seal) can make content in the dir `dir` now:
    /// the log is here and, when it is encrypted, this node has the key of
    /// the dir.
    pub fn can_seal(&self, log: Hash, dir: Id) -> bool {
        let Some(s) = self.logs.get(&log) else {
            return false;
        };
        let Some(epoch) = s.epoch() else {
            return true;
        };
        self.keyring(log).dir(epoch, dir).is_some()
    }

    /// A new random key for a new dir in the dir `dir`, wrapped under the
    /// key of `dir`, for an [`Act::Create`] by `author`. `None` when the log
    /// is not encrypted.
    ///
    /// # Errors
    ///
    /// When the log is not here, or this node has no key for `dir`.
    pub fn new_dir_key(
        &mut self,
        log: Hash,
        dir: Id,
        author: PublicKey,
    ) -> Result<Option<Wrapped>, Error> {
        let s = self
            .logs
            .get(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?;
        let Some(epoch) = s.epoch() else {
            return Ok(None);
        };
        let kek = self
            .keyring(log)
            .dir(epoch, dir)
            .ok_or_else(|| Error::unavailable("this node has no key for the dir yet".into()))?;
        let key = self.random.key();
        Ok(Some(crypto::wrap(
            &kek,
            epoch,
            dir,
            For::New(author),
            &key,
            &mut self.random,
        )))
    }

    /// The key of `child` (the key of a dir, or the data key of a file)
    /// wrapped under the key of `dir`, for an [`Act::Link`] of it into
    /// `dir`. `None` when the log is not encrypted.
    ///
    /// # Errors
    ///
    /// When the log is not here, or this node lacks a key.
    pub fn link_key(&mut self, log: Hash, child: Id, dir: Id) -> Result<Option<Wrapped>, Error> {
        let s = self
            .logs
            .get(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?;
        let Some(epoch) = s.epoch() else {
            return Ok(None);
        };
        let ring = self.keyring(log);
        let s = &self.logs[&log];
        let kek = ring
            .dir(epoch, dir)
            .ok_or_else(|| Error::unavailable("this node has no key for the dir yet".into()))?;
        let key = s
            .key_of(&ring, child, epoch)
            .ok_or_else(|| Error::unavailable(format!("this node has no key for {child} yet")))?;
        Ok(Some(crypto::wrap(
            &kek,
            epoch,
            dir,
            For::Node(child),
            &key,
            &mut self.random,
        )))
    }

    /// The bytes of `version` of `file`, if this node can open them and all
    /// of the content is here.
    pub fn open(
        &self,
        log: Hash,
        file: Id,
        version: &Version,
        contents: &dyn Contents,
    ) -> Option<Vec<u8>> {
        self.reader(log, file, version)?.join(contents)
    }

    /// Prepares a read of one file version with the keys this node holds.
    pub fn reader(&self, log: Hash, file: Id, version: &Version) -> Option<content::Reader> {
        let content = version.content;
        if version.key.is_none() {
            return Some(content::Reader::plain(content));
        }
        let ring = self.keyring(log);
        let log = self.logs.get(&log)?;
        content::Reader::sealed(content, log.data_keys(&ring, file, version))
    }

    /// Keeps the keys of a log in order, with the keys this node holds:
    /// starts a new epoch when access was taken back (or there is none),
    /// and sends readers the keys they do not have yet.
    fn upkeep(&mut self, log: Hash, step: &mut Step) {
        self.upkeep_at(log, 0, step);
    }

    /// [`upkeep`](Self::upkeep), when the time now is `now` (or the newest
    /// time in the log, if later). Then settles what moves between logs
    /// left (see [`moves`](crate::sync)).
    fn upkeep_at(&mut self, log: Hash, now: u64, step: &mut Step) {
        self.keep_keys(log, now, step);
        self.settle(now, step);
    }

    fn keep_keys(&mut self, log: Hash, now: u64, step: &mut Step) {
        let Some(s) = self.logs.get(&log) else {
            return;
        };
        let time = s.latest_time().max(now);
        // Show that this node is a node of its identity, in a log that
        // names the identity and does not show it yet.
        if let Some((did, ops, cert)) = self.identity.clone()
            && s.identities().contains(&did)
            && !s.is_node_of(self.me(), did)
        {
            self.vouch(did, self.me(), &ops, &cert, time, step);
        }
        // Show this node's newest recipient key for each key it signs with,
        // so keys for them are sealed to it.
        if self.recipients.last().is_some() {
            for key in self.mine() {
                let Some(public) = self.recipient_for(&key) else {
                    continue;
                };
                let s = &self.logs[&log];
                if s.recipient_of(key.public()).map(|(k, _)| k) == Some(public) {
                    continue;
                }
                let act = Act::Recipient {
                    key: Bytes(public.to_vec()),
                };
                if let Ok(more) = self.write_inner(log, &key, time, vec![act]) {
                    step.out.extend(more.out);
                    step.events.extend(more.events);
                }
            }
        }
        if !self.logs.contains_key(&log) {
            return;
        }
        self.wrap_again(log, time, step);
        let ring = self.keyring(log);
        let s = &self.logs[&log];
        let whole = Resource::Node(s.top());
        let mine = self.mine();
        if s.needs_new_epoch_with(time, &ring)
            && let Some(author) = mine.iter().find(|k| {
                s.may(
                    Principal::Key(k.public()),
                    Permission::DataCheckpoint,
                    &whole,
                )
            })
        {
            let ring = self.keyring(log);
            let s = &self.logs[&log];
            let epoch = Hash(self.random.key());
            let root = self.random.key();
            let top = s.top();
            // A new key for each dir, wrapped under the new key of its
            // parent, each parent first; dirs in the trash with no parent
            // under the top dir.
            let mut keys: BTreeMap<Id, Key> = BTreeMap::from([(top, root)]);
            let mut rewrap = Vec::new();
            let trash = s.trash();
            let mut todo: Vec<(Id, Id)> = s
                .dirs()
                .into_iter()
                .chain(trash.iter().filter(|(f, _)| f.is_dir()).map(|(f, _)| f.id))
                .filter_map(|d| Some((d, s.key_dirs(d).first().copied()?)))
                .collect();
            while !todo.is_empty() {
                let before = todo.len();
                let mut later = Vec::new();
                for (dir, parent) in todo {
                    let Some(kek) = keys.get(&parent).copied() else {
                        later.push((dir, parent));
                        continue;
                    };
                    let key = self.random.key();
                    rewrap.push((
                        dir,
                        crypto::wrap(&kek, epoch, parent, For::Node(dir), &key, &mut self.random),
                    ));
                    keys.insert(dir, key);
                }
                if later.len() == before {
                    break;
                }
                todo = later;
            }
            // The data key of each file, under its parent.
            let files = s
                .files()
                .into_iter()
                .chain(trash.into_iter().map(|(f, _)| f))
                .filter(|f| !f.is_dir());
            for f in files {
                let Some(v) = f.versions.iter().max_by_key(|v| (v.time, v.id)) else {
                    continue;
                };
                if v.key.is_none() {
                    continue;
                }
                let Some(dk) = s.data_keys(&ring, f.id, v).into_iter().next() else {
                    continue;
                };
                let dirs: Vec<Id> = s
                    .key_dirs(f.id)
                    .into_iter()
                    .filter(|d| keys.contains_key(d))
                    .collect();
                for dir in dirs {
                    let w = crypto::wrap(
                        &keys[&dir],
                        epoch,
                        dir,
                        For::Node(f.id),
                        &dk,
                        &mut self.random,
                    );
                    rewrap.push((f.id, w));
                }
            }
            if let Some(sealed) =
                self.seal_for(log, author.public(), vec![KeyRef::Dir(epoch, top)], &root)
            {
                let act = Act::Keys {
                    epoch: Some(epoch),
                    sealed: vec![sealed],
                    rewrap,
                };
                let author = author.clone();
                if let Ok(more) = self.write_inner(log, &author, time, vec![act]) {
                    step.out.extend(more.out);
                    step.events.extend(more.events);
                }
            }
        }
        // Send the keys that readers lack, with each key this node holds
        // that may give them.
        let gaps = self.logs[&log].key_gaps();
        if gaps.is_empty() {
            return;
        }
        let ring = self.keyring(log);
        // Keys sealed to this node's own keys give it nothing new. A shared
        // key is not only this node's: other nodes that hold it need them.
        let own: BTreeSet<PublicKey> = std::iter::once(self.key.public())
            .chain(self.keys.iter().map(SecretKey::public))
            .collect();
        for author in &mine {
            let s = &self.logs[&log];
            let who = Principal::Key(author.public());
            // Who may give the access may give the key; a reader may give it
            // to a device that may read it too (a gap means it may).
            let may = |r: &KeyRef| {
                let on = match r {
                    KeyRef::Dir(_, dir) if *dir == s.top() => {
                        if s.may(who, Permission::DataCheckpoint, &whole) {
                            return true;
                        }
                        Resource::Node(*dir)
                    }
                    KeyRef::Dir(_, dir) => Resource::Node(*dir),
                    KeyRef::File(id, _) => Resource::Node(*id),
                };
                s.may(who, Permission::AccessGive, &on) || s.may(who, Permission::FilesRead, &on)
            };
            let mut by_device: BTreeMap<PublicKey, (Vec<KeyRef>, Vec<u8>)> = BTreeMap::new();
            // The data key of a file is unwrapped from its newest version.
            let get = |r: &KeyRef| match r {
                KeyRef::File(id, epoch) => s.data_key_in(&ring, *id, *epoch),
                other @ KeyRef::Dir(..) => ring.get(other),
            };
            for (to, r) in &gaps {
                if own.contains(to) {
                    continue;
                }
                if let Some(key) = get(r)
                    && may(r)
                {
                    let entry = by_device.entry(*to).or_default();
                    entry.0.push(r.clone());
                    entry.1.extend_from_slice(&key);
                }
            }
            if by_device.is_empty() {
                continue;
            }
            let mut sealed = Vec::new();
            for (to, (refs, keys)) in by_device {
                if let Some(x) = self.seal_for(log, to, refs, &keys) {
                    sealed.push(x);
                }
            }
            let act = Act::Keys {
                epoch: None,
                sealed,
                rewrap: Vec::new(),
            };
            if let Ok(more) = self.write_inner(log, author, time, vec![act]) {
                step.out.extend(more.out);
                step.events.extend(more.events);
            }
            break;
        }
    }

    /// Wraps keys again in the newest epoch under the dirs they are in now,
    /// where they are not (see [`Log::wrap_gaps_with`]), with the keys this node
    /// holds, as a key that may change the file or dir.
    fn wrap_again(&mut self, log: Hash, time: u64, step: &mut Step) {
        let s = &self.logs[&log];
        let Some(epoch) = s.epoch() else {
            return;
        };
        let ring = self.keyring(log);
        let s = &self.logs[&log];
        let gaps = s.wrap_gaps_with(&ring);
        if gaps.is_empty() {
            return;
        }
        let mine = self.mine();
        for author in &mine {
            let s = &self.logs[&log];
            let who = Principal::Key(author.public());
            let mut rewrap = Vec::new();
            for (id, dir) in &gaps {
                if !s.may(who, Permission::FilesChange, &Resource::Node(*id)) {
                    continue;
                }
                let Some(kek) = ring.dir(epoch, *dir) else {
                    continue;
                };
                // A file: the data key of each newest version that is not
                // under the dir yet.
                if let Some(file) = s.file(*id).filter(|f| !f.is_dir()) {
                    let there = s.keyed_under(&ring, *id, *dir);
                    let mut done = BTreeSet::new();
                    for v in &file.versions {
                        let Some(commit) = v.key.as_ref().map(|w| w.commit) else {
                            continue;
                        };
                        if there.contains(&commit) || !done.insert(commit) {
                            continue;
                        }
                        let Some(key) = s
                            .data_keys(&ring, *id, v)
                            .into_iter()
                            .find(|k| crypto::commit(k) == commit)
                        else {
                            continue;
                        };
                        rewrap.push((
                            *id,
                            crypto::wrap(&kek, epoch, *dir, For::Node(*id), &key, &mut self.random),
                        ));
                    }
                    continue;
                }
                let Some(key) = s.key_moved(&ring, *id, epoch) else {
                    continue;
                };
                rewrap.push((
                    *id,
                    crypto::wrap(&kek, epoch, *dir, For::Node(*id), &key, &mut self.random),
                ));
            }
            if rewrap.is_empty() {
                continue;
            }
            let act = Act::Keys {
                epoch: None,
                sealed: Vec::new(),
                rewrap,
            };
            if let Ok(more) = self.write_inner(log, author, time, vec![act]) {
                step.out.extend(more.out);
                step.events.extend(more.events);
            }
            break;
        }
    }

    pub fn log(&self, id: Hash) -> Option<&Log> {
        self.logs.get(&id)
    }

    pub fn logs(&self) -> impl Iterator<Item = &Log> {
        self.logs.values()
    }

    /// Does what was left to do when the node stopped, after its logs
    /// are back in place: what moves between logs left. It is worked out
    /// from the logs, so nothing else needs to be kept. `time` is now.
    pub fn resume(&mut self, time: u64) -> Step {
        let mut step = Step::default();
        self.settle(time, &mut step);
        step
    }

    /// Puts a log that was kept on disk back in place.
    pub fn insert(&mut self, log: Log) {
        self.wanted.remove(&log.id());
        self.logs.insert(log.id(), log);
    }

    /// How many entries this node has asked peers for by hash and waits
    /// for, in all logs.
    #[cfg(test)]
    pub(crate) fn asked_entries(&self) -> usize {
        self.asked_entries.values().map(BTreeSet::len).sum()
    }

    fn may_keep(log: &Log, peer: PublicKey) -> bool {
        log.keeps(Principal::Key(peer))
    }

    /// Makes a log owned by this node's key. `time` is now, in
    /// milliseconds since 1970.
    pub fn create(&mut self, time: u64) -> (Hash, Step) {
        self.nonce += 1;
        let (log, _) = Log::create(Principal::Key(self.me()), &self.key, time, self.nonce);
        let id = log.id();
        self.logs.insert(id, log);
        let mut step = Step::default();
        step.events.push(Event::Changed(id));
        self.upkeep(id, &mut step);
        (id, step)
    }

    /// Makes a log owned by `owner`, which also signs its first entry: for
    /// example the signing key of an identity that this node holds.
    pub fn create_as(&mut self, owner: &SecretKey, time: u64) -> (Hash, Step) {
        self.nonce += 1;
        self.add_key(owner.clone());
        let (log, _) = Log::create(Principal::Key(owner.public()), owner, time, self.nonce);
        let id = log.id();
        self.logs.insert(id, log);
        let mut step = Step::default();
        step.events.push(Event::Changed(id));
        self.upkeep(id, &mut step);
        (id, step)
    }

    /// Makes a log owned by `owner`, such as an identity: this node signs
    /// its first entry. A node acts for the owner only as the log shows
    /// (for an identity, with a `Vouch`).
    pub fn create_owned(&mut self, owner: Principal, time: u64) -> (Hash, Step) {
        self.nonce += 1;
        let (log, _) = Log::create(owner, &self.key, time, self.nonce);
        let id = log.id();
        self.logs.insert(id, log);
        let mut step = Step::default();
        step.events.push(Event::Changed(id));
        (id, step)
    }

    /// Makes this node a node of an identity: `ops` is its DID log, and
    /// `cert` the certificate of this node. Connected peers are told.
    ///
    /// # Errors
    ///
    /// When the certificate is not for this node, or not signed by the
    /// signing key of the DID log.
    pub fn set_identity(&mut self, ops: Vec<Bytes>, cert: Bytes) -> Result<Step, Error> {
        // The node's own log is the one it is given: it may be newer than
        // what peers showed.
        let (did, _) = Self::check_cert(self.me(), &cert, |_| {
            ops.iter()
                .map(|o| fileos_id::Op::from_bytes(&o.0))
                .collect()
        })?;
        let mut step = Step::default();
        if self
            .identity
            .as_ref()
            .is_some_and(|(d, o, c)| *d == did && *o == ops && *c == cert)
        {
            return Ok(step);
        }
        if self.identity.as_ref().is_some_and(|(d, _, _)| *d != did) {
            self.addresses.clear();
        }
        self.identity = Some((did, ops.clone(), cert.clone()));
        // Show it in the logs here that name the identity, such as a
        // log the identity owns.
        let time = self.last_time();
        self.vouch(did, self.me(), &ops, &cert, time, &mut step);
        for peer in &self.peers {
            step.out.push((
                *peer,
                Msg::Iam {
                    ops: ops.clone(),
                    cert: cert.clone(),
                },
            ));
        }
        Ok(step)
    }

    /// The identity that a connected peer showed it is a node of.
    pub fn peer_identity(&self, peer: PublicKey) -> Option<Hash> {
        self.proofs.get(&peer).map(|(did, _, _)| *did)
    }

    /// The identity this node is a node of, once it showed it.
    pub fn identity(&self) -> Option<Hash> {
        self.identity.as_ref().map(|(did, _, _)| *did)
    }

    /// The DID operations that connected peers showed for the identity
    /// `did`. They check themselves, so a node may use them to learn of a
    /// change to its identity before its identity log shows it.
    /// They are in the order they were seen.
    pub fn peer_ops(&self, did: Hash) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = Vec::new();
        for (d, ops, _) in self.proof_order.iter().filter_map(|p| self.proofs.get(p)) {
            if *d == did {
                for op in ops {
                    if !out.contains(op) {
                        out.push(op.clone());
                    }
                }
            }
        }
        out
    }

    /// Checks that `cert` says `node` is a node of the identity whose log
    /// is `ops`, and that the node was not revoked. Gives the identity.
    ///
    /// The log is read with the operations this node knows from elsewhere
    /// first: its own identity's, then the ones other peers showed. So a
    /// node cannot show an old part of the log (from before a new signing
    /// key) to make an old certificate good again.
    fn check_proof(&self, node: PublicKey, ops: &[Bytes], cert: &Bytes) -> Result<Hash, Error> {
        let (did, line) = Self::check_cert(node, cert, |did| Ok(self.known_ops(did, ops)))?;
        if self.is_revoked(did, node, &line) {
            return Err(Error::denied("the node was revoked".into()));
        }
        Ok(did)
    }

    /// Checks that `cert` is signed by the signing key that the log, which
    /// `ops` gives, has now, and that it is for `node`.
    fn check_cert(
        node: PublicKey,
        cert: &Bytes,
        ops: impl FnOnce(Hash) -> Result<Vec<fileos_id::Op>, Error>,
    ) -> Result<(Hash, Vec<fileos_id::LineStep>), Error> {
        let cert = fileos_id::NodeCert::from_bytes(&cert.0)?;
        let did = fileos_id::did_hash(&cert.did)?;
        let line = fileos_id::line(&cert.did, &ops(did)?)?;
        let signing = line
            .last()
            .and_then(|s| s.state.as_ref())
            .and_then(fileos_id::State::signing_key)
            .ok_or_else(|| Error::invalid("the identity has no signing key".into()))?;
        if cert.node != node || !cert.verify(signing) {
            return Err(Error::denied(
                "the certificate is not good for this node".into(),
            ));
        }
        Ok((did, line))
    }

    /// The DID operations this node knows for `did`, in the order it saw
    /// them: its own identity's, the ones peers showed, then `more`.
    fn known_ops(&self, did: Hash, more: &[Bytes]) -> Vec<fileos_id::Op> {
        let own = self
            .identity
            .iter()
            .filter(|(d, _, _)| *d == did)
            .flat_map(|(_, ops, _)| ops.iter());
        let peers = self
            .proof_order
            .iter()
            .filter_map(|p| self.proofs.get(p))
            .filter(|(d, _, _)| *d == did)
            .flat_map(|(_, ops, _)| ops.iter());
        let mut out: Vec<fileos_id::Op> = Vec::new();
        for bytes in own.chain(peers).chain(more) {
            if let Ok(op) = fileos_id::Op::from_bytes(&bytes.0)
                && !out.contains(&op)
            {
                out.push(op);
            }
        }
        out
    }

    /// Says if a revocation that this node knows takes `node` out of the
    /// identity `did`. A revocation counts when a signing key that the
    /// identity had on its line signed it.
    fn is_revoked(&self, did: Hash, node: PublicKey, line: &[fileos_id::LineStep]) -> bool {
        let keys: Vec<PublicKey> = line
            .iter()
            .filter_map(|s| s.state.as_ref()?.signing_key())
            .collect();
        self.revocations
            .iter()
            .filter(|(d, n, _)| *d == did && *n == node)
            .filter_map(|(_, _, bytes)| fileos_id::NodeRevocation::from_bytes(&bytes.0).ok())
            .any(|r| keys.iter().any(|k| r.verify(*k)))
    }

    /// Forgets what revoked peers showed about their identity.
    fn drop_revoked_proofs(&mut self) {
        let revoked: Vec<PublicKey> = self
            .proofs
            .iter()
            .filter(|(node, (did, _, cert))| {
                let Ok(cert) = fileos_id::NodeCert::from_bytes(&cert.0) else {
                    return true;
                };
                fileos_id::line(&cert.did, &self.known_ops(*did, &[]))
                    .is_ok_and(|line| self.is_revoked(*did, **node, &line))
            })
            .map(|(node, _)| *node)
            .collect();
        for node in revoked {
            self.proofs.remove(&node);
            self.proof_order.retain(|p| *p != node);
        }
    }

    /// Tells the node the time now, in milliseconds since 1970, for the ends
    /// of address records. The host calls it from time to time.
    pub fn set_time(&mut self, now: u64) {
        self.time = self.time.max(now);
        let now = self.time;
        self.addresses.retain(|_, k| k.record.expires > now);
    }

    /// Takes the newest address record of this node (signed by its key),
    /// and sends it to the connected nodes of its identity. Does nothing
    /// when this node is not a node of an identity.
    ///
    /// # Errors
    ///
    /// When the record is not of this node.
    pub fn set_addresses(&mut self, record: Bytes, now: u64) -> Result<Step, Error> {
        self.set_time(now);
        let mut step = Step::default();
        let parsed = fileos_id::address::AddressRecord::from_bytes(&record.0)?;
        if parsed.node != self.me() {
            return Err(Error::invalid("an address record of another node".into()));
        }
        let Some((_, _, cert)) = self.identity.clone() else {
            return Ok(step);
        };
        self.take_addresses(None, vec![(cert, record)], &mut step);
        Ok(step)
    }

    /// The address records this node knows for the nodes of its identity,
    /// its own too, that have not ended: (the node, its addresses, when the
    /// record ends).
    pub fn addresses(&self) -> Vec<(PublicKey, Vec<String>, u64)> {
        self.addresses
            .values()
            .filter(|k| k.record.expires > self.time)
            .map(|k| (k.record.node, k.record.addrs.clone(), k.record.expires))
            .collect()
    }

    /// The connected peers that showed they are nodes of this node's
    /// identity.
    fn identity_peers(&self) -> Vec<PublicKey> {
        let Some((did, _, _)) = &self.identity else {
            return Vec::new();
        };
        self.proofs
            .iter()
            .filter(|(peer, (d, _, _))| d == did && self.peers.contains(peer))
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// The address records to send: all that have not ended.
    fn address_list(&self) -> Vec<(Bytes, Bytes)> {
        self.addresses
            .values()
            .filter(|k| k.record.expires > self.time)
            .map(|k| (k.cert.clone(), k.bytes.clone()))
            .collect()
    }

    /// Keeps the address records that are good and newer than the ones
    /// here, and sends them on to the other connected nodes of the
    /// identity. A record is good when it is signed by its node, has not
    /// ended, comes with a certificate of that node by the signing key of
    /// this node's identity, and the node is not revoked.
    fn take_addresses(
        &mut self,
        from: Option<PublicKey>,
        records: Vec<(Bytes, Bytes)>,
        step: &mut Step,
    ) {
        let Some(did) = self.identity() else {
            return;
        };
        let now = self.time;
        let mut new = Vec::new();
        for (cert, bytes) in records.into_iter().take(MAX_ADDRESS_RECORDS) {
            let Ok(record) = fileos_id::address::AddressRecord::from_bytes(&bytes.0) else {
                continue;
            };
            if record.check(now).is_err()
                || self.check_proof(record.node, &[], &cert).ok() != Some(did)
                || self
                    .addresses
                    .get(&record.node)
                    .is_some_and(|k| k.record.seq >= record.seq)
            {
                continue;
            }
            if !self.addresses.contains_key(&record.node)
                && self.addresses.len() >= MAX_ADDRESS_RECORDS
            {
                self.addresses.retain(|_, k| k.record.expires > now);
                if self.addresses.len() >= MAX_ADDRESS_RECORDS {
                    continue;
                }
            }
            if record.node != self.me() && !self.peers.contains(&record.node) {
                step.events.push(Event::Addresses {
                    node: record.node,
                    addrs: record.addrs.clone(),
                });
            }
            new.push((cert.clone(), bytes.clone()));
            self.addresses.insert(
                record.node,
                Known {
                    cert,
                    bytes,
                    record,
                },
            );
        }
        if new.is_empty() {
            return;
        }
        for peer in self.identity_peers() {
            if Some(peer) == from {
                continue;
            }
            step.out.push((peer, Msg::Addresses(new.clone())));
        }
    }

    /// Takes node revocations: from the identity log of this node, or
    /// from a peer. Writes an `Unvouch` into each log here that still
    /// counts the node as a node of its identity, and tells connected peers.
    pub fn add_revocations(&mut self, revocations: Vec<Bytes>) -> Step {
        let mut step = Step::default();
        let mut new = Vec::new();
        for bytes in revocations {
            let Ok(r) = fileos_id::NodeRevocation::from_bytes(&bytes.0) else {
                continue;
            };
            let Ok(did) = fileos_id::did_hash(&r.did) else {
                continue;
            };
            if !self.revocations.iter().any(|(_, _, b)| *b == bytes) {
                self.revocations.push((did, r.node, bytes.clone()));
                new.push(bytes);
            }
        }
        if !new.is_empty() {
            for peer in &self.peers {
                step.out.push((*peer, Msg::Revoked(new.clone())));
            }
            self.unvouch_all(&mut step);
            self.drop_revoked_proofs();
            // Records of nodes that are no longer good go, but only by a
            // revocation that a signing key of the identity signed.
            let gone: Vec<PublicKey> = self
                .addresses
                .iter()
                .filter(|(node, k)| self.check_proof(**node, &[], &k.cert).is_err())
                .map(|(node, _)| *node)
                .collect();
            for node in gone {
                self.addresses.remove(&node);
            }
        }
        step
    }

    /// Writes the `Unvouch`es that the logs here still lack.
    fn unvouch_all(&mut self, step: &mut Step) {
        let time = self.last_time();
        let todo: Vec<(Hash, PublicKey, Bytes)> = self
            .revocations
            .iter()
            .flat_map(|(did, node, bytes)| {
                self.logs
                    .values()
                    .filter(|s| s.is_node_of(*node, *did))
                    .filter(|s| !self.tried.contains(&(s.id(), *node, Hash::of(&bytes.0))))
                    .map(|s| (s.id(), *node, bytes.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (log, node, bytes) in todo {
            if !self.tried.insert((log, node, Hash::of(&bytes.0))) {
                continue;
            }
            let act = Act::Unvouch { revocation: bytes };
            if let Ok((_, more)) = self.write(log, time, vec![act]) {
                step.out.extend(more.out);
                step.events.extend(more.events);
            }
        }
    }

    /// Writes a `Vouch` for `node` into each log here that names `did` and
    /// does not show yet that `node` is its node.
    fn vouch(
        &mut self,
        did: Hash,
        node: PublicKey,
        ops: &[Bytes],
        cert: &Bytes,
        time: u64,
        step: &mut Step,
    ) {
        if self
            .revocations
            .iter()
            .any(|(d, n, _)| *d == did && *n == node)
        {
            return;
        }
        let logs: Vec<Hash> = self
            .logs
            .values()
            .filter(|s| s.identities().contains(&did) && !s.is_node_of(node, did))
            .map(Log::id)
            .collect();
        for log in logs {
            if !self.tried.insert((log, node, Hash::of(&cert.0))) {
                continue;
            }
            let act = Act::Vouch {
                ops: ops.to_vec(),
                cert: cert.clone(),
            };
            if let Ok((_, more)) = self.write(log, time, vec![act]) {
                step.out.extend(more.out);
                step.events.extend(more.events);
            }
        }
    }

    pub(crate) fn last_time(&self) -> u64 {
        self.time
    }

    /// Writes the vouches for connected peers that a log now names, for
    /// example after a grant to their identity.
    fn vouch_peers(&mut self, step: &mut Step) {
        let proofs: Vec<(PublicKey, Proof)> =
            self.proofs.iter().map(|(k, p)| (*k, p.clone())).collect();
        let time = self.last_time();
        for (peer, (did, ops, cert)) in proofs {
            let before = step.out.len();
            self.vouch(did, peer, &ops, &cert, time, step);
            if step.out.len() > before {
                step.out.push((peer, self.have_for(peer)));
            }
        }
    }

    /// The nodes this node is connected to.
    pub fn peers(&self) -> impl Iterator<Item = &PublicKey> {
        self.peers.iter()
    }

    /// The logs this node follows and does not have yet.
    pub fn wanted(&self) -> impl Iterator<Item = &Hash> {
        self.wanted.iter()
    }

    /// Starts to get a log from peers.
    pub fn follow(&mut self, id: Hash) -> Step {
        let mut step = Step::default();
        // Asked again when it was asked before: a peer that did not send it
        // then may send it now, for example after a grant or a vouch.
        if !self.logs.contains_key(&id) {
            self.wanted.insert(id);
            for peer in &self.peers {
                step.out.push((*peer, Msg::Want(id)));
            }
        }
        step
    }

    /// Writes acts, signed with this node's key. Gives back the new entry.
    ///
    /// # Errors
    ///
    /// When the log is not here, or the key may not do these acts.
    pub fn write(&mut self, log: Hash, time: u64, acts: Vec<Act>) -> Result<(Entry, Step), Error> {
        let key = self.key.clone();
        self.write_as(log, &key, time, acts)
    }

    /// Writes acts signed by `author`: this node or one of its apps. Gives
    /// back the new entry.
    ///
    /// # Errors
    ///
    /// When the log is not here, or `author` may not do these acts.
    pub fn write_as(
        &mut self,
        log: Hash,
        author: &SecretKey,
        time: u64,
        acts: Vec<Act>,
    ) -> Result<(Entry, Step), Error> {
        let (entry, mut step) = self.write_entry(log, author, time, acts)?;
        self.upkeep(log, &mut step);
        Ok((entry, step))
    }

    fn write_inner(
        &mut self,
        log: Hash,
        author: &SecretKey,
        time: u64,
        acts: Vec<Act>,
    ) -> Result<Step, Error> {
        self.write_entry(log, author, time, acts)
            .map(|(_, step)| step)
    }

    fn write_entry(
        &mut self,
        log: Hash,
        author: &SecretKey,
        time: u64,
        acts: Vec<Act>,
    ) -> Result<(Entry, Step), Error> {
        let s = self
            .logs
            .get_mut(&log)
            .ok_or_else(|| Error::invalid(format!("log {log} is not here")))?;
        self.time = self.time.max(time);
        let mut new = Vec::new();
        // This node shows first that it is a node of its identity, when the
        // log names that identity.
        if author.public() == self.key.public()
            && let Some((did, ops, cert)) = &self.identity
            && s.identities().contains(did)
            && !s.is_node_of(author.public(), *did)
            && self.tried.insert((log, author.public(), Hash::of(&cert.0)))
        {
            new.push(s.write(
                author,
                time,
                vec![Act::Vouch {
                    ops: ops.clone(),
                    cert: cert.clone(),
                }],
            )?);
        }
        let entry = s.write(author, time, acts)?;
        new.push(entry.clone());
        let mut step = Step::default();
        step.events.push(Event::Changed(log));
        self.send_on(log, &new, None, &mut step);
        if !self.proofs.is_empty() && new.iter().any(|e| e.header.author == self.key.public()) {
            self.vouch_peers(&mut step);
        }
        Ok((entry, step))
    }

    /// Makes a checkpoint of a log, signed with this node's key. When to
    /// make one is the caller's policy (for example once a day, on a node of
    /// the owner).
    ///
    /// # Errors
    ///
    /// When the log is not here, or the key may not make checkpoints.
    pub fn checkpoint(
        &mut self,
        log: Hash,
        time: u64,
        retention: Retention,
    ) -> Result<Step, Error> {
        // Keys first: a new epoch that is due goes in before the checkpoint,
        // so the checkpoint can drop the keys of the old one.
        let mut step = Step::default();
        self.upkeep_at(log, time, &mut step);
        let s = self
            .logs
            .get_mut(&log)
            .ok_or_else(|| Error::invalid(format!("log {log} is not here")))?;
        let entry = s.checkpoint(&self.key, time, retention)?;
        step.events.push(Event::Changed(log));
        self.send_on(log, &[entry], None, &mut step);
        self.again(log, Vec::new(), &mut step);
        Ok(step)
    }

    /// Drops the entries of a log before its newest checkpoint that every
    /// entry here is ordered with. A log does this by itself when such a
    /// checkpoint comes in, so this is for logs saved before that. Gives
    /// back false when there is nothing to drop.
    pub fn compact(&mut self, log: Hash) -> (bool, Step) {
        let mut step = Step::default();
        let Some(s) = self.logs.get_mut(&log) else {
            return (false, step);
        };
        let stale = s.take_stale(self.key.public());
        let done = s.compact();
        // The keyring is kept by heads, which a compaction does not change:
        // keys that it drops must not stay in it.
        self.rings.borrow_mut().remove(&log);
        self.again(log, stale, &mut step);
        (done, step)
    }

    /// Writes again, on top, this node's acts that were made at the same
    /// time as a checkpoint.
    fn again(&mut self, log: Hash, mut stale: Vec<(u64, Vec<Act>)>, step: &mut Step) {
        let me = self.key.public();
        if let Some(s) = self.logs.get_mut(&log) {
            stale.extend(s.take_stale(me));
        }
        let mut written = 0;
        let key = self.key.clone();
        for (time, acts) in stale {
            if let Ok(more) = self.write_inner(log, &key, time, acts) {
                written += 1;
                step.out.extend(more.out);
            }
        }
        if written > 0 {
            step.events.push(Event::Again {
                log,
                entries: written,
            });
        }
        self.upkeep(log, step);
    }

    /// Sends new entries to every connected peer that may keep the log.
    fn send_on(&self, log: Hash, entries: &[Entry], except: Option<PublicKey>, step: &mut Step) {
        let Some(s) = self.logs.get(&log) else {
            return;
        };
        for peer in &self.peers {
            if Some(*peer) != except && Self::may_keep(s, *peer) {
                step.out.push((
                    *peer,
                    Msg::Entries {
                        log,
                        entries: entries.to_vec(),
                    },
                ));
            }
        }
    }

    fn have_for(&self, peer: PublicKey) -> Msg {
        Msg::Have(
            self.logs
                .values()
                .filter(|s| Self::may_keep(s, peer))
                .map(|s| (s.id(), s.lengths()))
                .collect(),
        )
    }

    pub fn connected(&mut self, peer: PublicKey) -> Step {
        let mut step = Step::default();
        self.peers.insert(peer);
        self.announce_identity(peer, &mut step);
        step.out.push((peer, self.have_for(peer)));
        for id in &self.wanted {
            step.out.push((peer, Msg::Want(*id)));
        }
        step
    }

    fn announce_identity(&self, peer: PublicKey, step: &mut Step) {
        if let Some((_, ops, cert)) = &self.identity {
            step.out.push((
                peer,
                Msg::Iam {
                    ops: ops.clone(),
                    cert: cert.clone(),
                },
            ));
        }
        if !self.revocations.is_empty() {
            let all = self.revocations.iter().map(|(_, _, b)| b.clone()).collect();
            step.out.push((peer, Msg::Revoked(all)));
        }
    }

    pub fn disconnected(&mut self, peer: PublicKey) {
        self.peers.remove(&peer);
        self.proofs.remove(&peer);
        self.proof_order.retain(|p| *p != peer);
        self.sources.remove(&peer);
        self.asked.retain(|_, request| request.from != peer);
        self.asked_entries.retain(|(_, p), _| *p != peer);
    }

    /// Releases a request after the transport reports a failure.
    pub fn content_failed(&mut self, to: PublicKey, hash: Hash) {
        if self
            .asked
            .get(&hash)
            .is_some_and(|request| request.from == to)
        {
            self.asked.remove(&hash);
        }
    }

    /// Gives a new set of offers and requests for peers after a queue fills.
    pub fn announce(&self) -> Step {
        let mut step = Step::default();
        for &peer in &self.peers {
            self.announce_identity(peer, &mut step);
            step.out.push((peer, self.have_for(peer)));
            step.out
                .extend(self.wanted.iter().map(|&id| (peer, Msg::Want(id))));
        }
        step
    }

    /// Advances the retry clock and asks for content that is still missing.
    pub fn retry_contents(&mut self, contents: &dyn Contents) -> Step {
        self.ticks = self.ticks.wrapping_add(1);
        self.asked.retain(|_, request| {
            request.deadline.wrapping_sub(self.ticks) <= REQUEST_TICKS
                && request.deadline != self.ticks
        });
        let mut step = Step::default();
        let mut sources: Vec<_> = self.sources.iter().collect();
        if sources.is_empty() {
            return step;
        }
        let start = (self.ticks / REQUEST_TICKS) as usize % sources.len();
        sources.rotate_left(start);
        for (&peer, logs) in sources {
            for &id in logs {
                if self.asked.len() >= CONTENT_IN_FLIGHT {
                    return step;
                }
                if let Some(log) = self.logs.get(&id) {
                    ask_contents(&mut self.asked, self.ticks, peer, log, contents, &mut step);
                }
            }
        }
        step
    }

    /// Takes a message from a peer.
    pub fn receive(&mut self, from: PublicKey, msg: Msg, contents: &dyn Contents) -> Step {
        let mut step = Step::default();
        match msg {
            Msg::Have(logs) => {
                let mut ask = Vec::new();
                for (id, lengths) in logs {
                    let Some(s) = self.logs.get(&id) else {
                        continue;
                    };
                    if Self::may_keep(s, from) {
                        if s.needs_base(&lengths)
                            && let Some(snapshot) = s.base()
                        {
                            step.out.push((
                                from,
                                Msg::Snapshot {
                                    log: id,
                                    snapshot: Box::new(snapshot.clone()),
                                },
                            ));
                        }
                        let mut entries = s.missing(&lengths);
                        // And the heads at a number the peer has already. A
                        // log can have two entries with one number, when its
                        // node wrote the acts of a stale entry again on top;
                        // a peer that has the other one would never get this
                        // one by numbers alone. Heads at higher numbers are
                        // in `entries` already.
                        entries.extend(
                            s.heads()
                                .into_iter()
                                .filter_map(|h| s.entry(h))
                                .filter(|e| {
                                    e.header.seq
                                        < lengths.get(&e.header.author).copied().unwrap_or(0)
                                })
                                .take(HEADS_MAX)
                                .cloned(),
                        );
                        if !entries.is_empty() {
                            step.out.push((from, Msg::Entries { log: id, entries }));
                        }
                    }
                    // The peer has entries we do not have: say what we have,
                    // so that it sends them. We take entries from anyone;
                    // they prove themselves. Entries that came and wait
                    // count as had, or two nodes would ask and send the
                    // same entries again and again.
                    let seen = s.lengths_with_waiting();
                    if lengths
                        .iter()
                        .any(|(k, n)| seen.get(k).copied().unwrap_or(0) < *n)
                    {
                        ask.push((id, s.lengths()));
                    }
                    self.ask_contents(from, id, contents, &mut step);
                }
                if !ask.is_empty() {
                    step.out.push((from, Msg::Have(ask)));
                }
            }
            Msg::Want(id) => {
                if let Some(s) = self.logs.get(&id)
                    && Self::may_keep(s, from)
                {
                    if let Some(snapshot) = s.base() {
                        step.out.push((
                            from,
                            Msg::Snapshot {
                                log: id,
                                snapshot: Box::new(snapshot.clone()),
                            },
                        ));
                    }
                    step.out.push((
                        from,
                        Msg::Entries {
                            log: id,
                            entries: s.entries(),
                        },
                    ));
                }
            }
            Msg::Entries { log, entries } => {
                self.take_entries(from, log, entries, contents, &mut step);
            }
            Msg::WantEntries { log, hashes } => {
                if let Some(s) = self.logs.get(&log)
                    && Self::may_keep(s, from)
                {
                    let entries: Vec<Entry> = hashes
                        .iter()
                        .take(WANT_ENTRIES_MAX)
                        .filter_map(|h| s.entry(*h).cloned())
                        .collect();
                    if !entries.is_empty() {
                        step.out.push((from, Msg::Entries { log, entries }));
                    }
                }
            }
            Msg::Iam { ops, cert } => {
                if let Ok(did) = self.check_proof(from, &ops, &cert) {
                    let time = self.last_time();
                    self.vouch(did, from, &ops, &cert, time, &mut step);
                    if !self.proof_order.contains(&from) {
                        self.proof_order.push(from);
                    }
                    self.proofs.insert(from, (did, ops, cert));
                    step.out.push((from, self.have_for(from)));
                    // A node of my identity gets every address record I know.
                    if self.identity.as_ref().is_some_and(|(d, _, _)| *d == did) {
                        let all = self.address_list();
                        if !all.is_empty() {
                            step.out.push((from, Msg::Addresses(all)));
                        }
                    }
                }
            }
            Msg::Addresses(records) => {
                if self.identity_peers().contains(&from) {
                    self.take_addresses(Some(from), records, &mut step);
                }
            }
            Msg::Revoked(revocations) => {
                let more = self.add_revocations(revocations);
                step.out.extend(more.out);
                step.events.extend(more.events);
            }
            Msg::Snapshot { log, snapshot } => {
                self.take_snapshot(from, log, *snapshot, contents, &mut step);
            }
            Msg::WantContent(hash) => {
                let allowed = self.logs.values().any(|s| {
                    Self::may_keep(s, from)
                        && s.contents().iter().any(|c| {
                            c.hash == hash
                                || content::chunks(c, contents).is_some_and(|l| l.contains(&hash))
                        })
                });
                if allowed && let Some(bytes) = contents.get(hash) {
                    step.out.push((from, Msg::Content(Bytes(bytes))));
                }
            }
            Msg::Content(bytes) => {
                let hash = Hash::of(&bytes.0);
                if let Some(request) = self.asked.remove(&hash) {
                    if let Some(list) = request.list {
                        let Some(parts) = content::chunk_list(&list, &bytes.0) else {
                            return step;
                        };
                        for (chunk, _) in parts {
                            if !contents.has(chunk) {
                                request_content(
                                    &mut self.asked,
                                    self.ticks,
                                    request.from,
                                    chunk,
                                    None,
                                    &mut step,
                                );
                            }
                        }
                    }
                    step.events.push(Event::Content {
                        from: request.from,
                        data: bytes.0,
                    });
                }
            }
        }
        step
    }

    fn take_snapshot(
        &mut self,
        from: PublicKey,
        log: Hash,
        snapshot: Snapshot,
        contents: &dyn Contents,
        step: &mut Step,
    ) {
        if snapshot.genesis.hash() != log {
            return;
        }
        let stale = if let Some(s) = self.logs.get_mut(&log) {
            self.rings.borrow_mut().remove(&log);
            match s.adopt(snapshot, self.key.public()) {
                Ok(stale) => stale,
                Err(_) => return,
            }
        } else {
            if !self.wanted.contains(&log) {
                return;
            }
            let Ok(s) = Log::from_snapshot(snapshot) else {
                return;
            };
            self.wanted.remove(&log);
            self.logs.insert(log, s);
            Vec::new()
        };
        step.events.push(Event::Changed(log));
        self.ask_contents(from, log, contents, step);
        self.again(log, stale, step);
    }

    /// Remembers a source and asks it for missing content.
    fn ask_contents(
        &mut self,
        from: PublicKey,
        log: Hash,
        contents: &dyn Contents,
        step: &mut Step,
    ) {
        if let Some(s) = self.logs.get(&log) {
            if self.peers.contains(&from) {
                self.sources.entry(from).or_default().insert(log);
            }
            ask_contents(&mut self.asked, self.ticks, from, s, contents, step);
        }
    }

    /// Fills slots freed by replies after the caller has stored their bytes.
    pub fn content_saved(&mut self, peer: PublicKey, contents: &dyn Contents) -> Step {
        let mut step = Step::default();
        self.fill_from(peer, contents, &mut step);
        step
    }

    fn fill_from(&mut self, from: PublicKey, contents: &dyn Contents, step: &mut Step) {
        if let Some(logs) = self.sources.get(&from) {
            for id in logs {
                if self.asked.len() >= CONTENT_IN_FLIGHT {
                    break;
                }
                if let Some(log) = self.logs.get(id) {
                    ask_contents(&mut self.asked, self.ticks, from, log, contents, step);
                }
            }
        }
    }

    fn take_entries(
        &mut self,
        from: PublicKey,
        log: Hash,
        mut entries: Vec<Entry>,
        contents: &dyn Contents,
        step: &mut Step,
    ) {
        if !self.logs.contains_key(&log) {
            if !self.wanted.contains(&log) {
                return;
            }
            let Some(pos) = entries.iter().position(|e| e.hash() == log) else {
                // Only new entries came, maybe because we were just given
                // access: ask for the whole log.
                step.out.push((from, Msg::Want(log)));
                return;
            };
            let genesis = entries.remove(pos);
            let Ok(s) = Log::from_genesis(&genesis) else {
                return;
            };
            self.wanted.remove(&log);
            self.logs.insert(log, s);
            step.events.push(Event::Changed(log));
            // Ask for anything that came before we followed.
            step.out.push((from, self.have_for(from)));
        }
        let s = self.logs.get_mut(&log).expect("the log is here");
        // The entries that can come in, by hash: these, and those that
        // waited for them. A checkpoint among them compacts the log at once,
        // and then it and its past are no longer in it.
        let mut given: BTreeMap<Hash, Entry> = entries
            .iter()
            .chain(s.waiting_entries())
            .map(|e| (e.hash(), e.clone()))
            .collect();
        let (added, _) = s.insert_batch(entries);
        // Entries that wait for entries that numbers do not bring (from a
        // log with two entries with one number): ask the peer for them by
        // hash, once each. Anyone can send an entry that waits for ever, so
        // this asks for little and never for the whole log.
        let lacking: BTreeSet<Hash> = s.lacking().into_iter().take(WANT_ENTRIES_MAX).collect();
        let asked = self.asked_entries.entry((log, from)).or_default();
        asked.retain(|h| lacking.contains(h));
        let hashes: Vec<Hash> = lacking.difference(asked).copied().collect();
        asked.extend(hashes.iter().copied());
        if asked.is_empty() {
            self.asked_entries.remove(&(log, from));
        }
        if !hashes.is_empty() {
            step.out.push((from, Msg::WantEntries { log, hashes }));
        }
        if added.is_empty() {
            return;
        }
        step.events.push(Event::Changed(log));
        let new: Vec<Entry> = added
            .into_iter()
            .filter_map(|hash| given.remove(&hash))
            .collect();
        if let Some(t) = new.iter().map(|e| e.header.time).max() {
            self.time = self.time.max(t);
        }
        self.ask_contents(from, log, contents, step);
        self.send_on(log, &new, Some(from), step);
        self.vouch_peers(step);
        if !self.revocations.is_empty() {
            self.unvouch_all(step);
        }
        self.again(log, Vec::new(), step);
    }
}

fn ask_contents(
    asked: &mut BTreeMap<Hash, Request>,
    ticks: u64,
    from: PublicKey,
    log: &Log,
    contents: &dyn Contents,
    step: &mut Step,
) {
    for content in log.contents() {
        if asked.len() >= CONTENT_IN_FLIGHT {
            break;
        }
        if let Some(hashes) = content::chunks(&content, contents) {
            for hash in hashes.into_iter().filter(|h| !contents.has(*h)) {
                request_content(asked, ticks, from, hash, None, step);
                if asked.len() >= CONTENT_IN_FLIGHT {
                    break;
                }
            }
        } else if content.chunks && !contents.has(content.hash) {
            request_content(asked, ticks, from, content.hash, Some(content), step);
        }
    }
}

fn request_content(
    asked: &mut BTreeMap<Hash, Request>,
    ticks: u64,
    from: PublicKey,
    hash: Hash,
    list: Option<Content>,
    step: &mut Step,
) {
    if asked.len() < CONTENT_IN_FLIGHT
        && let std::collections::btree_map::Entry::Vacant(entry) = asked.entry(hash)
    {
        entry.insert(Request {
            from,
            deadline: ticks.wrapping_add(REQUEST_TICKS),
            list,
        });
        step.out.push((from, Msg::WantContent(hash)));
    }
}

mod moves;
