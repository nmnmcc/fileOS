// SPDX-License-Identifier: AGPL-3.0-only

//! The state of a tree: what the records of the journal made, up to one
//! place. On the authority it is the truth.
//!
//! It holds the tree (files and dirs with their places, names, versions
//! and trash), grants and groups, quotas with the bytes used, retention and
//! conflict policies by dir, accounts with their devices, passkeys and app
//! passwords, the numbers of each key, the wrapped keys, and the first user
//! of each `make`. Its CBOR form and digest are the same on every node that
//! applied the same records.
//!
//! The code is in parts: `layer` is the copy-on-write layer that the
//! rules work on, `tree` reads the tree, `grants` says who may do what,
//! and `doing` is what each act does.

mod doing;
mod grants;
mod layer;
mod tree;

use std::collections::BTreeMap;

use fileos_content::Content;
use fileos_content::crypto::Key;
use fileos_core::{Bytes, Error, Hash, PublicKey, decode, encode};
use serde::{Deserialize, Serialize};

use crate::entry::{
    Conflicts, Effect, FileKind, Id, Permission, Pos, Principal, Resource, Retention, VersionId,
    name_key,
};
use crate::keys::{Wrapped, unwrap};
use crate::outcome::Refusal;

pub(crate) use doing::{Doing, Fx};
pub(crate) use grants::{Budget, CHANGE_STEPS, DEPTH, MEMBERS_MAX, ReadCache};
pub(crate) use layer::Tx;
pub(crate) use tree::{Choice, nfc};

/// The most dirs above a node. Deeper is refused ([`Refusal::TooDeep`]).
pub const DEPTH_MAX: usize = 256;

/// How many records the `make` of a taken change is kept for.
///
/// See [`State::make_user`]. After that, a change signed again with it is
/// refused with [`Refusal::IdTaken`], so the device makes it again with
/// new IDs. The state does not grow with the length of history.
pub const MAKES_KEPT: u64 = 1 << 14;

/// An account, as the authority keeps it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Account {
    pub id: Id,
    /// The name people see and sign in with.
    pub name: String,
    pub home: Id,
    pub off: bool,
    pub admin: bool,
}

/// A device of an account: a key that signs changes. A session of
/// `fileos-auth` is one of these.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Device {
    pub key: PublicKey,
    pub account: Id,
    pub label: String,
    /// The device was taken back. It is kept, so its changes get
    /// [`Refusal::DeviceTakenBack`] and not [`Refusal::UnknownDevice`].
    pub taken_back: bool,
}

/// A passkey of an account.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Passkey {
    pub credential: Bytes,
    pub account: Id,
    pub public_key: Bytes,
    /// The COSE algorithm number.
    pub alg: i32,
}

/// An app password of an account, for programs such as `WebDAV` clients.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AppPassword {
    pub id: Id,
    pub account: Id,
    /// The BLAKE3 hash of the secret.
    pub hash: Hash,
    pub label: String,
    pub scopes: Vec<String>,
}

/// A file or dir, as the queries give it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct File {
    pub id: Id,
    pub kind: FileKind,
    /// The dir it is in, and its name there. `None` for the top dir.
    pub place: Option<(Id, String)>,
    /// The newest versions: more than one while there is a conflict.
    pub heads: Vec<Version>,
    /// When it was put in the trash.
    pub trashed: Option<u64>,
}

/// A version of a file.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Version {
    pub id: VersionId,
    pub content: Content,
    pub author: PublicKey,
    /// The time the device gave.
    pub time: u64,
    /// The record that took it.
    pub pos: Pos,
}

/// A grant.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub id: Id,
    pub giver: Principal,
    pub to: Principal,
    pub on: Resource,
    pub permissions: Vec<Permission>,
    pub effect: Effect,
}

/// A group: its members and its owner.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Group {
    pub id: Id,
    /// Sorted, with no one twice.
    pub members: Vec<Principal>,
    /// It holds every permission on the group.
    pub owner: Principal,
}

/// A file or dir, as the state keeps it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct Node {
    pub(crate) kind: FileKind,
    /// The dir it is in, and its name there (in NFC). A node in the trash
    /// keeps it, so it can go back. `None` for the top dir.
    pub(crate) place: Option<(Id, String)>,
    pub(crate) trashed: Option<u64>,
    /// The versions that are kept, oldest first.
    pub(crate) versions: Vec<Version>,
    /// The newest versions: more than one while there is a conflict.
    pub(crate) heads: Vec<VersionId>,
    /// The dirs that show it by reference, with the name key there.
    pub(crate) refs: BTreeMap<Id, String>,
    /// The account its bytes count for: the account of the device that
    /// made it, or for a key that is not a device, the owner of the dir it
    /// was made in (see `Tx::payer`).
    pub(crate) owner: Option<Id>,
    /// The bytes of the versions it keeps, and for a dir, of everything
    /// placed under it (also what is in the trash from there).
    pub(crate) bytes: u64,
}

impl Node {
    pub(crate) fn dir(owner: Option<Id>) -> Self {
        Self {
            kind: FileKind::Dir,
            place: None,
            trashed: None,
            versions: Vec::new(),
            heads: Vec::new(),
            refs: BTreeMap::new(),
            owner,
            bytes: 0,
        }
    }
}

/// One name in a dir: a place, or a reference.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct Child {
    /// The name as it is written (in NFC).
    pub(crate) name: String,
    pub(crate) id: Id,
    pub(crate) place: bool,
}

/// The state of a tree. It is the same on every node that applied the same
/// records.
#[allow(
    clippy::zero_sized_map_values,
    reason = "the indexes are maps, so the copy-on-write layer is the same for all"
)]
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// The tree (the hash of the genesis record), its top dir and the node
    /// key of its authority, once the genesis record is applied.
    pub(crate) tree: Option<Hash>,
    pub(crate) top: Option<Id>,
    pub(crate) authority: Option<PublicKey>,
    /// The newest record applied, and its hash.
    pub(crate) head: Option<(Pos, Hash)>,
    pub(crate) accounts: BTreeMap<Id, Account>,
    pub(crate) devices: BTreeMap<PublicKey, Device>,
    /// By the hash of the credential ID.
    pub(crate) passkeys: BTreeMap<Hash, Passkey>,
    pub(crate) app_passwords: BTreeMap<Id, AppPassword>,
    /// The newest number of each key that signs changes, taken or refused.
    pub(crate) numbers: BTreeMap<PublicKey, u64>,
    /// The wrap of the key of each file and dir, under its dir's key.
    pub(crate) wraps: BTreeMap<Id, Wrapped>,
    /// The copies, and if each is trusted.
    pub(crate) replicas: BTreeMap<PublicKey, bool>,
    /// Every file and dir, also those in the trash.
    pub(crate) nodes: BTreeMap<Id, Node>,
    /// The names in each dir, by the dir and the name key.
    pub(crate) names: BTreeMap<(Id, String), Child>,
    /// What was put in the trash, with the time.
    pub(crate) trash: BTreeMap<Id, u64>,
    pub(crate) grants: BTreeMap<Id, Grant>,
    pub(crate) grants_on: BTreeMap<(Resource, Id), ()>,
    pub(crate) grants_to: BTreeMap<(Principal, Id), ()>,
    pub(crate) groups: BTreeMap<Id, Group>,
    /// The groups that list each principal as a member.
    pub(crate) members_of: BTreeMap<(Principal, Id), ()>,
    pub(crate) quotas: BTreeMap<Resource, u64>,
    /// The bytes of the files each account made.
    pub(crate) account_bytes: BTreeMap<Id, u64>,
    pub(crate) retention: BTreeMap<Id, Retention>,
    pub(crate) policies: BTreeMap<Id, Conflicts>,
    /// The newest record that changed something in or under each dir.
    pub(crate) changed: BTreeMap<Id, Pos>,
    /// The first user of each `make` of a taken change that made an ID:
    /// the account of the device, or the key when it is not a device,
    /// with the number of the record. Only the makes of the last
    /// [`MAKES_KEPT`] records are kept. See [`take`](crate::rules::take).
    pub(crate) makes: BTreeMap<Hash, (Principal, u64)>,
    /// The makes, by the number of the record that first used each.
    pub(crate) make_order: BTreeMap<u64, Hash>,
    #[serde(skip)]
    pub(crate) cache: ReadCache,
}

impl State {
    /// The state before the genesis record.
    pub fn new() -> Self {
        Self::default()
    }

    // The tree.

    /// The tree: the hash of its genesis record.
    pub fn tree(&self) -> Option<Hash> {
        self.tree
    }

    pub fn top(&self) -> Option<Id> {
        self.top
    }

    /// The node key of the authority now.
    pub fn authority(&self) -> Option<PublicKey> {
        self.authority
    }

    /// The newest record applied, and its hash.
    pub fn head(&self) -> Option<(Pos, Hash)> {
        self.head
    }

    /// The copies, and if each is trusted.
    pub fn replicas(&self) -> impl Iterator<Item = (&PublicKey, &bool)> {
        self.replicas.iter()
    }

    /// The newest number of `key`, taken or refused; 0 when none.
    pub fn last_number(&self, key: &PublicKey) -> u64 {
        self.numbers.get(key).copied().unwrap_or(0)
    }

    // Accounts: the read view that `fileos-auth` needs.

    pub fn account(&self, id: &Id) -> Option<&Account> {
        self.accounts.get(id)
    }

    /// The account with this name, as it is written.
    pub fn account_named(&self, name: &str) -> Option<&Account> {
        self.accounts.values().find(|a| a.name == name)
    }

    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.values()
    }

    pub fn device(&self, key: &PublicKey) -> Option<&Device> {
        self.devices.get(key)
    }

    /// The devices of an account, also the ones taken back.
    pub fn devices_of(&self, account: Id) -> impl Iterator<Item = &Device> {
        self.devices.values().filter(move |d| d.account == account)
    }

    /// The passkey with this credential ID.
    pub fn passkey(&self, credential: &[u8]) -> Option<&Passkey> {
        self.passkeys.get(&Hash::of(credential))
    }

    pub fn passkeys_of(&self, account: Id) -> impl Iterator<Item = &Passkey> {
        self.passkeys.values().filter(move |p| p.account == account)
    }

    /// The app password of `account` whose secret is `secret`.
    pub fn app_password(&self, account: Id, secret: &[u8]) -> Option<&AppPassword> {
        let hash = Hash::of(secret);
        self.app_passwords_of(account).find(|p| p.hash == hash)
    }

    pub fn app_passwords_of(&self, account: Id) -> impl Iterator<Item = &AppPassword> {
        self.app_passwords
            .values()
            .filter(move |p| p.account == account)
    }

    /// The account that the device `key` acts for.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownDevice`], [`Refusal::DeviceTakenBack`] or
    /// [`Refusal::AccountOff`].
    pub fn account_of(&self, key: &PublicKey) -> Result<Id, Refusal> {
        let device = self.devices.get(key).ok_or(Refusal::UnknownDevice)?;
        if device.taken_back {
            return Err(Refusal::DeviceTakenBack);
        }
        match self.accounts.get(&device.account) {
            Some(account) if !account.off => Ok(account.id),
            _ => Err(Refusal::AccountOff),
        }
    }

    // Keys.

    /// The wrap of the key of `node`, under the key of its dir.
    pub fn wrap(&self, node: &Id) -> Option<&Wrapped> {
        self.wraps.get(node)
    }

    /// The wraps from the top down to `node`: the first is wrapped under the
    /// top key. `None` when a wrap is missing on the way, or the chain is
    /// longer than [`DEPTH_MAX`].
    pub fn key_chain(&self, node: &Id) -> Option<Vec<&Wrapped>> {
        let top = self.top?;
        let mut chain = Vec::new();
        let mut at = *node;
        while at != top {
            if chain.len() >= DEPTH_MAX {
                return None;
            }
            let w = self.wraps.get(&at)?;
            chain.push(w);
            at = w.dir;
        }
        chain.reverse();
        Some(chain)
    }

    /// The key of `node`, opened down from `top_key`, the key of the top
    /// dir (a secret of the authority).
    pub fn open_key(&self, top_key: &Key, node: &Id) -> Option<Key> {
        let mut key = *top_key;
        for w in self.key_chain(node)? {
            key = unwrap(&key, w)?;
        }
        Some(key)
    }

    // Files and dirs.

    pub(crate) fn tx(&self) -> Tx<'_> {
        Tx::new(self)
    }

    /// The file or dir `id`, also when it is in the trash.
    pub fn file(&self, id: &Id) -> Option<File> {
        let n = self.nodes.get(id)?;
        Some(File {
            id: *id,
            kind: n.kind,
            place: n.place.clone(),
            heads: n
                .heads
                .iter()
                .filter_map(|h| n.versions.iter().find(|v| v.id == *h).cloned())
                .collect(),
            trashed: n.trashed,
        })
    }

    /// The dir that `id` is in. A node in the trash keeps its dir.
    pub fn parent(&self, id: &Id) -> Option<Id> {
        self.nodes.get(id)?.place.as_ref().map(|(dir, _)| *dir)
    }

    /// What is in `dir` (places and references), by name.
    pub fn children(&self, dir: &Id) -> Vec<(String, Id)> {
        self.tx()
            .entries(*dir)
            .map(|(_, c)| (c.name.clone(), c.id))
            .collect()
    }

    /// The node with `name` in `dir`, by the name rule.
    pub fn lookup(&self, dir: &Id, name: &str) -> Option<Id> {
        self.names.get(&(*dir, name_key(name))).map(|c| c.id)
    }

    /// The paths of `id` from the top: its place first, then references.
    /// A node that is not in the tree has no path by its place.
    pub fn paths(&self, id: &Id) -> Vec<Vec<String>> {
        let tx = self.tx();
        let mut out: Vec<Vec<String>> = tx.path(id).into_iter().collect();
        if let Some(n) = self.nodes.get(id) {
            for (dir, key) in &n.refs {
                if let (Some(mut path), Some(child)) =
                    (tx.path(dir), self.names.get(&(*dir, key.clone())))
                {
                    path.push(child.name.clone());
                    out.push(path);
                }
            }
        }
        out
    }

    /// Everything placed under `dir`, with `dir` first.
    pub fn walk(&self, dir: &Id) -> Vec<Id> {
        self.tx().walk(dir)
    }

    /// The versions of `file` that are kept, oldest first.
    pub fn history(&self, file: &Id) -> Vec<Version> {
        self.nodes
            .get(file)
            .map(|n| n.versions.clone())
            .unwrap_or_default()
    }

    /// What is in the trash, with the time each was put there. What is in
    /// a dir in the trash is in the trash too, but not listed.
    pub fn trash(&self) -> Vec<(Id, u64)> {
        self.trash.iter().map(|(id, t)| (*id, *t)).collect()
    }

    /// Says if `id` is in the trash: itself, or a dir above it.
    pub fn in_trash(&self, id: &Id) -> bool {
        self.tx().in_trash(id)
    }

    /// Says if `id` is in the tree: not in the trash, under the top dir.
    pub fn in_tree(&self, id: &Id) -> bool {
        self.tx().in_tree(id)
    }

    /// The dirs above `id`, its own dir first, the top dir last.
    pub fn above(&self, id: &Id) -> Vec<Id> {
        self.tx().above(id)
    }

    /// The newest record that changed something in or under `dir`.
    pub fn changed(&self, dir: &Id) -> Option<Pos> {
        self.changed.get(dir).copied()
    }

    /// The conflict policy for `node`: set on it or on the nearest dir
    /// above it, or the default.
    pub fn policy(&self, node: &Id) -> Conflicts {
        self.tx().policy(node)
    }

    /// The retention for `node`, found as [`State::policy`] is.
    pub fn retention(&self, node: &Id) -> Retention {
        self.tx().retention_for(node)
    }

    /// The quota on `on`, in bytes.
    pub fn quota(&self, on: &Resource) -> Option<u64> {
        self.quotas.get(on).copied()
    }

    /// The bytes used by `on`: everything under a dir (the trash too), or
    /// the files an account made. Each kept version counts.
    pub fn used(&self, on: &Resource) -> u64 {
        match on {
            Resource::Node(id) => self.nodes.get(id).map_or(0, |n| n.bytes),
            Resource::Account(id) => self.account_bytes.get(id).copied().unwrap_or(0),
            Resource::Group(_) => 0,
        }
    }

    // Access.

    /// Says if `who` has `permission` on `on` now.
    ///
    /// A check by itself has fewer steps than a change (see
    /// `state::grants`): in a tree with very large groups it can say no
    /// where a change is taken. When it says yes, a change with that act
    /// alone passes the check.
    pub fn may(&self, who: &Principal, permission: Permission, on: &Resource) -> bool {
        let tx = self.tx();
        if let Resource::Node(id) = on
            && tx.node(id).is_none()
        {
            return false;
        }
        tx.holds(*who, permission, &tx.target(on))
    }

    /// Says if `who` may see `node` (list it or read it) now. The answers
    /// are kept in a cache until a record changes grants, groups, devices,
    /// accounts or places.
    pub fn may_read(&self, who: &Principal, node: &Id) -> bool {
        if !self.nodes.contains_key(node) {
            return false;
        }
        let key = (*who, *node);
        if let Some(answer) = self.cache.get(&key) {
            return answer;
        }
        let tx = self.tx();
        let target = tx.target(&Resource::Node(*node));
        let answer = tx.holds(*who, Permission::FilesRead, &target)
            || tx.holds(*who, Permission::FilesList, &target);
        self.cache.put(key, answer);
        answer
    }

    /// The grants on `on`, in effect or not.
    pub fn grants(&self, on: &Resource) -> Vec<Grant> {
        let tx = self.tx();
        tx.grants_on(*on)
            .filter_map(|id| self.grants.get(&id).cloned())
            .collect()
    }

    /// The grants to `to`, in effect or not.
    pub fn grants_to(&self, to: &Principal) -> Vec<Grant> {
        let tx = self.tx();
        tx.grants_to(*to)
            .filter_map(|id| self.grants.get(&id).cloned())
            .collect()
    }

    /// Says if a grant has effect now: its giver still holds what it gave.
    /// A grant given on from one that was taken back has none.
    pub fn in_effect(&self, grant: &Id) -> bool {
        self.tx().in_effect(grant)
    }

    pub fn group(&self, id: &Id) -> Option<&Group> {
        self.groups.get(id)
    }

    /// Says if `key` acts for `who`: it is `who`, a device of the account
    /// `who`, or acts for a member of the group `who`.
    pub fn acts_as(&self, key: &PublicKey, who: &Principal) -> bool {
        let tx = self.tx();
        let me = Principal::Key(*key);
        tx.valid(me) && tx.acts_as(me, *who)
    }

    /// The first user of `make`: the account, or a key that is not a
    /// device. Only for makes that made an ID, in the last [`MAKES_KEPT`]
    /// records.
    pub fn make_user(&self, make: &Hash) -> Option<Principal> {
        self.makes.get(make).map(|(user, _)| *user)
    }

    /// How many makes are kept. At most [`MAKES_KEPT`].
    pub fn makes_kept(&self) -> usize {
        self.makes.len()
    }

    // The whole state.

    /// The sorted CBOR form of the state, for snapshots.
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// The state in `bytes`, as [`State::encode`] made it.
    ///
    /// # Errors
    ///
    /// When the bytes are not a state.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }

    /// The hash of the CBOR form. Two nodes with the same records have the
    /// same digest.
    pub fn digest(&self) -> Hash {
        Hash::of(&self.encode())
    }
}
