// SPDX-License-Identifier: AGPL-3.0-only

//! The state of a tree: what the records of the journal made, up to one
//! place. On the authority it is the truth.
//!
//! Built now: the tree, its authority and copies, accounts with their
//! devices, passkeys and app passwords, the numbers of each device, the
//! wrapped keys, and the CBOR form and digest of all of it. Files, dirs,
//! grants and groups come with package D1; their queries are here with
//! their final signatures, and panic with "not built yet" until then.

use std::collections::BTreeMap;

use fileos_content::Content;
use fileos_content::crypto::Key;
use fileos_core::{Bytes, Error, Hash, PublicKey, decode, encode};
use serde::{Deserialize, Serialize};

use crate::entry::{
    AccountAct, Effect, FileKind, Id, Permission, Pos, Principal, Resource, VersionId,
};
use crate::keys::{Wrapped, unwrap};
use crate::not_built;
use crate::outcome::Refusal;

/// The most dirs above a node. Deeper is refused ([`Refusal::TooDeep`]).
pub const DEPTH_MAX: usize = 256;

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

/// The state of a tree. It is the same on every node that applied the same
/// records.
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

    // Files, dirs and grants (package D1).

    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn file(&self, id: &Id) -> Option<File> {
        let _ = id;
        not_built("State::file (D1)")
    }

    /// The dir that `id` is in.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn parent(&self, id: &Id) -> Option<Id> {
        let _ = id;
        not_built("State::parent (D1)")
    }

    /// What is in `dir` (places and references), by name.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn children(&self, dir: &Id) -> Vec<(String, Id)> {
        let _ = dir;
        not_built("State::children (D1)")
    }

    /// The node with `name` in `dir`, by the name rule.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn lookup(&self, dir: &Id, name: &str) -> Option<Id> {
        let _ = (dir, name);
        not_built("State::lookup (D1)")
    }

    /// The paths of `id` from the top: its place first, then references.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn paths(&self, id: &Id) -> Vec<Vec<String>> {
        let _ = id;
        not_built("State::paths (D1)")
    }

    /// Everything under `dir`, with `dir` first.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn walk(&self, dir: &Id) -> Vec<Id> {
        let _ = dir;
        not_built("State::walk (D1)")
    }

    /// The versions of `file` that are kept, oldest first.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn history(&self, file: &Id) -> Vec<Version> {
        let _ = file;
        not_built("State::history (D1)")
    }

    /// What is in the trash, with the time each was put there.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn trash(&self) -> Vec<(Id, u64)> {
        not_built("State::trash (D1)")
    }

    /// Says if `who` has `permission` on `on` now.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn may(&self, who: &Principal, permission: Permission, on: &Resource) -> bool {
        let _ = (who, permission, on);
        not_built("State::may (D1)")
    }

    /// Says if `who` may see `node` (list it or read it) now.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn may_read(&self, who: &Principal, node: &Id) -> bool {
        let _ = (who, node);
        not_built("State::may_read (D1)")
    }

    /// The grants on `on`.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn grants(&self, on: &Resource) -> Vec<Grant> {
        let _ = on;
        not_built("State::grants (D1)")
    }

    /// Says if `key` acts for `who`: it is `who`, a device of the account
    /// `who`, or acts for a member of the group `who`.
    ///
    /// # Panics
    ///
    /// Always, until package D1 builds it.
    pub fn acts_as(&self, key: &PublicKey, who: &Principal) -> bool {
        let _ = (key, who);
        not_built("State::acts_as (D1)")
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

    /// Applies an act on accounts. It does not check whether it may: that
    /// is done before it goes in the journal.
    pub(crate) fn apply_account(&mut self, act: &AccountAct) {
        match act {
            AccountAct::Add {
                account,
                name,
                home,
            } => {
                self.accounts.insert(
                    *account,
                    Account {
                        id: *account,
                        name: name.clone(),
                        home: *home,
                        off: false,
                        admin: false,
                    },
                );
            }
            AccountAct::Off { account } => {
                if let Some(a) = self.accounts.get_mut(account) {
                    a.off = true;
                }
            }
            AccountAct::On { account } => {
                if let Some(a) = self.accounts.get_mut(account) {
                    a.off = false;
                }
            }
            AccountAct::Admin { account, on } => {
                if let Some(a) = self.accounts.get_mut(account) {
                    a.admin = *on;
                }
            }
            AccountAct::AddDevice {
                account,
                key,
                label,
            } => {
                self.devices.insert(
                    *key,
                    Device {
                        key: *key,
                        account: *account,
                        label: label.clone(),
                        taken_back: false,
                    },
                );
            }
            AccountAct::RemoveDevice { key } => {
                if let Some(d) = self.devices.get_mut(key) {
                    d.taken_back = true;
                }
            }
            AccountAct::AddPasskey {
                account,
                credential,
                public_key,
                alg,
            } => {
                self.passkeys.insert(
                    Hash::of(&credential.0),
                    Passkey {
                        credential: credential.clone(),
                        account: *account,
                        public_key: public_key.clone(),
                        alg: *alg,
                    },
                );
            }
            AccountAct::RemovePasskey { credential } => {
                self.passkeys.remove(&Hash::of(&credential.0));
            }
            AccountAct::AddAppPassword {
                account,
                id,
                hash,
                label,
                scopes,
            } => {
                self.app_passwords.insert(
                    *id,
                    AppPassword {
                        id: *id,
                        account: *account,
                        hash: *hash,
                        label: label.clone(),
                        scopes: scopes.clone(),
                    },
                );
            }
            AccountAct::RemoveAppPassword { id } => {
                self.app_passwords.remove(id);
            }
        }
    }
}
