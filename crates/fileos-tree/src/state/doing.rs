// SPDX-License-Identifier: AGPL-3.0-only

//! What each act does to the state. Both [`take`] (on a copy-on-write
//! layer, after its checks) and [`apply`] (with no checks) run this code,
//! so the two cannot give different states. Every choice here (a free name,
//! what a write from an old version does) comes from the state and the
//! change only.
//!
//! Nothing here refuses: a record in the journal was judged already. An
//! act that does not fit the state does as little as it can, and never
//! panics.
//!
//! [`take`]: crate::rules::take
//! [`apply`]: crate::rules::apply

use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Hash, PublicKey};

use super::layer::Tx;
use super::tree::{Choice, nfc};
use super::{
    Account, AppPassword, Budget, CHANGE_STEPS, Child, Device, Grant, Group, MAKES_KEPT, Node,
    Passkey, Version,
};
use crate::entry::{
    AccountAct, Act, Content, FileKind, Header, Id, IfExists, Pos, Principal, Resource, StaleWrite,
    VersionId, WriteToTrashed, good_name, name_key,
};
use crate::outcome::{Effects, Touch};

/// Who does a change, and when.
#[derive(Debug)]
pub(crate) struct Doing {
    pub(crate) make: Hash,
    pub(crate) author: PublicKey,
    /// The account of the author, when it is a device.
    pub(crate) account: Option<Id>,
    /// Who gives grants and owns the make: the account, or the key when it
    /// is not a device.
    pub(crate) giver: Principal,
    /// The time the device gave.
    pub(crate) time: u64,
    /// The time of the authority.
    pub(crate) now: u64,
    /// The place of the record.
    pub(crate) pos: Pos,
    /// The work of the grant engine for all the checks of the change.
    pub(crate) budget: Budget,
}

impl Doing {
    pub(crate) fn of(tx: &Tx<'_>, header: &Header, now: u64, pos: Pos) -> Self {
        let account = tx
            .device(&header.author)
            .filter(|d| !d.taken_back && tx.account(&d.account).is_some_and(|a| !a.off))
            .map(|d| d.account);
        Self {
            make: header.make,
            author: header.author,
            account,
            giver: account.map_or(Principal::Key(header.author), Principal::Account),
            time: header.time,
            now,
            pos,
            budget: Budget::new(CHANGE_STEPS),
        }
    }

    pub(crate) fn id(&self, index: u32) -> Id {
        Id {
            entry: self.make,
            index,
        }
    }
}

/// A node touched: its kind, its place and the dirs above it, before.
type Before = (Id, FileKind, Option<(Id, String)>, Vec<Id>);

/// What a change did so far, to make its [`Effects`] at the end.
#[derive(Debug, Default)]
pub(crate) struct Fx {
    /// Each node touched, with its kind and where it was before.
    touched: Vec<Before>,
    seen: BTreeSet<Id>,
    versions: BTreeMap<Id, VersionId>,
    made: Vec<Id>,
    heads: BTreeSet<Id>,
    usage: BTreeMap<Id, i64>,
    access: BTreeSet<Principal>,
    /// The change can change what someone may read.
    pub(crate) reads: bool,
}

impl Fx {
    /// Notes `node` as touched, before it changes.
    pub(crate) fn touch(&mut self, tx: &Tx<'_>, node: Id) {
        if !self.seen.insert(node) {
            return;
        }
        let Some(n) = tx.node(&node) else {
            self.seen.remove(&node);
            return;
        };
        let before = tx.visible_place(&node);
        let above = if tx.in_tree(&node) {
            tx.above(&node)
        } else {
            Vec::new()
        };
        self.touched.push((node, n.kind, before, above));
    }

    /// Notes a node made by this change: it was nowhere before.
    fn made_node(&mut self, node: Id, kind: FileKind) {
        self.made.push(node);
        if self.seen.insert(node) {
            self.touched.push((node, kind, None, Vec::new()));
        }
    }

    fn usage(&mut self, id: Id, delta: i64) {
        *self.usage.entry(id).or_default() += delta;
    }

    /// The effects, from the state after the change. It also marks the
    /// dirs that changed at `pos`, and keeps the first user of the make
    /// (for a change that made an ID). Makes older than [`MAKES_KEPT`]
    /// records go.
    pub(crate) fn finish(
        self,
        tx: &mut Tx<'_>,
        pos: Pos,
        make: Option<(Hash, Principal)>,
    ) -> Effects {
        let mut touched = Vec::new();
        let mut changed: BTreeSet<Id> = BTreeSet::new();
        for (node, kind, before, above_before) in self.touched {
            let after = tx.visible_place(&node);
            let above_after = if after.is_some() || tx.top == Some(node) && tx.in_tree(&node) {
                tx.above(&node)
            } else {
                Vec::new()
            };
            changed.extend(above_before.iter().copied());
            changed.extend(above_after.iter().copied());
            if kind == FileKind::Dir {
                changed.insert(node);
            }
            touched.push(Touch {
                node,
                kind,
                before,
                after,
                version: self.versions.get(&node).copied(),
                above_before,
                above_after,
            });
        }
        for dir in changed {
            if tx.node(&dir).is_some() {
                tx.put_changed(dir, pos);
            }
        }
        if let Some((make, user)) = make {
            // A change that made nothing has no IDs to keep: its make is
            // not kept. Each change adds at most one make, and takes out
            // all that are too old, so at most `MAKES_KEPT` are kept.
            if !self.made.is_empty() && tx.make(&make).is_none() {
                tx.put_make(make, (user, pos.seq));
                tx.put_make_at(pos.seq, make);
            }
            let old: Vec<(u64, Hash)> = tx
                .makes_before(pos.seq.saturating_sub(MAKES_KEPT - 1))
                .collect();
            for (at, make) in old {
                tx.del_make_at(&at);
                tx.del_make(&make);
            }
        }
        let heads = self
            .heads
            .into_iter()
            .map(|f| (f, tx.node(&f).map(|n| n.heads.clone()).unwrap_or_default()))
            .collect();
        let usage = self
            .usage
            .into_iter()
            .filter(|(id, delta)| {
                *delta != 0
                    && (tx.quota(&Resource::Node(*id)).is_some()
                        || tx.quota(&Resource::Account(*id)).is_some())
            })
            .collect();
        Effects {
            touched,
            made: self.made,
            heads,
            usage,
            access: self.access.into_iter().collect(),
        }
    }
}

impl Tx<'_> {
    /// Does act number `index` of a change.
    pub(crate) fn exec(&mut self, d: &Doing, index: u32, act: &Act, fx: &mut Fx) {
        match act {
            Act::Create {
                kind,
                dir,
                name,
                content,
                if_exists,
            } => self.create(
                d,
                index,
                *kind,
                *dir,
                name,
                content.as_ref(),
                *if_exists,
                fx,
            ),
            Act::Write {
                file,
                base,
                content,
            } => self.write(d, index, *file, *base, *content, fx),
            Act::Move {
                node,
                to,
                name,
                if_exists,
                ..
            } => {
                fx.reads = true;
                self.move_to(d, *node, *to, &nfc(name), *if_exists, fx);
            }
            Act::Ref { dir, child, name } => {
                let name = nfc(name);
                if let Choice::Free(name) = self.name_choice(*dir, &name, IfExists::Rename, None) {
                    fx.touch(self, *dir);
                    self.put_ref(*dir, *child, name);
                }
            }
            Act::Unref { dir, child } => {
                fx.touch(self, *dir);
                self.drop_ref(*dir, *child);
            }
            Act::Delete { node, .. } => {
                fx.reads = true;
                self.trash(d, *node, fx);
            }
            Act::Restore { node, to } => {
                fx.reads = true;
                self.restore(*node, *to, fx);
            }
            Act::Purge { node } => {
                fx.reads = true;
                self.purge(*node, fx);
            }
            Act::Resolve { file, keep } => {
                fx.touch(self, *file);
                if let Some(n) = self.node_mut(file) {
                    n.heads = vec![*keep];
                    fx.heads.insert(*file);
                }
            }
            Act::Give {
                to,
                on,
                permissions,
                effect,
            } => {
                fx.reads = true;
                let id = d.id(index);
                if let Resource::Node(n) = on {
                    fx.touch(self, *n);
                }
                self.put_grant_on((*on, id), ());
                self.put_grant_to((*to, id), ());
                self.put_grant(
                    id,
                    Grant {
                        id,
                        giver: d.giver,
                        to: *to,
                        on: *on,
                        permissions: permissions.clone(),
                        effect: *effect,
                    },
                );
                fx.made.push(id);
                fx.access.insert(*to);
            }
            Act::Take { grant } => {
                fx.reads = true;
                if let Some(g) = self.del_grant(grant) {
                    if let Resource::Node(n) = g.on {
                        fx.touch(self, n);
                    }
                    self.del_grant_on(&(g.on, g.id));
                    self.del_grant_to(&(g.to, g.id));
                    fx.access.insert(g.to);
                }
            }
            Act::Group {
                group,
                members,
                owner,
            } => {
                fx.reads = true;
                if let Some(old) = self.group(group).cloned() {
                    for m in &old.members {
                        self.del_member_of(&(*m, *group));
                        fx.access.insert(*m);
                    }
                } else {
                    fx.made.push(*group);
                }
                let mut members = members.clone();
                members.sort();
                members.dedup();
                for m in &members {
                    self.put_member_of((*m, *group), ());
                    fx.access.insert(*m);
                }
                fx.access.insert(Principal::Group(*group));
                self.put_group(
                    *group,
                    Group {
                        id: *group,
                        members,
                        owner: *owner,
                    },
                );
            }
            Act::SetRetention { dir, retention } => {
                fx.touch(self, *dir);
                self.put_retention(*dir, *retention);
            }
            Act::SetPolicy { dir, conflicts } => {
                fx.touch(self, *dir);
                self.put_policy(*dir, *conflicts);
            }
            Act::SetQuota { on, bytes } => {
                if let Resource::Node(n) = on {
                    fx.touch(self, *n);
                }
                match bytes {
                    Some(b) => self.put_quota(*on, *b),
                    None => {
                        self.del_quota(on);
                    }
                }
            }
            Act::Account(act) => {
                fx.reads = true;
                self.account_act(act, fx);
            }
        }
    }

    /// Adds `delta` bytes to `node` and every dir above it.
    fn add_bytes(&mut self, node: Id, delta: i64, fx: &mut Fx) {
        if delta == 0 {
            return;
        }
        let mut chain = vec![node];
        chain.extend(self.above(&node));
        for id in chain {
            if let Some(n) = self.node_mut(&id) {
                n.bytes = n.bytes.saturating_add_signed(delta);
                fx.usage(id, delta);
            }
        }
    }

    /// Adds `delta` bytes to the use of the account that owns a file.
    fn add_account_bytes(&mut self, owner: Option<Id>, delta: i64, fx: &mut Fx) {
        let Some(account) = owner else {
            return;
        };
        if delta == 0 {
            return;
        }
        let used = self.account_used(&account).copied().unwrap_or(0);
        let now = used.saturating_add_signed(delta);
        if now == 0 {
            self.del_account_used(&account);
        } else {
            self.put_account_used(account, now);
        }
        fx.usage(account, delta);
    }

    fn put_place(&mut self, dir: Id, name: String, id: Id) {
        let key = name_key(&name);
        self.put_name_entry(
            (dir, key),
            Child {
                name: name.clone(),
                id,
                place: true,
            },
        );
        if let Some(n) = self.node_mut(&id) {
            n.place = Some((dir, name));
        }
    }

    /// Takes `id` out of the names of its dir (it keeps its place).
    fn drop_place_name(&mut self, id: Id) {
        let Some((dir, name)) = self.node(&id).and_then(|n| n.place.clone()) else {
            return;
        };
        let key = (dir, name_key(&name));
        if self.name_entry(&key).is_some_and(|c| c.id == id && c.place) {
            self.del_name_entry(&key);
        }
    }

    fn put_ref(&mut self, dir: Id, child: Id, name: String) {
        let key = name_key(&name);
        if let Some(n) = self.node_mut(&child) {
            n.refs.insert(dir, key.clone());
        } else {
            return;
        }
        self.put_name_entry(
            (dir, key),
            Child {
                name,
                id: child,
                place: false,
            },
        );
    }

    fn drop_ref(&mut self, dir: Id, child: Id) {
        let Some(key) = self.node_mut(&child).and_then(|n| n.refs.remove(&dir)) else {
            return;
        };
        let entry = (dir, key);
        if self
            .name_entry(&entry)
            .is_some_and(|c| c.id == child && !c.place)
        {
            self.del_name_entry(&entry);
        }
    }

    /// Clears a name for a node that comes in with
    /// [`IfExists::Replace`]: a reference goes, a file or dir goes to the
    /// trash.
    fn replace(&mut self, d: &Doing, dir: Id, old: &Child, fx: &mut Fx) {
        if old.place {
            self.trash(d, old.id, fx);
        } else {
            fx.touch(self, dir);
            self.drop_ref(dir, old.id);
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the fields of the act, as they are"
    )]
    fn create(
        &mut self,
        d: &Doing,
        index: u32,
        kind: FileKind,
        dir: Id,
        name: &str,
        content: Option<&Content>,
        if_exists: IfExists,
        fx: &mut Fx,
    ) {
        let id = d.id(index);
        let given = nfc(name);
        let name = match self.name_choice(dir, &given, if_exists, None) {
            Choice::Free(name) => name,
            Choice::Replace(old) => {
                self.replace(d, dir, &old, fx);
                given
            }
            Choice::Taken => return,
        };
        let mut node = Node {
            kind,
            place: None,
            trashed: None,
            versions: Vec::new(),
            heads: Vec::new(),
            refs: BTreeMap::new(),
            owner: self.payer(d, dir),
            bytes: 0,
        };
        let content = content.filter(|_| kind == FileKind::File);
        if let Some(content) = content {
            node.versions.push(Self::version(d, id, *content));
            node.heads.push(id);
            fx.heads.insert(id);
            fx.versions.insert(id, id);
        }
        self.put_node(id, node);
        self.put_place(dir, name, id);
        fx.made_node(id, kind);
        if let Some(content) = content {
            let owner = self.node(&id).and_then(|n| n.owner);
            self.add_bytes(id, content.size as i64, fx);
            self.add_account_bytes(owner, content.size as i64, fx);
        }
    }

    /// The account that a node made in `dir` by `d` belongs to: its bytes
    /// count for it. It is the account of the device. A key that is not a
    /// device (an app key) has no account, so what it makes belongs to the
    /// account that owns `dir`: the one whose home or dir it is, who let
    /// the key in. In the top dir, which no account owns, it belongs to no
    /// account, and only quotas on dirs hold.
    pub(crate) fn payer(&self, d: &Doing, dir: Id) -> Option<Id> {
        d.account.or_else(|| self.node(&dir).and_then(|n| n.owner))
    }

    fn version(d: &Doing, id: VersionId, content: Content) -> Version {
        Version {
            id,
            content,
            author: d.author,
            time: d.time,
            pos: d.pos,
        }
    }

    fn write(
        &mut self,
        d: &Doing,
        index: u32,
        file: Id,
        base: Option<VersionId>,
        content: Content,
        fx: &mut Fx,
    ) {
        let Some(node) = self.node(&file) else {
            return;
        };
        if node.kind != FileKind::File {
            return;
        }
        let owner = node.owner;
        let policy = self.policy(&file);
        // A write to a file in the trash brings it back, when the policy
        // says so and the file was put in the trash itself (the check
        // refuses a write to a file in a dir in the trash).
        if policy.write_to_trashed == WriteToTrashed::Restore
            && let Some(item) = self.trashed_item(&file)
            && item == file
        {
            fx.reads = true;
            self.restore(item, None, fx);
        }
        fx.touch(self, file);
        let vid = d.id(index);
        let version = Self::version(d, vid, content);
        let Some(n) = self.node_mut(&file) else {
            return;
        };
        let fresh = match base {
            Some(b) => n.heads.contains(&b),
            None => n.heads.is_empty(),
        };
        if fresh {
            n.heads.retain(|h| Some(*h) != base);
            n.heads.push(vid);
        } else {
            match policy.stale_write {
                StaleWrite::LastWins => n.heads = vec![vid],
                StaleWrite::KeepBoth | StaleWrite::Refuse => n.heads.push(vid),
            }
        }
        n.versions.push(version);
        fx.heads.insert(file);
        fx.versions.insert(file, vid);
        fx.made.push(vid);
        self.add_bytes(file, content.size as i64, fx);
        self.add_account_bytes(owner, content.size as i64, fx);
    }

    fn move_to(
        &mut self,
        d: &Doing,
        node: Id,
        to: Id,
        name: &str,
        if_exists: IfExists,
        fx: &mut Fx,
    ) {
        let Some(bytes) = self.node(&node).map(|n| n.bytes) else {
            return;
        };
        let name = match self.name_choice(to, name, if_exists, Some(node)) {
            Choice::Free(name) => name,
            Choice::Replace(old) => {
                self.replace(d, to, &old, fx);
                name.to_string()
            }
            Choice::Taken => return,
        };
        fx.touch(self, node);
        self.drop_place_name(node);
        self.add_bytes_above(node, -(bytes as i64), fx);
        self.put_place(to, name, node);
        self.add_bytes_above(node, bytes as i64, fx);
    }

    /// Adds `delta` bytes to the dirs above `node`, not to `node`.
    fn add_bytes_above(&mut self, node: Id, delta: i64, fx: &mut Fx) {
        if let Some(dir) = self.node(&node).and_then(|n| n.place.as_ref()).map(|p| p.0) {
            self.add_bytes(dir, delta, fx);
        }
    }

    /// Puts `node` in the trash. It keeps its place, so it can go back, and
    /// its name in the dir is free.
    pub(crate) fn trash(&mut self, d: &Doing, node: Id, fx: &mut Fx) {
        if self.node(&node).is_none_or(|n| n.trashed.is_some()) {
            return;
        }
        fx.reads = true;
        fx.touch(self, node);
        self.drop_place_name(node);
        if let Some(n) = self.node_mut(&node) {
            n.trashed = Some(d.now);
        }
        self.put_trash(node, d.now);
    }

    /// Takes `node` out of the trash, to `to` or to its old dir, with its
    /// old name, or a free one when the dir's policy renames.
    pub(crate) fn restore(&mut self, node: Id, to: Option<Id>, fx: &mut Fx) {
        let Some(n) = self.node(&node) else {
            return;
        };
        let Some((old_dir, name)) = n.place.clone() else {
            return;
        };
        let itself = n.trashed.is_some();
        let bytes = n.bytes;
        let dest = to.unwrap_or(old_dir);
        let Choice::Free(name) = self.name_choice(dest, &name, IfExists::Rename, Some(node)) else {
            return;
        };
        fx.touch(self, node);
        if itself {
            self.del_trash(&node);
            if let Some(n) = self.node_mut(&node) {
                n.trashed = None;
            }
        } else {
            self.drop_place_name(node);
        }
        if dest != old_dir {
            self.add_bytes_above(node, -(bytes as i64), fx);
        }
        self.put_place(dest, name, node);
        if dest != old_dir {
            self.add_bytes_above(node, bytes as i64, fx);
        }
    }

    /// Deletes `node` and what is under it for good: their data keys go
    /// (crypto-shredding), with their grants, references and settings.
    fn purge(&mut self, node: Id, fx: &mut Fx) {
        let Some(n) = self.node(&node) else {
            return;
        };
        let bytes = n.bytes;
        let itself = n.trashed.is_some();
        fx.touch(self, node);
        if !itself {
            self.drop_place_name(node);
        }
        self.add_bytes_above(node, -(bytes as i64), fx);
        let gone = self.subtree_for_purge(&node);
        for id in &gone {
            let Some(n) = self.node(id).cloned() else {
                continue;
            };
            if n.kind == FileKind::File {
                let own: u64 = n.versions.iter().map(|v| v.content.size).sum();
                self.add_account_bytes(n.owner, -(own as i64), fx);
            }
            for (dir, key) in &n.refs {
                let entry = (*dir, key.clone());
                if self
                    .name_entry(&entry)
                    .is_some_and(|c| c.id == *id && !c.place)
                {
                    self.del_name_entry(&entry);
                }
            }
            let entries: Vec<(String, Child)> = self
                .entries(*id)
                .map(|(k, c)| (k.to_string(), c.clone()))
                .collect();
            for (key, child) in entries {
                if !child.place
                    && let Some(other) = self.node_mut(&child.id)
                {
                    other.refs.remove(id);
                }
                self.del_name_entry(&(*id, key));
            }
            let on = Resource::Node(*id);
            let grants: Vec<Id> = self.grants_on(on).collect();
            for g in grants {
                if let Some(g) = self.del_grant(&g) {
                    self.del_grant_on(&(g.on, g.id));
                    self.del_grant_to(&(g.to, g.id));
                    fx.access.insert(g.to);
                }
            }
            self.del_quota(&on);
            self.del_retention(id);
            self.del_policy(id);
            self.del_changed(id);
            self.del_wrap(id);
            self.del_trash(id);
            self.del_node(id);
        }
    }

    /// Does an act on accounts, from a change or from a record of the
    /// authority.
    pub(crate) fn account_act(&mut self, act: &AccountAct, fx: &mut Fx) {
        match act {
            AccountAct::Add {
                account,
                name,
                home,
            } => {
                self.put_account(
                    *account,
                    Account {
                        id: *account,
                        name: name.clone(),
                        home: *home,
                        off: false,
                        admin: false,
                    },
                );
                fx.made.push(*account);
                fx.access.insert(Principal::Account(*account));
                if self.node(home).is_none()
                    && let Some(top) = self.top
                {
                    self.make_home(top, *home, *account, name, fx);
                }
            }
            AccountAct::Off { account } | AccountAct::On { account } => {
                let off = matches!(act, AccountAct::Off { .. });
                if let Some(a) = self.account_mut(account) {
                    a.off = off;
                }
                fx.access.insert(Principal::Account(*account));
            }
            AccountAct::Admin { account, on } => {
                if let Some(a) = self.account_mut(account) {
                    a.admin = *on;
                }
                fx.access.insert(Principal::Account(*account));
            }
            AccountAct::AddDevice {
                account,
                key,
                label,
                ..
            } => {
                self.put_device(
                    *key,
                    Device {
                        key: *key,
                        account: *account,
                        label: label.clone(),
                        taken_back: false,
                    },
                );
                fx.access.insert(Principal::Key(*key));
                fx.access.insert(Principal::Account(*account));
            }
            AccountAct::RemoveDevice { key } => {
                if let Some(d) = self.device_mut(key) {
                    d.taken_back = true;
                    let account = d.account;
                    fx.access.insert(Principal::Account(account));
                }
                fx.access.insert(Principal::Key(*key));
            }
            AccountAct::AddPasskey {
                account,
                credential,
                public_key,
                alg,
            } => {
                self.put_passkey(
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
                self.del_passkey(&Hash::of(&credential.0));
            }
            AccountAct::AddAppPassword {
                account,
                id,
                hash,
                label,
                scopes,
            } => {
                self.put_app_password(
                    *id,
                    AppPassword {
                        id: *id,
                        account: *account,
                        hash: *hash,
                        label: label.clone(),
                        scopes: scopes.clone(),
                    },
                );
                fx.made.push(*id);
            }
            AccountAct::RemoveAppPassword { id } => {
                self.del_app_password(id);
            }
        }
    }

    /// Makes the home dir of an account in the top dir, with the name of
    /// the account (or a free name like it).
    fn make_home(&mut self, top: Id, home: Id, account: Id, name: &str, fx: &mut Fx) {
        let name = nfc(name);
        let name = if good_name(&name) {
            name
        } else {
            "home".to_string()
        };
        let Choice::Free(name) = self
            .name_choice(top, &name, IfExists::Rename, None)
            .or_rename(self, top, &name)
        else {
            return;
        };
        self.put_node(home, Node::dir(Some(account)));
        self.put_place(top, name, home);
        fx.made_node(home, FileKind::Dir);
    }

    /// Makes the top dir.
    pub(crate) fn make_top(&mut self, top: Id) {
        self.put_node(top, Node::dir(None));
        self.top = Some(top);
    }
}

impl Choice {
    /// A free name even when the dir's policy refuses one: for records of
    /// the authority, which are not refused.
    fn or_rename(self, tx: &Tx<'_>, dir: Id, name: &str) -> Self {
        match self {
            Self::Taken | Self::Replace(_) => {
                tx.free_name(dir, name).map_or(Self::Taken, Self::Free)
            }
            free @ Self::Free(_) => free,
        }
    }
}
