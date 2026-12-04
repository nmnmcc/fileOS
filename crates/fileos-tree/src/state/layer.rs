// SPDX-License-Identifier: AGPL-3.0-only

//! A copy-on-write layer over the maps of a [`State`]: [`take`] works on
//! it and drops it, and [`apply`] puts it into the state. Only what an act
//! changes is copied, so judging a change does not copy the tree.
//!
//! [`take`]: crate::rules::take
//! [`apply`]: crate::rules::apply

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::iter::Peekable;
use std::ops::Bound;

use fileos_core::{Hash, PublicKey};

use super::{Account, AppPassword, Child, Device, Grant, Group, Node, Passkey, State};
use crate::entry::{Conflicts, Id, Pos, Principal, Resource, Retention};
use crate::keys::Wrapped;

/// The changes to one map: `None` takes a key out.
#[derive(Debug)]
pub(crate) struct Layer<K, V> {
    map: BTreeMap<K, Option<V>>,
}

impl<K, V> Default for Layer<K, V> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone, V: Clone> Layer<K, V> {
    pub(crate) fn get<'a>(&'a self, base: &'a BTreeMap<K, V>, key: &K) -> Option<&'a V> {
        match self.map.get(key) {
            Some(v) => v.as_ref(),
            None => base.get(key),
        }
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.map.insert(key, Some(value));
    }

    pub(crate) fn remove(&mut self, base: &BTreeMap<K, V>, key: &K) -> Option<V> {
        let old = self.get(base, key).cloned();
        if old.is_some() {
            self.map.insert(key.clone(), None);
        }
        old
    }

    /// The value to change, copied into the layer first.
    pub(crate) fn get_mut<'a>(&'a mut self, base: &BTreeMap<K, V>, key: &K) -> Option<&'a mut V> {
        if !self.map.contains_key(key) {
            let v = base.get(key)?.clone();
            self.map.insert(key.clone(), Some(v));
        }
        self.map.get_mut(key)?.as_mut()
    }

    /// The entries from `start` on, in order, with the changes in.
    pub(crate) fn from<'a>(
        &'a self,
        base: &'a BTreeMap<K, V>,
        start: Bound<K>,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + 'a {
        Merge {
            a: base.range((start.clone(), Bound::Unbounded)).peekable(),
            b: self.map.range((start, Bound::Unbounded)).peekable(),
        }
    }

    pub(crate) fn commit(self, base: &mut BTreeMap<K, V>) {
        for (k, v) in self.map {
            match v {
                Some(v) => {
                    base.insert(k, v);
                }
                None => {
                    base.remove(&k);
                }
            }
        }
    }
}

/// Two sorted iterators as one: the layer wins.
struct Merge<A: Iterator, B: Iterator> {
    a: Peekable<A>,
    b: Peekable<B>,
}

impl<'a, K: Ord + 'a, V: 'a, A, B> Iterator for Merge<A, B>
where
    A: Iterator<Item = (&'a K, &'a V)>,
    B: Iterator<Item = (&'a K, &'a Option<V>)>,
{
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let order = match (self.a.peek(), self.b.peek()) {
                (None, None) => return None,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some((ka, _)), Some((kb, _))) => ka.cmp(kb),
            };
            if order == Ordering::Less {
                return self.a.next();
            }
            if order == Ordering::Equal {
                self.a.next();
            }
            if let (k, Some(v)) = self.b.next()? {
                return Some((k, v));
            }
        }
    }
}

/// The lowest ID, to start a range at.
pub(crate) const ID_MIN: Id = Id {
    entry: Hash([0; 32]),
    index: 0,
};

/// A state with changes on top that are not in it yet.
#[derive(Debug)]
pub(crate) struct Tx<'s> {
    pub(crate) base: &'s State,
    pub(crate) top: Option<Id>,
    pub(crate) l: Layers,
}

/// The changes of a [`Tx`], one layer for each map that acts change.
#[derive(Debug, Default)]
pub(crate) struct Layers {
    pub(crate) nodes: Layer<Id, Node>,
    pub(crate) names: Layer<(Id, String), Child>,
    pub(crate) trash: Layer<Id, u64>,
    pub(crate) grants: Layer<Id, Grant>,
    pub(crate) grants_on: Layer<(Resource, Id), ()>,
    pub(crate) grants_to: Layer<(Principal, Id), ()>,
    pub(crate) groups: Layer<Id, Group>,
    pub(crate) members_of: Layer<(Principal, Id), ()>,
    pub(crate) quotas: Layer<Resource, u64>,
    pub(crate) account_bytes: Layer<Id, u64>,
    pub(crate) retention: Layer<Id, Retention>,
    pub(crate) policies: Layer<Id, Conflicts>,
    pub(crate) changed: Layer<Id, Pos>,
    pub(crate) makes: Layer<Hash, (Principal, u64)>,
    pub(crate) make_order: Layer<u64, Hash>,
    pub(crate) accounts: Layer<Id, Account>,
    pub(crate) devices: Layer<PublicKey, Device>,
    pub(crate) passkeys: Layer<Hash, Passkey>,
    pub(crate) app_passwords: Layer<Id, AppPassword>,
    pub(crate) wraps: Layer<Id, Wrapped>,
}

/// Read, write and remove for one map of the state, through its layer.
macro_rules! table {
    ($field:ident, $get:ident, $get_mut:ident, $put:ident, $del:ident, $k:ty, $v:ty) => {
        #[allow(
            dead_code,
            reason = "made the same for every map; not every map uses all four"
        )]
        impl Tx<'_> {
            pub(crate) fn $get(&self, key: &$k) -> Option<&$v> {
                self.l.$field.get(&self.base.$field, key)
            }

            pub(crate) fn $get_mut(&mut self, key: &$k) -> Option<&mut $v> {
                self.l.$field.get_mut(&self.base.$field, key)
            }

            pub(crate) fn $put(&mut self, key: $k, value: $v) {
                self.l.$field.insert(key, value);
            }

            pub(crate) fn $del(&mut self, key: &$k) -> Option<$v> {
                self.l.$field.remove(&self.base.$field, key)
            }
        }
    };
}

table!(nodes, node, node_mut, put_node, del_node, Id, Node);
table!(
    names,
    name_entry,
    name_entry_mut,
    put_name_entry,
    del_name_entry,
    (Id, String),
    Child
);
table!(
    trash,
    trashed_at,
    trashed_at_mut,
    put_trash,
    del_trash,
    Id,
    u64
);
table!(grants, grant, grant_mut, put_grant, del_grant, Id, Grant);
table!(
    grants_on,
    grant_on,
    grant_on_mut,
    put_grant_on,
    del_grant_on,
    (Resource, Id),
    ()
);
table!(
    grants_to,
    grant_to,
    grant_to_mut,
    put_grant_to,
    del_grant_to,
    (Principal, Id),
    ()
);
table!(groups, group, group_mut, put_group, del_group, Id, Group);
table!(
    members_of,
    member_of,
    member_of_mut,
    put_member_of,
    del_member_of,
    (Principal, Id),
    ()
);
table!(
    quotas, quota, quota_mut, put_quota, del_quota, Resource, u64
);
table!(
    account_bytes,
    account_used,
    account_used_mut,
    put_account_used,
    del_account_used,
    Id,
    u64
);
table!(
    retention,
    retention_set,
    retention_set_mut,
    put_retention,
    del_retention,
    Id,
    Retention
);
table!(
    policies,
    policy_set,
    policy_set_mut,
    put_policy,
    del_policy,
    Id,
    Conflicts
);
table!(
    changed,
    changed_at,
    changed_at_mut,
    put_changed,
    del_changed,
    Id,
    Pos
);
table!(
    makes,
    make,
    make_mut,
    put_make,
    del_make,
    Hash,
    (Principal, u64)
);
table!(
    make_order,
    make_at,
    make_at_mut,
    put_make_at,
    del_make_at,
    u64,
    Hash
);
table!(
    accounts,
    account,
    account_mut,
    put_account,
    del_account,
    Id,
    Account
);
table!(
    devices, device, device_mut, put_device, del_device, PublicKey, Device
);
table!(
    passkeys,
    passkey,
    passkey_mut,
    put_passkey,
    del_passkey,
    Hash,
    Passkey
);
table!(
    app_passwords,
    app_password,
    app_password_mut,
    put_app_password,
    del_app_password,
    Id,
    AppPassword
);
table!(wraps, wrap, wrap_mut, put_wrap, del_wrap, Id, Wrapped);

impl<'s> Tx<'s> {
    /// The state with no changes on top yet.
    pub(crate) fn new(base: &'s State) -> Self {
        Self {
            base,
            top: base.top,
            l: Layers::default(),
        }
    }

    /// The accounts, by ID.
    pub(crate) fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.l
            .accounts
            .from(&self.base.accounts, Bound::Unbounded)
            .map(|(_, a)| a)
    }

    /// The groups that list `member`.
    pub(crate) fn groups_listing(&self, member: Principal) -> impl Iterator<Item = Id> + '_ {
        self.l
            .members_of
            .from(&self.base.members_of, Bound::Included((member, ID_MIN)))
            .take_while(move |((p, _), ())| *p == member)
            .map(|((_, g), ())| *g)
    }

    /// The IDs of the grants on `on`.
    pub(crate) fn grants_on(&self, on: Resource) -> impl Iterator<Item = Id> + '_ {
        self.l
            .grants_on
            .from(&self.base.grants_on, Bound::Included((on, ID_MIN)))
            .take_while(move |((r, _), ())| *r == on)
            .map(|((_, g), ())| *g)
    }

    /// The IDs of the grants to `to`.
    pub(crate) fn grants_to(&self, to: Principal) -> impl Iterator<Item = Id> + '_ {
        self.l
            .grants_to
            .from(&self.base.grants_to, Bound::Included((to, ID_MIN)))
            .take_while(move |((p, _), ())| *p == to)
            .map(|((_, g), ())| *g)
    }

    /// What is in the trash, with the time each went there.
    pub(crate) fn trash_items(&self) -> impl Iterator<Item = (Id, u64)> + '_ {
        self.l
            .trash
            .from(&self.base.trash, Bound::Unbounded)
            .map(|(id, t)| (*id, *t))
    }

    /// The makes first used before the record `seq`, oldest first.
    pub(crate) fn makes_before(&self, seq: u64) -> impl Iterator<Item = (u64, Hash)> + '_ {
        self.l
            .make_order
            .from(&self.base.make_order, Bound::Unbounded)
            .take_while(move |(at, _)| **at < seq)
            .map(|(at, make)| (*at, *make))
    }

    /// The entries of `dir` (places and references), by name key.
    pub(crate) fn entries(&self, dir: Id) -> impl Iterator<Item = (&str, &Child)> + '_ {
        self.l
            .names
            .from(&self.base.names, Bound::Included((dir, String::new())))
            .take_while(move |((d, _), _)| *d == dir)
            .map(|((_, key), child)| (key.as_str(), child))
    }

    /// The changes, to put into the state.
    pub(crate) fn into_layers(self) -> (Option<Id>, Layers) {
        (self.top, self.l)
    }
}

impl State {
    /// Puts the changes of a [`Tx`] into the state.
    pub(crate) fn absorb(&mut self, (top, l): (Option<Id>, Layers)) {
        self.top = top;
        l.nodes.commit(&mut self.nodes);
        l.names.commit(&mut self.names);
        l.trash.commit(&mut self.trash);
        l.grants.commit(&mut self.grants);
        l.grants_on.commit(&mut self.grants_on);
        l.grants_to.commit(&mut self.grants_to);
        l.groups.commit(&mut self.groups);
        l.members_of.commit(&mut self.members_of);
        l.quotas.commit(&mut self.quotas);
        l.account_bytes.commit(&mut self.account_bytes);
        l.retention.commit(&mut self.retention);
        l.policies.commit(&mut self.policies);
        l.changed.commit(&mut self.changed);
        l.makes.commit(&mut self.makes);
        l.make_order.commit(&mut self.make_order);
        l.accounts.commit(&mut self.accounts);
        l.devices.commit(&mut self.devices);
        l.passkeys.commit(&mut self.passkeys);
        l.app_passwords.commit(&mut self.app_passwords);
        l.wraps.commit(&mut self.wraps);
    }
}
