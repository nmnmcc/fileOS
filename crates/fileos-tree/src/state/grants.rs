// SPDX-License-Identifier: AGPL-3.0-only

//! Who may do what: grants, groups and accounts.
//!
//! The rules come from the grant engine of `fileos-dir`:
//!
//! - A deny wins over every allow.
//! - A grant gives only what its giver still holds. So taking back a grant
//!   takes back every grant given on from it, with no more work.
//! - Loops of givers are cut: a check that is under way gives nothing.
//! - Groups nest at most [`DEPTH`] deep.
//! - An admin account holds every permission everywhere, so the admin never
//!   loses access.
//! - A grant to an account is for every device of it that is not taken
//!   back, while the account is on. [`Principal::Key`] is for keys that are
//!   not devices, such as app keys.
//! - An account holds everything in its home dir (a deny still wins), and
//!   the owner of a group holds everything on the group.
//! - The members of a group (in [`Act::Group`](crate::entry::Act::Group))
//!   and those given `member` on it are in it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use fileos_core::PublicKey;

use super::layer::Tx;
use crate::entry::{Effect, Id, Permission, Principal, Resource};

/// The most steps of givers and groups in one check.
pub(crate) const DEPTH: u32 = 12;

/// What a permission is checked against.
#[derive(Clone, Debug)]
pub(crate) enum Target {
    /// A file or dir, with itself and every dir above it.
    Node(Id, BTreeSet<Id>),
    Group(Id),
    Account(Id),
}

impl Target {
    /// The ID that a [`Refusal::Denied`](crate::outcome::Refusal::Denied)
    /// names.
    pub(crate) fn id(&self) -> Id {
        match self {
            Self::Node(id, _) | Self::Group(id) | Self::Account(id) => *id,
        }
    }
}

/// One check under way: who, the permission, and on what.
type Check = (Principal, Permission, Id);

/// One run of the grant engine on a state, with the checks under way.
struct Engine<'a, 's> {
    tx: &'a Tx<'s>,
    chain: RefCell<Vec<Check>>,
}

impl Tx<'_> {
    pub(crate) fn target(&self, on: &Resource) -> Target {
        match on {
            Resource::Node(id) => {
                let mut above: BTreeSet<Id> = self.above(id).into_iter().collect();
                above.insert(*id);
                Target::Node(*id, above)
            }
            Resource::Group(id) => Target::Group(*id),
            Resource::Account(id) => Target::Account(*id),
        }
    }

    /// Says if `who` holds `permission` on `target`.
    pub(crate) fn holds(&self, who: Principal, permission: Permission, target: &Target) -> bool {
        Engine::new(self).holds_inner(who, permission, target, 0)
    }

    /// Says if `who` acts as `as_`: it is `as_`, a device of the account
    /// `as_`, or in the group `as_`.
    pub(crate) fn acts_as(&self, who: Principal, as_: Principal) -> bool {
        Engine::new(self).acts_as(who, as_, 0)
    }

    /// Says if `who` acts as an admin account that is on.
    pub(crate) fn is_admin(&self, who: Principal) -> bool {
        self.valid(who)
            && self
                .accounts()
                .any(|a| a.admin && !a.off && self.is_account(who, a.id))
    }

    /// Says if `who` is the account `account`, or one of its devices that
    /// is not taken back, while the account is on.
    pub(crate) fn is_account(&self, who: Principal, account: Id) -> bool {
        if self.account(&account).is_none_or(|a| a.off) {
            return false;
        }
        match who {
            Principal::Account(a) => a == account,
            Principal::Key(k) => self
                .device(&k)
                .is_some_and(|d| d.account == account && !d.taken_back),
            Principal::Group(_) => false,
        }
    }

    /// Says if `who` can act at all: a device that is taken back, an
    /// account that is off, and a group that is not there act for nothing.
    pub(crate) fn valid(&self, who: Principal) -> bool {
        match who {
            Principal::Key(k) => self
                .device(&k)
                .is_none_or(|d| !d.taken_back && self.account(&d.account).is_some_and(|a| !a.off)),
            Principal::Account(a) => self.account(&a).is_some_and(|a| !a.off),
            Principal::Group(g) => self.group(&g).is_some(),
        }
    }

    /// Says if a key that is not a device is known: it has a grant, or a
    /// group lists it.
    pub(crate) fn known_key(&self, key: PublicKey) -> bool {
        let who = Principal::Key(key);
        self.grants_to(who).next().is_some() || self.groups_listing(who).next().is_some()
    }

    /// Says if a grant has effect now: its giver still holds what it gives.
    pub(crate) fn in_effect(&self, grant: &Id) -> bool {
        let Some(g) = self.grant(grant) else {
            return false;
        };
        let target = self.target(&g.on);
        let engine = Engine::new(self);
        engine.holds_inner(g.giver, Permission::AccessGive, &target, 1)
            && (g.effect == Effect::Deny
                || g.permissions
                    .iter()
                    .all(|p| engine.holds_inner(g.giver, *p, &target, 1)))
    }
}

impl<'a, 's> Engine<'a, 's> {
    fn new(tx: &'a Tx<'s>) -> Self {
        Self {
            tx,
            chain: RefCell::new(Vec::new()),
        }
    }

    fn holds_inner(
        &self,
        who: Principal,
        permission: Permission,
        target: &Target,
        depth: u32,
    ) -> bool {
        // A check that is under way gives nothing: a loop of givers can
        // only add steps, and any way through a loop is also a way without
        // it.
        let check = (who, permission, target.id());
        if self.chain.borrow().contains(&check) {
            return false;
        }
        self.chain.borrow_mut().push(check);
        let out = self.holds_step(who, permission, target, depth);
        self.chain.borrow_mut().pop();
        out
    }

    fn holds_step(
        &self,
        who: Principal,
        permission: Permission,
        target: &Target,
        depth: u32,
    ) -> bool {
        let tx = self.tx;
        if depth > DEPTH || !tx.valid(who) {
            return false;
        }
        if tx.is_admin(who) {
            return true;
        }
        let mut allowed = false;
        let mut denied = false;
        let mut on: Vec<Resource> = Vec::new();
        match target {
            Target::Node(_, above) => {
                // An account holds everything in its home dir.
                allowed = tx
                    .accounts()
                    .any(|a| above.contains(&a.home) && tx.is_account(who, a.id));
                on.extend(above.iter().map(|n| Resource::Node(*n)));
            }
            Target::Group(g) => {
                let Some(group) = tx.group(g) else {
                    return false;
                };
                if self.acts_as(who, group.owner, depth) {
                    return true;
                }
                if permission == Permission::Member {
                    allowed = group.members.iter().any(|m| self.acts_as(who, *m, depth));
                }
                on.push(Resource::Group(*g));
            }
            Target::Account(a) => return tx.is_account(who, *a),
        }
        for resource in on {
            for id in tx.grants_on(resource) {
                let Some(g) = tx.grant(&id) else {
                    continue;
                };
                if !g.permissions.contains(&permission)
                    || (g.effect == Effect::Allow && allowed)
                    || !self.acts_as(who, g.to, depth)
                {
                    continue;
                }
                // A grant gives only what its giver still holds.
                let giver = self.holds_inner(g.giver, Permission::AccessGive, target, depth + 1)
                    && (g.effect == Effect::Deny
                        || self.holds_inner(g.giver, permission, target, depth + 1));
                if giver {
                    match g.effect {
                        Effect::Allow => allowed = true,
                        Effect::Deny => denied = true,
                    }
                }
                if denied {
                    return false;
                }
            }
        }
        allowed && !denied
    }

    fn acts_as(&self, who: Principal, as_: Principal, depth: u32) -> bool {
        who == as_
            || match as_ {
                Principal::Account(a) => self.tx.is_account(who, a),
                Principal::Group(g) => {
                    self.holds_inner(who, Permission::Member, &Target::Group(g), depth + 1)
                }
                Principal::Key(_) => false,
            }
    }
}

/// The most answers the read cache keeps. When it is full it is emptied.
const CACHE_MAX: usize = 1 << 16;

/// Answers of [`State::may_read`](super::State::may_read), kept until the
/// next record that can change them (a grant, a group, a device or an
/// account, or a move). It is not part of the state: it is not encoded,
/// not compared, and a copy of the state starts with an empty one.
#[derive(Default)]
pub(crate) struct ReadCache(Mutex<BTreeMap<(Principal, Id), bool>>);

impl ReadCache {
    pub(crate) fn get(&self, key: &(Principal, Id)) -> Option<bool> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .copied()
    }

    pub(crate) fn put(&self, key: (Principal, Id), value: bool) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= CACHE_MAX {
            map.clear();
        }
        map.insert(key, value);
    }

    pub(crate) fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl Clone for ReadCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for ReadCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ReadCache {}

impl std::fmt::Debug for ReadCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReadCache({})", self.len())
    }
}
