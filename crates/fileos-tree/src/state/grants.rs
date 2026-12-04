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
//! - The work is limited. Steps are spent on each check, dir, grant and
//!   member of a group that the engine looks at, about by the time each
//!   takes. One check by itself does at most
//!   [`STEPS`] steps; all the checks of one change together do at most
//!   [`CHANGE_STEPS`]. A check that needs more gives `false`, and `take`
//!   refuses a change that needs more with
//!   [`Refusal::TooLarge`](crate::outcome::Refusal::TooLarge). So groups
//!   and grants that one account makes cannot make the authority slow:
//!   the time of a check, and of a change, has a fixed upper limit.
//! - Answers are kept in a [`Budget`]: for the rest of a check, and in
//!   `take` for the rest of the change, until an act changes grants,
//!   groups, accounts, devices or places. So a group that is met on many
//!   ways, or by many acts, is checked once.
//! - An admin account holds every permission everywhere, so the admin never
//!   loses access.
//! - A grant to an account is for every device of it that is not taken
//!   back, while the account is on. [`Principal::Key`] is for keys that are
//!   not devices, such as app keys.
//! - An account holds everything in its home dir (a deny still wins), and
//!   the owner of a group holds everything on the group.
//! - The members of a group (in [`Act::Group`](crate::entry::Act::Group))
//!   and those given `member` on it are in it.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Mutex, PoisonError};

use fileos_core::PublicKey;

use super::Account;
use super::layer::Tx;
use crate::entry::{Effect, Id, Permission, Principal, Resource};

/// The most steps of givers and groups in one check.
pub(crate) const DEPTH: u32 = 12;

/// The most members of one group. More people fit in groups in groups.
pub(crate) const MEMBERS_MAX: usize = 1024;

/// The most steps of one check by itself, as in
/// [`State::may`](super::State::may). Checks of real trees and groups take
/// some tens of steps; a step is some nanoseconds, so this is at most some
/// milliseconds.
pub(crate) const STEPS: u32 = 1 << 20;

/// The most steps of all the checks of one change: some tens of
/// milliseconds at most, about what the other work of a large change takes.
pub(crate) const CHANGE_STEPS: u32 = 1 << 24;

/// What a step costs, by what the engine looks at, so that the steps of a
/// budget are about the same time whatever they are spent on (measured in
/// a release build: about 2 ns for a member of a group, 30 ns for a grant,
/// 60 ns for a check with its lookups).
const MEMBER_COST: u32 = 1;
const DIR_COST: u32 = 4;
const GRANT_COST: u32 = 16;
const CHECK_COST: u32 = 32;

/// The most answers a [`Budget`] keeps. When it is full it is emptied.
const KEPT_MAX: usize = 1 << 16;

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

/// The work of the grant engine for one check, or for all the checks of
/// one change: the steps it took and the answers it keeps.
///
/// An answer is kept only when it does not hang on a check that was under
/// way (see [`Engine`]), so it holds for later checks on the same state.
/// The owner calls [`Budget::forget`] when the state changes in a way that
/// can change answers.
pub(crate) struct Budget {
    kept: RefCell<BTreeMap<(Check, u32), bool>>,
    steps: Cell<u32>,
    limit: u32,
}

impl Budget {
    /// A budget of `limit` steps.
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            kept: RefCell::new(BTreeMap::new()),
            steps: Cell::new(0),
            limit,
        }
    }

    /// Says if all the steps are used. A check that is not done gives
    /// nothing: its answer is then `false`.
    pub(crate) fn spent(&self) -> bool {
        self.steps.get() > self.limit
    }

    /// Forgets the kept answers, after a change to grants, groups,
    /// accounts, devices or places. The steps taken stay taken.
    pub(crate) fn forget(&self) {
        self.kept.borrow_mut().clear();
    }

    /// Takes `cost` steps. `false` when there are no more.
    fn step(&self, cost: u32) -> bool {
        self.steps.set(self.steps.get().saturating_add(cost));
        !self.spent()
    }

    fn get(&self, key: &(Check, u32)) -> Option<bool> {
        self.kept.borrow().get(key).copied()
    }

    fn keep(&self, key: (Check, u32), answer: bool) {
        let mut kept = self.kept.borrow_mut();
        if kept.len() >= KEPT_MAX {
            kept.clear();
        }
        kept.insert(key, answer);
    }
}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Budget({} of {} steps, {} kept)",
            self.steps.get(),
            self.limit,
            self.kept.borrow().len()
        )
    }
}

/// One check of the grant engine on a state, with the checks under way.
struct Engine<'a, 's> {
    tx: &'a Tx<'s>,
    budget: &'a Budget,
    chain: RefCell<Vec<Check>>,
    /// The lowest place in the chain that a cut went to, in the check
    /// under way. An answer is kept only when no check above it in the
    /// chain was cut in it, so it does not depend on the checks that are
    /// under way.
    low: Cell<usize>,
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

    /// Says if `who` holds `permission` on `target`, in a check by itself.
    pub(crate) fn holds(&self, who: Principal, permission: Permission, target: &Target) -> bool {
        self.holds_in(&Budget::new(STEPS), who, permission, target)
    }

    /// Says if `who` holds `permission` on `target`, with the steps and
    /// kept answers of `budget`.
    pub(crate) fn holds_in(
        &self,
        budget: &Budget,
        who: Principal,
        permission: Permission,
        target: &Target,
    ) -> bool {
        let engine = Engine::new(self, budget);
        engine.holds_inner(who, permission, target, 0) && !budget.spent()
    }

    /// Says if `who` acts as `as_`: it is `as_`, a device of the account
    /// `as_`, or in the group `as_`.
    pub(crate) fn acts_as(&self, who: Principal, as_: Principal) -> bool {
        self.acts_as_in(&Budget::new(STEPS), who, as_)
    }

    /// [`Tx::acts_as`] with the steps and kept answers of `budget`.
    pub(crate) fn acts_as_in(&self, budget: &Budget, who: Principal, as_: Principal) -> bool {
        let engine = Engine::new(self, budget);
        engine.acts_as(who, as_, 0) && !budget.spent()
    }

    /// The account that `who` acts for, while it is on: the account itself,
    /// or the account of a device that is not taken back.
    pub(crate) fn account_for(&self, who: Principal) -> Option<&Account> {
        let id = match who {
            Principal::Account(a) => a,
            Principal::Key(k) => {
                let device = self.device(&k)?;
                if device.taken_back {
                    return None;
                }
                device.account
            }
            Principal::Group(_) => return None,
        };
        self.account(&id).filter(|a| !a.off)
    }

    /// Says if `who` acts as an admin account that is on.
    pub(crate) fn is_admin(&self, who: Principal) -> bool {
        self.account_for(who).is_some_and(|a| a.admin)
    }

    /// Says if `who` is the account `account`, or one of its devices that
    /// is not taken back, while the account is on.
    pub(crate) fn is_account(&self, who: Principal, account: Id) -> bool {
        self.account_for(who).is_some_and(|a| a.id == account)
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
        let budget = Budget::new(STEPS);
        let engine = Engine::new(self, &budget);
        engine.holds_inner(g.giver, Permission::AccessGive, &target, 1)
            && (g.effect == Effect::Deny
                || g.permissions
                    .iter()
                    .all(|p| engine.holds_inner(g.giver, *p, &target, 1)))
            && !budget.spent()
    }
}

impl<'a, 's> Engine<'a, 's> {
    fn new(tx: &'a Tx<'s>, budget: &'a Budget) -> Self {
        Self {
            tx,
            budget,
            chain: RefCell::new(Vec::new()),
            low: Cell::new(usize::MAX),
        }
    }

    fn holds_inner(
        &self,
        who: Principal,
        permission: Permission,
        target: &Target,
        depth: u32,
    ) -> bool {
        if !self.budget.step(CHECK_COST) {
            return false;
        }
        // A check that is under way gives nothing: a loop of givers can
        // only add steps, and any way through a loop is also a way without
        // it.
        let check = (who, permission, target.id());
        let place = self.chain.borrow().iter().position(|c| *c == check);
        if let Some(place) = place {
            self.low.set(self.low.get().min(place));
            return false;
        }
        if let Some(answer) = self.budget.get(&(check, depth)) {
            return answer;
        }
        let me = self.chain.borrow().len();
        self.chain.borrow_mut().push(check);
        let outer = self.low.replace(usize::MAX);
        let out = self.holds_step(who, permission, target, depth);
        self.chain.borrow_mut().pop();
        let low = self.low.get();
        // Keep the answer when every cut in it went to this check or to a
        // check in it: then it does not hang on a check above it.
        if low >= me && !self.budget.spent() {
            self.budget.keep((check, depth), out);
        }
        self.low.set(outer.min(low));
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
                allowed = tx.account_for(who).is_some_and(|a| above.contains(&a.home));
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
                    allowed = self.listed(who, *g, &group.members, depth);
                }
                on.push(Resource::Group(*g));
            }
            Target::Account(a) => return tx.is_account(who, *a),
        }
        for resource in on {
            if !self.budget.step(DIR_COST) {
                return false;
            }
            for id in tx.grants_on(resource) {
                if !self.budget.step(GRANT_COST) {
                    return false;
                }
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

    /// Says if `who` is listed in the group `group`, with `members`: itself
    /// or its account by the index, else through a group in it.
    fn listed(&self, who: Principal, group: Id, members: &[Principal], depth: u32) -> bool {
        let tx = self.tx;
        if tx.member_of(&(who, group)).is_some()
            || tx
                .account_for(who)
                .is_some_and(|a| tx.member_of(&(Principal::Account(a.id), group)).is_some())
        {
            return true;
        }
        for m in members {
            if !self.budget.step(MEMBER_COST) {
                return false;
            }
            if matches!(m, Principal::Group(_)) && self.acts_as(who, *m, depth) {
                return true;
            }
        }
        false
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
