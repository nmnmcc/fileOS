// SPDX-License-Identifier: AGPL-3.0-only

//! Files and dirs that go from one log to another: splits and moves.
//!
//! A `Moved` act takes a node and everything under it out of a log, and an
//! `Adopt` act in the other log brings them in, as they were in the causal
//! past of the `Moved` act. What a node wrote in the old log at the same
//! time has no effect there; its node writes it again in the new log (see
//! [`Log::unsettled`]).

use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Hash, PublicKey};

use crate::entry::{
    Act, AdoptedGrant, AdoptedGroup, Effect, FileKind, Id, Permission, Principal, Resource,
};

use super::{Log, Version, View};

/// A `Moved` act in a log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Move {
    /// The act.
    pub act: Id,
    pub author: PublicKey,
    /// The node that moved, and the log it went to.
    pub node: Id,
    pub to: Hash,
    /// A split: the links to the node stay, and name `to`.
    pub split: bool,
    /// Every file and dir that moved, `node` first. Empty when the act has
    /// no effect.
    pub ids: Vec<Id>,
}

/// One file or dir that a `Moved` act takes out of a log, as it is there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Leaving {
    pub id: Id,
    pub kind: FileKind,
    /// Its newest versions, with their keys in the old log.
    pub heads: Vec<Version>,
    /// The dir it is placed in, among those that leave; none for the node
    /// that moves.
    pub dir: Option<Id>,
}

/// What a move of a node to another log takes: the files and dirs, each
/// after the dir it is in, and the grants to give again there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Leave {
    pub nodes: Vec<Leaving>,
    pub grants: Vec<AdoptedGrant>,
    /// For a split: the groups that the grants name, and the groups those
    /// name or are owned by.
    pub groups: Vec<AdoptedGroup>,
}

/// Something of this node's in a log that a move between logs left
/// unsettled. A node gets each once (see [`Log::unsettled`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Unsettled {
    /// A `Moved` act of this node that has no effect: a move of the same
    /// files at the same time came first, it was made at the same time as
    /// a checkpoint, or the access of its author went at the same time.
    Lost {
        entry: Hash,
        /// The `Moved` act.
        act: Id,
        node: Id,
        to: Hash,
        split: bool,
    },
    /// An `Adopt` act of this node that has no effect, such as one made at
    /// the same time as a checkpoint. What it brings is not here.
    Adopt {
        entry: Hash,
        time: u64,
        acts: Vec<Act>,
    },
    /// Acts of this node to write again on top in the log `to`, because
    /// `node` went there at the same time (or this log goes on there). For
    /// `to` the same as this log, they are written again here. Each act
    /// comes with its ID here.
    Carry {
        entry: Hash,
        to: Hash,
        node: Id,
        /// The `Moved` act. In `to`, the acts wait for the `Adopt` of it.
        moved: Id,
        time: u64,
        acts: Vec<(Id, Act)>,
    },
}

impl Log {
    /// The log this log goes on in, when a `Moved` of its top dir took
    /// effect (two splits of one dir at the same time: this one lost).
    pub fn moved_to(&self) -> Option<Hash> {
        self.now().gone_to(self.top)
    }

    /// The log that a file or dir went to, when a `Moved` act took it out
    /// of this log.
    pub fn moved(&self, id: Id) -> Option<Hash> {
        self.now().gone_to(id)
    }

    /// The live links in `dir` to files and dirs in other logs: (the child,
    /// its log, a place).
    pub fn outside(&self, dir: Id) -> Vec<(Id, Hash, bool)> {
        let view = self.now();
        let mut out: Vec<(Id, Hash, bool)> = self
            .state
            .by_dir
            .get(&dir)
            .into_iter()
            .flatten()
            .map(|&i| &self.state.links[i])
            .filter(|l| view.kind(l.child).is_none() && view.live(l))
            .filter_map(|l| Some((l.child, view.link_log(l)?, l.place)))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Every `Moved` act here.
    pub fn moves(&self) -> Vec<Move> {
        let view = self.now();
        self.state
            .moves
            .iter()
            .map(|m| {
                let mut ids: Vec<Id> = Vec::new();
                if view.counts(m.at) {
                    ids.push(m.node);
                    ids.extend(m.valid.iter().copied().filter(|id| *id != m.node));
                }
                Move {
                    act: m.act,
                    author: self.known[&self.state.order[m.at]].entry.header.author,
                    node: m.node,
                    to: m.to,
                    split: m.split,
                    ids,
                }
            })
            .collect()
    }

    /// Says if `who` acts for the owner of this log now.
    pub fn acts_for_owner(&self, who: Principal) -> bool {
        self.now().acts_as(who, self.owner, 0)
    }

    /// Says if `who` may keep this log: it has `data.keep` or `files.read`
    /// on the top dir. For a log that goes on in another log, as it was
    /// just before the `Moved` act, so that those who kept it learn where
    /// it went.
    pub fn keeps(&self, who: Principal) -> bool {
        let top = Resource::Node(self.top);
        let may = |view: &View<'_>| {
            let target = view.target(&top);
            view.holds(who, Permission::DataKeep, &target)
                || view.holds(who, Permission::FilesRead, &target)
        };
        let view = self.now();
        if view.kind(self.top).is_some() {
            return may(&view);
        }
        self.state
            .moves
            .iter()
            .filter(|m| m.node == self.top && view.counts(m.at))
            .any(|m| may(&self.view_at(Some(m.at), &self.state.valid, None)))
    }

    /// Says if `who` had `permission` on `on` just before the entry `entry`
    /// (in its causal past).
    pub fn may_before(
        &self,
        entry: Hash,
        who: Principal,
        permission: Permission,
        on: &Resource,
    ) -> bool {
        let Some(&at) = self.state.place.get(&entry) else {
            return false;
        };
        let view = self.view_at(Some(at), &self.state.valid, None);
        let target = view.target(on);
        view.holds(who, permission, &target)
    }

    /// Says if an `Adopt` here that counts brought what the `Moved` act
    /// `moved` (of another log) took out.
    pub fn adopted(&self, moved: Id) -> bool {
        let view = self.now();
        self.state.adopts.iter().any(|(at, act, _)| {
            view.counts(*at)
                && matches!(
                    self.known[&act.entry].acts.get(act.index as usize),
                    Some(Act::Adopt { moved: m, .. }) if *m == moved
                )
        })
    }

    /// The grants here that an `Adopt` gave again for the grant `was` of
    /// the old log.
    pub fn adopted_grants(&self, was: Id) -> Vec<Id> {
        let view = self.now();
        let mut out = Vec::new();
        for (at, act, _) in &self.state.adopts {
            if !view.counts(*at) {
                continue;
            }
            if let Some(Act::Adopt { grants, .. }) =
                self.known[&act.entry].acts.get(act.index as usize)
            {
                for (n, g) in grants.iter().enumerate() {
                    let id = super::adopted_grant_id(*act, n);
                    if g.was == was && view.grants().iter().any(|x| x.id == id) {
                        out.push(id);
                    }
                }
            }
        }
        out
    }

    /// What a move of `node` to another log takes now: `node` and every
    /// file and dir under it, each after the dir it is in, and the grants
    /// to give again there. A split takes the grants that cover any of
    /// them (a grant on a dir above `node` goes on `node`); a move takes
    /// only the grants on them, as the rights of what moves come from its
    /// new place. Grants that are not in effect, and grants to groups (a
    /// group is of one log), are left out. `None` when `node` is not here,
    /// or is the top dir.
    pub fn leave(&self, node: Id, split: bool) -> Option<Leave> {
        let view = self.now();
        if node == self.top || view.kind(node).is_none() {
            return None;
        }
        let set = view.moving(node);
        let tree = view.tree();
        let mut nodes = Vec::new();
        let mut todo = vec![node];
        while let Some(id) = todo.pop() {
            let kind = view.kind(id)?;
            let mut heads: Vec<Version> = view.heads(id).into_iter().cloned().collect();
            heads.sort_by_key(|v| v.id);
            nodes.push(Leaving {
                id,
                kind,
                heads,
                dir: if id == node { None } else { view.parent(id) },
            });
            let mut below: Vec<Id> = tree.child_dirs(id).to_vec();
            below.extend_from_slice(tree.child_files(id));
            below.sort();
            todo.extend(below.into_iter().rev());
        }
        let above: BTreeSet<Id> = view.above(node);
        let all = self.grants();
        let adopt = |given: &crate::log::Given, on: Resource| AdoptedGrant {
            was: given.id,
            giver: given.giver,
            to: given.to,
            effect: given.effect,
            permissions: given.permissions.clone(),
            on,
        };
        let mut grants = Vec::new();
        for g in all.iter().filter(|g| g.in_effect) {
            let given = &g.given;
            let Resource::Node(on) = given.on else {
                continue;
            };
            let on = if set.contains(&on) {
                on
            } else if split && above.contains(&on) {
                node
            } else {
                continue;
            };
            grants.push(adopt(given, Resource::Node(on)));
        }
        // A split brings the groups that the grants name, with the grants
        // that make their members: the groups they name, and the groups
        // that own them, too.
        let mut groups: Vec<AdoptedGroup> = Vec::new();
        if split {
            let named = |p: &Principal| match p {
                Principal::Group(g) => Some(*g),
                _ => None,
            };
            let mut todo: Vec<Id> = grants.iter().filter_map(|g| named(&g.to)).collect();
            while let Some(id) = todo.pop() {
                if groups.iter().any(|g| g.id == id) {
                    continue;
                }
                let Some(owner) = view.group_owner(id) else {
                    continue;
                };
                groups.push(AdoptedGroup { id, owner });
                todo.extend(named(&owner));
                for g in all.iter().filter(|g| g.in_effect) {
                    if g.given.on == Resource::Group(id) {
                        grants.push(adopt(&g.given, Resource::Group(id)));
                        todo.extend(named(&g.given.to));
                    }
                }
            }
            groups.sort_by_key(|g| g.id);
        }
        // Denies first, so that one who reads the list sees them.
        grants.sort_by_key(|g| (g.effect != Effect::Deny, g.was));
        Some(Leave {
            nodes,
            grants,
            groups,
        })
    }

    /// The `Vouch` and `Unvouch` acts that show, in a new log, what this
    /// log shows of the identities in `dids`: a vouch proves itself, so
    /// grants to and from them work there at once.
    pub fn vouches_of(&self, dids: &BTreeSet<Hash>) -> Vec<Act> {
        let view = self.now();
        let mut out = Vec::new();
        for did in dids {
            let Some((ops, certs)) = view.identity(*did) else {
                continue;
            };
            for cert in certs {
                out.push(Act::Vouch {
                    ops: ops.clone(),
                    cert,
                });
            }
            for revocation in view.revocations_of(*did) {
                out.push(Act::Unvouch { revocation });
            }
        }
        out
    }

    /// Says if an entry of `author` that takes effect here ends with an
    /// `Again` act that writes the act `old` again (not an `Again` alone).
    pub fn again_in_effect(&self, author: PublicKey, old: Id) -> bool {
        let view = self.now();
        let kept = self
            .state
            .base_again
            .iter()
            .any(|a| a.0 == author && a.1 == old && a.2.is_some());
        kept || self.state.order.iter().enumerate().any(|(i, h)| {
            let k = &self.known[h];
            k.entry.header.author == author
                && k.acts.len() > 1
                && matches!(k.acts.last(), Some(Act::Again { of, .. }) if of.contains(&old))
                && view.counts(i)
        })
    }

    /// The acts of an entry here, when it is here.
    pub fn acts_of(&self, entry: Hash) -> Option<&[Act]> {
        self.known.get(&entry).map(|k| k.acts.as_slice())
    }

    /// The first entry of the log that `node` went to in a split that
    /// counts here: a log of the same owner that took over `node`.
    pub fn split_genesis(&self, node: Id) -> Option<crate::Entry> {
        let view = self.now();
        self.state
            .moves
            .iter()
            .filter(|m| m.split && m.node == node && view.counts(m.at))
            .find_map(
                |m| match self.known[&m.act.entry].acts.get(m.act.index as usize) {
                    Some(Act::Moved {
                        genesis: Some(g), ..
                    }) => Some((**g).clone()),
                    _ => None,
                },
            )
    }

    /// Says if this log has anything that moves between logs can leave
    /// unsettled: a `Moved` or an `Adopt` act.
    pub fn has_moves(&self) -> bool {
        !self.state.moves.is_empty()
            || !self.state.adopts.is_empty()
            || !self.state.base_moves.is_empty()
    }

    /// The acts of `author` that were written again because of a move
    /// between logs at the same time, or could not be, as `Again` acts of
    /// `author` in this log say, with the IDs they have now. An ID written
    /// again in this log maps to its new ID; others map to `None`.
    pub fn written_again(&self, author: PublicKey) -> BTreeMap<Id, Option<Id>> {
        let mut out: BTreeMap<Id, Option<Id>> = BTreeMap::new();
        // Marks from before the base, which a checkpoint keeps.
        for (who, old, new, _, _) in &self.state.base_again {
            if *who == author {
                let slot = out.entry(*old).or_insert(None);
                if slot.is_none() {
                    *slot = *new;
                }
            }
        }
        for (h, k) in &self.known {
            if k.entry.header.author != author {
                continue;
            }
            let Some(Act::Again { of, .. }) = k.acts.last() else {
                continue;
            };
            let others = k.acts.len() - 1;
            for (i, old) in of.iter().enumerate() {
                let new = (others > 0).then_some(Id {
                    entry: *h,
                    index: i as u32,
                });
                let slot = out.entry(*old).or_insert(None);
                if slot.is_none() {
                    *slot = new;
                }
            }
        }
        out
    }

    /// What moves between logs left for `author` to do here, worked out
    /// from the state of this log alone, so a node that starts again finds
    /// it again:
    ///
    /// - its own `Moved` and `Adopt` acts that had no effect;
    /// - for each move that counts, its own acts made at the same time
    ///   (or all of them, when this log goes on in another): those about
    ///   what moved go to the log it went to, the others with no effect
    ///   are written again here.
    ///
    /// Acts that an `Again` act of `author` here names are left out. The
    /// node checks the log they go to for its own `Again` acts too, and
    /// does each thing so that doing it twice changes nothing.
    pub fn unsettled(&self, author: PublicKey) -> Vec<Unsettled> {
        let mut out = Vec::new();
        let n = self.state.order.len();
        let view = self.now();
        let mine = |i: usize| self.known[&self.state.order[i]].entry.header.author == author;
        let done = self.written_again(author);
        for i in (0..n).filter(|&i| mine(i) && !self.state.valid[i]) {
            let h = self.state.order[i];
            let k = &self.known[&h];
            for (index, act) in k.acts.iter().enumerate() {
                match act {
                    Act::Moved { node, to, genesis } => out.push(Unsettled::Lost {
                        entry: h,
                        act: Id {
                            entry: h,
                            index: index as u32,
                        },
                        node: *node,
                        to: *to,
                        split: genesis.is_some(),
                    }),
                    Act::Adopt { .. } => out.push(Unsettled::Adopt {
                        entry: h,
                        time: k.entry.header.time,
                        acts: k.acts.clone(),
                    }),
                    _ => {}
                }
            }
        }
        // Each act once, for the first move it is given for. First the acts
        // that go to another log, for any move; then the others, which are
        // written again here.
        let mut given: BTreeSet<Id> = BTreeSet::new();
        for (pass, m) in [0, 1]
            .into_iter()
            .flat_map(|pass| self.state.moves.iter().map(move |m| (pass, m)))
        {
            if !view.counts(m.at) {
                continue;
            }
            let same_time = |i: usize| {
                i != m.at && !self.state.past[i].has(m.at) && !self.state.past[m.at].has(i)
            };
            let above: BTreeSet<Id> = if m.split {
                let at = self.view_at(Some(m.at), &self.state.valid, None);
                at.above(m.node)
                    .into_iter()
                    .filter(|d| *d != m.node)
                    .collect()
            } else {
                BTreeSet::new()
            };
            let whole = m.node == self.top;
            for i in (0..n).filter(|&i| mine(i) && i != m.at && (whole || same_time(i))) {
                let h = self.state.order[i];
                let k = &self.known[&h];
                let valid = self.state.valid[i];
                let stale = self.state.stale[i];
                let mut there = Vec::new();
                let mut here = Vec::new();
                for (index, act) in k.acts.iter().enumerate() {
                    let id = Id {
                        entry: h,
                        index: index as u32,
                    };
                    if done.contains_key(&id) || given.contains(&id) {
                        continue;
                    }
                    if whole {
                        if carried(act) {
                            there.push((id, act.clone()));
                        }
                        continue;
                    }
                    let about = view.act_touches(act, m.node, &m.valid).is_some();
                    let grant_on = |grant: &Id| {
                        self.state
                            .gives
                            .iter()
                            .find(|g| g.given.id == *grant)
                            .and_then(|g| match g.given.on {
                                Resource::Node(on) => Some(on),
                                Resource::Group(_) => None,
                            })
                    };
                    match act {
                        _ if !valid && about && carried(act) => there.push((id, act.clone())),
                        // A take-back of access that reached what moved:
                        // the adopted grant is there again.
                        Act::Take { grant }
                            if grant_on(grant)
                                .is_some_and(|on| m.valid.contains(&on) || above.contains(&on)) =>
                        {
                            there.push((id, act.clone()));
                        }
                        // A grant on a dir above a dir that got its own log
                        // at the same time: it reaches the dir there too.
                        Act::Give {
                            on: Resource::Node(on),
                            ..
                        } if valid && above.contains(on) => there.push((id, act.clone())),
                        _ if !valid && !stale && !about => {
                            if let Some(again) = self.again(act) {
                                here.push((id, again));
                            }
                        }
                        _ => {}
                    }
                }
                if pass == 0 {
                    here.clear();
                } else {
                    there.clear();
                }
                given.extend(there.iter().chain(&here).map(|(id, _)| *id));
                let time = k.entry.header.time;
                if !there.is_empty() {
                    out.push(Unsettled::Carry {
                        entry: h,
                        to: m.to,
                        node: m.node,
                        moved: m.act,
                        time,
                        acts: there,
                    });
                }
                if !here.is_empty() {
                    out.push(Unsettled::Carry {
                        entry: h,
                        to: self.id,
                        node: m.node,
                        moved: m.act,
                        time,
                        acts: here,
                    });
                }
            }
        }
        // Moves from before the base: the entries are gone, so every own
        // entry with no effect that is about what they took goes there
        // (such an entry was made at the same time as the checkpoint).
        let mut base: BTreeMap<Id, (Hash, Id, BTreeSet<Id>)> = BTreeMap::new();
        for (id, to, act, node, _) in &self.state.base_moves {
            base.entry(*act)
                .or_insert_with(|| (*to, *node, BTreeSet::new()))
                .2
                .insert(*id);
        }
        for (act_id, (to, node, ids)) in &base {
            let whole = *node == self.top;
            for i in (0..n).filter(|&i| mine(i) && !self.state.valid[i]) {
                let h = self.state.order[i];
                let k = &self.known[&h];
                let mut there = Vec::new();
                for (index, act) in k.acts.iter().enumerate() {
                    let id = Id {
                        entry: h,
                        index: index as u32,
                    };
                    if done.contains_key(&id) || given.contains(&id) || !carried(act) {
                        continue;
                    }
                    if whole || view.act_touches(act, *node, ids).is_some() {
                        there.push((id, act.clone()));
                    }
                }
                given.extend(there.iter().map(|(id, _)| *id));
                if !there.is_empty() {
                    out.push(Unsettled::Carry {
                        entry: h,
                        to: *to,
                        node: *node,
                        moved: *act_id,
                        time: k.entry.header.time,
                        acts: there,
                    });
                }
            }
        }
        out
    }
}

/// Says if `act` is one that is written again in another log: not the
/// acts of the log itself (its first entry, moves, keys, devices,
/// checkpoints), which that log has of its own.
fn carried(act: &Act) -> bool {
    matches!(
        act,
        Act::Create { .. }
            | Act::Change { .. }
            | Act::Link { .. }
            | Act::Unlink { .. }
            | Act::Give { .. }
            | Act::Take { .. }
    )
}
