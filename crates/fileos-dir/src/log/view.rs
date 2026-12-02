// SPDX-License-Identifier: AGPL-3.0-only

//! Looks up files, dirs and grants at one point in the causal graph.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Bytes, Error, Hash, PublicKey};
use fileos_id::{NodeCert, NodeRevocation, Op as DidOp};

use crate::crypto::{For, Key, Wrapped};
use crate::entry::{
    Act, Content, Effect, Entry, FileKind, Id, KeyRef, Permission, Principal, Resource, Retention,
    Sealed, good_name,
};

use super::{BASE, Given, Lnk, Log, State, Summary, Tree, Ver, Version};

/// What a permission is checked against.
#[derive(Clone, Debug)]
pub(super) enum Target {
    /// A file or a dir, with itself and every dir above it at that point.
    Node(Id, BTreeSet<Id>),
    /// A group: who is in it, and who manages it.
    Group(Id),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node(id, ..) => write!(f, "{id}"),
            Self::Group(id) => write!(f, "group {id}"),
        }
    }
}

/// Says if a grant on `on` reaches `target`: grants follow the tree, never
/// references.
fn covers(on: &Resource, target: &Target) -> bool {
    match (on, target) {
        (Resource::Node(n), Target::Node(_, above)) => above.contains(n),
        (Resource::Group(a), Target::Group(b)) => a == b,
        _ => false,
    }
}

/// A point in the graph to check at, and which entries count there.
pub(super) struct View<'s> {
    pub(super) log: &'s Log,
    pub(super) state: &'s State,
    /// The entry being checked; `None` means after every entry.
    pub(super) at: Option<usize>,
    /// Which entries have effect, as far as they are known.
    pub(super) valid: &'s [bool],
    /// In step 3: the results of step 1, for takes that are concurrent.
    pub(super) causal: Option<&'s [bool]>,
    /// The tree at this point, when it is known already.
    pub(super) known_tree: Option<&'s Tree>,
    /// The tree at this point, once worked out.
    pub(super) tree: OnceCell<Tree>,
    /// The checks of `holds_inner` under way, to cut loops of givers.
    pub(super) chain: RefCell<Vec<Check>>,
}

/// One check of `holds_inner`: who, the permission, and what on (a group
/// when true).
pub(super) type Check = (Principal, Permission, Id, bool);

impl View<'_> {
    /// Says if entry `j` is in the past of the point.
    fn before(&self, j: usize) -> bool {
        j == BASE
            || match self.at {
                None => true,
                Some(i) => self.state.past[i].has(j),
            }
    }

    /// Says if entry `j` counts at this point.
    pub(super) fn counts(&self, j: usize) -> bool {
        j == BASE || (self.valid[j] && self.before(j))
    }

    /// Says if `grant` is taken back at this point. A take-back that was
    /// valid in its causal past always counts, also when strong removal
    /// undid its author's other acts: taking away access is always safe. So
    /// two managers who take each other's access at the same time both lose
    /// it. In step 3, take-backs that are concurrent with the point count
    /// too. Take-backs made at the same time as a checkpoint do not count.
    fn taken(&self, grant: Id) -> bool {
        let took = self.causal.unwrap_or(self.valid);
        self.state.takes.iter().any(|&(k, g)| {
            g == grant
                && took[k]
                && !self.state.stale.get(k).copied().unwrap_or(false)
                && (self.before(k)
                    || match (self.at, self.causal) {
                        (Some(i), Some(_)) => k != i && !self.state.past[k].has(i),
                        _ => false,
                    })
        })
    }

    /// The versions of a file that count at this point, without history
    /// from the base.
    fn versions(&self, file: Id) -> impl Iterator<Item = &Ver> {
        self.state
            .by_file
            .get(&file)
            .into_iter()
            .flatten()
            .map(|&i| &self.state.versions[i])
            .filter(|v| !v.old && self.counts(v.at))
    }

    /// The newest versions of a file at this point.
    pub(super) fn heads(&self, file: Id) -> Vec<&Version> {
        let here = self.versions(file).map(|v| &v.version).collect::<Vec<_>>();
        if here.len() <= 1 {
            return here;
        }
        let parents = here
            .iter()
            .flat_map(|version| &version.parents)
            .copied()
            .collect::<BTreeSet<_>>();
        here.into_iter()
            .filter(|v| !parents.contains(&v.id))
            .collect()
    }

    /// The kind of a file or dir, if the act that made it counts here.
    pub(super) fn kind(&self, id: Id) -> Option<FileKind> {
        self.state
            .kinds
            .get(&id)
            .filter(|(at, _)| self.counts(*at))
            .map(|(_, kind)| *kind)
    }

    fn is_dir(&self, id: Id) -> bool {
        self.kind(id) == Some(FileKind::Dir)
    }

    /// Says if an unlink at `u` takes out a link at `l`: the link is in the
    /// causal past of the unlink.
    fn unlinks(&self, u: usize, l: usize) -> bool {
        u != BASE && (l == BASE || self.state.past[u].has(l))
    }

    /// Says if a link is live here: it counts, and no unlink that counts has
    /// it in its past.
    pub(super) fn live(&self, link: &Lnk) -> bool {
        self.counts(link.at)
            && !self
                .state
                .by_pair
                .get(&(link.dir, link.child))
                .into_iter()
                .flatten()
                .any(|&u| {
                    let at = self.state.unlinks[u].0;
                    self.counts(at) && self.unlinks(at, link.at)
                })
    }

    /// The live links of `child`.
    pub(super) fn links_of(&self, child: Id) -> impl Iterator<Item = &Lnk> {
        self.state
            .by_child
            .get(&child)
            .into_iter()
            .flatten()
            .map(|&i| &self.state.links[i])
            .filter(|l| self.live(l))
    }

    fn make_tree(&self) -> Tree {
        let mut files = BTreeSet::new();
        let links = self
            .state
            .places
            .iter()
            .map(|&i| &self.state.links[i])
            .filter(|l| self.is_dir(l.dir) && self.live(l))
            .filter_map(|l| {
                match self.kind(l.child)? {
                    FileKind::File => {
                        files.insert(l.child);
                    }
                    FileKind::Dir => {}
                }
                Some((l.id, l.dir, l.child))
            })
            .collect();
        Tree::build(self.log.top(), links, &files)
    }

    /// The tree at this point.
    pub(super) fn tree(&self) -> &Tree {
        match self.known_tree {
            Some(tree) => tree,
            None => self.tree.get_or_init(|| self.make_tree()),
        }
    }

    /// The live places of `child` (not its references).
    pub(super) fn places_of(&self, child: Id) -> impl Iterator<Item = &Lnk> {
        self.links_of(child).filter(|l| l.place)
    }

    /// The key commitments that a wrap of the key of `id` in `epoch` may
    /// have: those that the `Create` of a dir or the start of the epoch
    /// made, and for a file those of the keys of its newest versions.
    pub(super) fn commits(&self, id: Id, epoch: Hash) -> Vec<Hash> {
        let mut out: Vec<Hash> = self
            .state
            .commits
            .get(&id)
            .into_iter()
            .flatten()
            .filter(|(at, e, _)| *e == epoch && self.counts(*at))
            .map(|(_, _, c)| *c)
            .collect();
        if self.kind(id) == Some(FileKind::File) {
            out.extend(
                self.heads(id)
                    .iter()
                    .filter_map(|v| v.key.as_ref().map(|w| w.commit)),
            );
        }
        out
    }

    /// Says why a wrap of the key of `id` that does not make the key (in a
    /// `Link`, or in a `Keys` act that starts no epoch) is not allowed: it
    /// must be for `id`, in a newest epoch, and hold the key that the act
    /// that made it says (the same commitment). So no one can put another
    /// key there, also one they do not have.
    fn check_wrap(&self, w: &Wrapped, id: Id) -> Result<(), Error> {
        if w.to != For::Node(id) {
            return Err(Error::invalid(format!(
                "a wrapped key for {id} that says it is for another file or dir"
            )));
        }
        if !self.latest_epochs().contains(&w.epoch) {
            return Err(Error::invalid(format!(
                "a key of {id} wrapped in an epoch that is not the newest"
            )));
        }
        if !self.commits(id, w.epoch).contains(&w.commit) {
            return Err(Error::invalid(format!(
                "a wrapped key that is not the key of {id}"
            )));
        }
        Ok(())
    }

    /// The parent of a file or dir, if it has one.
    pub(super) fn parent(&self, id: Id) -> Option<Id> {
        self.tree().parent(id)
    }

    /// Says if a file or dir is in the tree (not in the trash).
    pub(super) fn in_tree(&self, id: Id) -> bool {
        self.kind(id).is_some() && self.tree().contains(id)
    }

    /// The dir a file or dir is in (its parent), if any.
    pub(super) fn dirs_of(&self, id: Id) -> Vec<Id> {
        self.parent(id).into_iter().collect()
    }

    /// The dir whose key the key of a file or dir is wrapped under now: its
    /// parent, or the top dir for one in the trash with no parent. The top
    /// dir has none: its key is the root key.
    pub(super) fn key_dirs(&self, id: Id) -> Vec<Id> {
        let top = self.log.top();
        if id == top || self.kind(id).is_none() {
            return Vec::new();
        }
        vec![self.parent(id).unwrap_or(top)]
    }

    /// A file or dir, and every dir above it.
    pub(super) fn above(&self, id: Id) -> BTreeSet<Id> {
        self.tree().above(id).collect()
    }

    /// The files and dirs in `dir`: those whose parent it is, and those
    /// with a live reference in it.
    pub(super) fn children(&self, dir: Id) -> Vec<Id> {
        let tree = self.tree();
        let mut out: BTreeSet<Id> = tree.child_dirs(dir).iter().copied().collect();
        out.extend(tree.child_files(dir).iter().copied());
        out.extend(self.refs_in(dir));
        out.into_iter().collect()
    }

    /// The files and dirs with a live reference in `dir`.
    pub(super) fn refs_in(&self, dir: Id) -> Vec<Id> {
        let refs: BTreeSet<Id> = self
            .state
            .by_dir
            .get(&dir)
            .into_iter()
            .flatten()
            .map(|&i| &self.state.links[i])
            .filter(|l| !l.place && self.kind(l.child).is_some() && self.live(l))
            .map(|l| l.child)
            .collect();
        refs.into_iter().collect()
    }

    /// When each file or dir in the trash went there: for one with no live
    /// place, the time of the latest entry that took it out of a dir; for
    /// one in a dir in the trash, when that dir went there.
    pub(super) fn trash_times(&self) -> BTreeMap<Id, u64> {
        let unlinked = self.unlinked();
        let mut out = BTreeMap::new();
        let ids: Vec<Id> = self
            .state
            .kinds
            .keys()
            .copied()
            .filter(|id| *id != self.log.top() && self.kind(*id).is_some())
            .collect();
        for id in ids {
            if !self.in_tree(id) {
                self.trash_time(id, &unlinked, &mut out);
            }
        }
        out
    }

    /// For each file and dir that was taken out of a dir, the time of the
    /// latest entry that did it.
    fn unlinked(&self) -> BTreeMap<Id, u64> {
        let mut unlinked: BTreeMap<Id, u64> = self.state.unlinked.clone();
        for (at, _, child) in &self.state.unlinks {
            if self.counts(*at) {
                let time = self.log.known[&self.state.order[*at]].entry.header.time;
                let t = unlinked.entry(*child).or_insert(time);
                *t = (*t).max(time);
            }
        }
        unlinked
    }

    fn trash_time(&self, id: Id, unlinked: &BTreeMap<Id, u64>, out: &mut BTreeMap<Id, u64>) -> u64 {
        if let Some(t) = out.get(&id) {
            return *t;
        }
        let t = match self.parent(id) {
            None => unlinked.get(&id).copied().unwrap_or(0),
            Some(d) => self.trash_time(d, unlinked, out),
        };
        out.insert(id, t);
        t
    }

    pub(super) fn target(&self, on: &Resource) -> Target {
        match on {
            Resource::Node(id) => Target::Node(*id, self.above(*id)),
            Resource::Group(id) => Target::Group(*id),
        }
    }

    /// Says if `who` has `permission` on `target` at this point.
    pub(super) fn holds(&self, who: Principal, permission: Permission, target: &Target) -> bool {
        self.holds_inner(who, permission, target, 0)
    }

    /// Says if `who` acts as `as_`: it is `as_`, or `as_` is a group that
    /// `who` is in (also through groups in groups), or that `who` manages.
    pub(super) fn acts_as(&self, who: Principal, as_: Principal, depth: u32) -> bool {
        who == as_
            || match as_ {
                Principal::Group(g) => {
                    self.holds_inner(who, Permission::Member, &Target::Group(g), depth + 1)
                }
                Principal::Identity(d) => match who {
                    Principal::Key(k) => self.vouched(k, d),
                    _ => false,
                },
                Principal::Key(_) => false,
            }
    }

    /// Says if a revocation that counts, signed by `signing`, ends `key` as a
    /// node of `did`. As a take-back does: in step 3, an `Unvouch` that is
    /// concurrent with the point counts too (strong removal), so what a
    /// node wrote at the same time as it was taken out of its identity has
    /// no effect. Unvouches made at the same time as a checkpoint do not
    /// count.
    pub(super) fn revoked(&self, key: PublicKey, did: Hash, signing: PublicKey) -> bool {
        let valid = self.causal.unwrap_or(self.valid);
        self.state.unvouches.iter().any(|&(k, d, ref r)| {
            d == did
                && r.node == key
                && (self.counts(k)
                    || (k != BASE
                        && valid[k]
                        && !self.state.stale.get(k).copied().unwrap_or(false)
                        && match (self.at, self.causal) {
                            (Some(i), Some(_)) => k != i && !self.state.past[k].has(i),
                            _ => false,
                        }))
                && r.verify(signing)
        })
    }

    /// The operations of the DID log of `did` that count at this point.
    fn did_ops(&self, did: Hash) -> Vec<DidOp> {
        let mut ops: Vec<DidOp> = Vec::new();
        for (at, d, more, _) in &self.state.vouches {
            if *d == did && self.counts(*at) {
                for op in more {
                    if !ops.contains(op) {
                        ops.push(op.clone());
                    }
                }
            }
        }
        ops
    }

    /// The signing key of `did` now, from the DID operations that count.
    fn signing_key(&self, did: Hash, more: &[DidOp]) -> Option<PublicKey> {
        let mut ops = self.did_ops(did);
        ops.extend(more.iter().cloned());
        fileos_id::resolve(&fileos_id::did_of(did), &ops)
            .ok()?
            .state?
            .signing_key()
    }

    /// Says if `key` is a node of `did` at this point: a `Vouch` that counts
    /// has a certificate for it, signed by the signing key of now. A new
    /// signing key ends every certificate of the old one.
    pub(super) fn vouched(&self, key: PublicKey, did: Hash) -> bool {
        let Some(signing) = self.signing_key(did, &[]) else {
            return false;
        };
        if self.revoked(key, did, signing) {
            return false;
        }
        self.state.vouches.iter().any(|(at, d, _, cert)| {
            *d == did
                && self.counts(*at)
                && cert
                    .as_ref()
                    .is_some_and(|c| c.node == key && c.verify(signing))
        })
    }

    /// Chains of grants and groups longer than this give nothing. So a cycle
    /// (A gives to B, B gives to A) gives nothing unless it comes from the
    /// owner in fewer steps.
    const DEPTH: u32 = 12;

    /// [`holds`](Self::holds), `depth` steps of givers down.
    fn holds_inner(
        &self,
        who: Principal,
        permission: Permission,
        target: &Target,
        depth: u32,
    ) -> bool {
        // A check that is already under way gives nothing: a loop of givers
        // (A gives to B, B gives to A) can only add steps. Any way through
        // a loop is also a way without it.
        let check = match target {
            Target::Node(id, ..) => (who, permission, *id, false),
            Target::Group(id) => (who, permission, *id, true),
        };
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
        if depth > Self::DEPTH {
            return false;
        }
        if self.acts_as(who, self.log.owner, depth) {
            return true;
        }
        // The owner of a group has every permission on it.
        if let Target::Group(g) = target
            && let Some(owner) = self.group_owner(*g)
            && self.acts_as(who, owner, depth)
        {
            return true;
        }
        let mut allowed = false;
        let mut denied = false;
        for g in &self.state.gives {
            let given = &g.given;
            if !given.permissions.contains(&permission)
                || !covers(&given.on, target)
                || !self.counts(g.at)
                || !self.acts_as(who, given.to, depth)
                || self.taken(given.id)
            {
                continue;
            }
            // A grant gives only what its giver still has.
            let giver = self.holds_inner(given.giver, Permission::AccessGive, target, depth + 1)
                && (given.effect == Effect::Deny
                    || self.holds_inner(given.giver, permission, target, depth + 1));
            if giver {
                match given.effect {
                    Effect::Allow => allowed = true,
                    Effect::Deny => denied = true,
                }
            }
        }
        allowed && !denied
    }

    /// The owner of a group, if the group is there at this point.
    fn group_owner(&self, group: Id) -> Option<Principal> {
        self.state
            .groups
            .iter()
            .find(|(at, id, _)| *id == group && self.counts(*at))
            .map(|(_, _, owner)| *owner)
    }

    /// The grants given and not taken back at this point.
    pub(super) fn grants(&self) -> Vec<&Given> {
        self.state
            .gives
            .iter()
            .filter(|g| self.counts(g.at) && !self.taken(g.given.id))
            .map(|g| &g.given)
            .collect()
    }

    /// The state at this point, as a checkpoint made at `time` with
    /// `retention` signs it. Files and dirs that went to the trash longer
    /// ago than the retention keeps deleted files are left out.
    pub(super) fn summary(&self, time: u64, retention: &Retention) -> Summary {
        let trash = self.trash_times();
        let kept: BTreeSet<Id> = self
            .state
            .kinds
            .keys()
            .copied()
            .filter(|id| self.kind(*id).is_some())
            .filter(|id| {
                trash
                    .get(id)
                    .is_none_or(|t| retention.keeps_deleted(*t, time))
            })
            .collect();
        // A dir in the trash stays while a file or dir that stays has a
        // live place in it (also one with no effect now), and so on up: so
        // the place of each one that stays is the same after compaction,
        // also when a place that has effect now is taken away later.
        let mut kept = kept;
        let mut todo: Vec<Id> = kept.iter().copied().collect();
        while let Some(id) = todo.pop() {
            let dirs: Vec<Id> = self.places_of(id).map(|l| l.dir).collect();
            for dir in dirs {
                if self.kind(dir).is_some() && kept.insert(dir) {
                    todo.push(dir);
                }
            }
        }
        let files: Vec<(Id, FileKind, Vec<Version>)> = kept
            .iter()
            .filter_map(|id| {
                let mut heads: Vec<Version> = self.heads(*id).into_iter().cloned().collect();
                heads.sort_by_key(|v| v.id);
                Some((*id, self.kind(*id)?, heads))
            })
            .collect();
        let live = |place: bool| {
            let mut out: Vec<(Id, Id, Id)> = self
                .state
                .links
                .iter()
                .filter(|l| {
                    l.place == place
                        && kept.contains(&l.dir)
                        && kept.contains(&l.child)
                        && self.live(l)
                })
                .map(|l| (l.id, l.dir, l.child))
                .collect();
            out.sort();
            out.dedup();
            out
        };
        let (links, refs) = (live(true), live(false));
        let unlinked: Vec<(Id, u64)> = self
            .unlinked()
            .into_iter()
            .filter(|(id, _)| kept.contains(id))
            .collect();
        let mut grants: Vec<Given> = self.grants().into_iter().cloned().collect();
        grants.sort_by_key(|g| g.id);
        let mut logs: BTreeMap<PublicKey, (Hash, u64)> = self
            .log
            .base
            .as_ref()
            .map(|b| {
                b.snapshot
                    .summary
                    .logs
                    .iter()
                    .map(|(k, h, s)| (*k, (*h, *s)))
                    .collect()
            })
            .unwrap_or_default();
        for (j, h) in self.state.order.iter().enumerate() {
            if self.before(j) {
                let header = &self.log.known[h].entry.header;
                let last = logs.entry(header.author).or_insert((*h, header.seq));
                if (header.seq, *h) > (last.1, last.0) {
                    *last = (*h, header.seq);
                }
            }
        }
        let mut groups: Vec<(Id, Principal)> = self
            .state
            .groups
            .iter()
            .filter(|(at, _, _)| self.counts(*at))
            .map(|(_, id, owner)| (*id, *owner))
            .collect();
        groups.sort();
        let dids: BTreeSet<Hash> = self.state.vouches.iter().map(|v| v.1).collect();
        let identities = dids
            .into_iter()
            .filter_map(|did| {
                let ops = self.did_ops(did);
                let signing = self.signing_key(did, &[])?;
                let mut certs: Vec<Bytes> = self
                    .state
                    .vouches
                    .iter()
                    .filter(|(at, d, _, _)| *d == did && self.counts(*at))
                    .filter_map(|(_, _, _, c)| c.clone())
                    .filter(|c| c.verify(signing))
                    .map(|c| Bytes(c.to_bytes()))
                    .collect();
                certs.sort_by(|a, b| a.0.cmp(&b.0));
                certs.dedup();
                let mut ops: Vec<Bytes> = ops.iter().map(|o| Bytes(o.to_bytes())).collect();
                ops.sort_by(|a, b| a.0.cmp(&b.0));
                Some((did, ops, certs))
            })
            .collect();
        let mut revocations: Vec<Bytes> = self
            .state
            .unvouches
            .iter()
            .filter(|(at, d, r)| {
                self.counts(*at) && self.signing_key(*d, &[]).is_some_and(|s| r.verify(s))
            })
            .map(|(_, _, r)| Bytes(r.to_bytes()))
            .collect();
        revocations.sort_by(|a, b| a.0.cmp(&b.0));
        revocations.dedup();
        let epochs = self.latest_epochs();
        let mut needed: BTreeSet<Hash> = epochs.iter().copied().collect();
        for (_, _, heads) in &files {
            needed.extend(heads.iter().filter_map(|v| v.key.as_ref().map(|w| w.epoch)));
        }
        // Wraps in the newest epochs only: older keys are of no use, as the
        // data keys of the newest versions are wrapped again in each new
        // epoch.
        let mut wraps: Vec<(Id, Wrapped)> = self
            .state
            .wraps
            .iter()
            .filter(|(at, id, w)| {
                self.counts(*at)
                    && kept.contains(id)
                    && kept.contains(&w.dir)
                    && epochs.contains(&w.epoch)
            })
            .map(|(_, id, w)| (*id, w.clone()))
            .collect();
        wraps.sort_by(|a, b| {
            (a.0, &a.1.epoch, a.1.dir, &a.1.sealed.0).cmp(&(
                b.0,
                &b.1.epoch,
                b.1.dir,
                &b.1.sealed.0,
            ))
        });
        wraps.dedup();
        let mut commits: Vec<(Id, Hash, Hash)> = self
            .state
            .commits
            .iter()
            .filter(|(id, _)| kept.contains(id))
            .flat_map(|(id, cs)| {
                cs.iter()
                    .filter(|(at, e, _)| self.counts(*at) && epochs.contains(e))
                    .map(move |(_, e, c)| (*id, *e, *c))
            })
            .collect();
        commits.sort();
        commits.dedup();
        let mut sealed: Vec<Sealed> = self
            .state
            .sealed
            .iter()
            .filter(|(at, _)| self.counts(*at))
            .filter(|(_, x)| {
                x.refs.iter().any(|r| match r {
                    KeyRef::Dir(e, dir) => needed.contains(e) && kept.contains(dir),
                    KeyRef::File(id, _) => kept.contains(id),
                })
            })
            .map(|(_, x)| x.clone())
            .collect();
        sealed.sort_by(|a, b| (a.to, &a.refs, &a.keys.0).cmp(&(b.to, &b.refs, &b.keys.0)));
        sealed.dedup();
        // Keys sealed to an old recipient key of a device are of no use.
        sealed.retain(|x| {
            x.recipient.as_ref().map(|b| b.0.as_slice())
                == self.recipient(x.to).as_ref().map(|k| &k[..])
        });
        let mut recipients: Vec<(PublicKey, Bytes, u64)> = self
            .newest_recipients()
            .into_iter()
            .map(|(d, k, t)| (d, Bytes(k.to_vec()), t))
            .collect();
        recipients.sort_by_key(|r| r.0);
        Summary {
            files,
            links,
            refs,
            unlinked,
            grants,
            groups,
            identities,
            revocations,
            logs: logs.into_iter().map(|(k, (h, s))| (k, h, s)).collect(),
            epochs,
            sealed,
            wraps,
            commits,
            recipients,
        }
    }

    /// The newest recipient key of each device at this point, with its time.
    pub(super) fn newest_recipients(&self) -> Vec<(PublicKey, Key, u64)> {
        let mut newest: BTreeMap<PublicKey, (usize, Key, u64)> = BTreeMap::new();
        for (at, device, key, time) in &self.state.recipients {
            if !self.counts(*at) {
                continue;
            }
            // BASE comes first; later entries of one log come later in order.
            let rank = if *at == BASE { 0 } else { at + 1 };
            let e = newest.entry(*device).or_insert((rank, *key, *time));
            if rank >= e.0 {
                *e = (rank, *key, *time);
            }
        }
        newest.into_iter().map(|(d, (_, k, t))| (d, k, t)).collect()
    }

    /// The newest recipient key of `device` at this point.
    pub(super) fn recipient(&self, device: PublicKey) -> Option<Key> {
        self.newest_recipients()
            .into_iter()
            .find(|(d, _, _)| *d == device)
            .map(|(_, k, _)| k)
    }

    /// The newest epochs at this point: those that no other epoch comes
    /// after.
    pub(super) fn latest_epochs(&self) -> Vec<Hash> {
        let here: Vec<&(usize, Hash)> = self
            .state
            .epochs
            .iter()
            .filter(|(at, _)| self.counts(*at))
            .collect();
        let mut latest: Vec<Hash> = here
            .iter()
            .filter(|(at, _)| {
                !here.iter().any(|(other, _)| {
                    other != at
                        && *other != BASE
                        && (*at == BASE || self.state.past[*other].has(*at))
                })
            })
            .map(|(_, e)| *e)
            .collect();
        latest.sort();
        latest.dedup();
        latest
    }

    /// Says why the acts of `entry` are not allowed at this point, if they
    /// are not.
    pub(super) fn check(&self, entry: &Entry, acts: &[Act], genesis: bool) -> Result<(), Error> {
        let author = entry.header.author;
        let who = Principal::Key(author);
        let need = |permission: Permission, target: &Target| {
            if self.holds(who, permission, target) {
                Ok(())
            } else {
                Err(Error::denied(format!(
                    "{author} does not have {permission} on {target}"
                )))
            }
        };
        if acts.is_empty() {
            return Err(Error::invalid("an entry with no acts".into()));
        }
        for act in acts {
            match act {
                Act::Genesis { dir, .. } => {
                    if !genesis || acts.len() != 1 {
                        return Err(Error::invalid(
                            "a genesis act that is not the first entry".into(),
                        ));
                    }
                    if dir.is_some() {
                        return Err(Error::invalid(
                            "a log that takes over a dir is not built yet".into(),
                        ));
                    }
                }
                Act::Create {
                    kind,
                    dir,
                    name,
                    content,
                    key,
                } => {
                    if !good_name(name) {
                        return Err(Error::invalid(format!("{name:?} is not a good name")));
                    }
                    if !self.is_dir(*dir) {
                        return Err(Error::invalid(format!("{dir} is not a dir of this log")));
                    }
                    if *kind == FileKind::Dir && *content != Content::empty() {
                        return Err(Error::invalid("a dir with content".into()));
                    }
                    need(Permission::FilesCreate, &self.target(&Resource::Node(*dir)))?;
                    // The key of a new file or dir: this act makes it.
                    if let Some(w) = key
                        && (w.to != For::New(author)
                            || w.dir != *dir
                            || !self.latest_epochs().contains(&w.epoch))
                    {
                        return Err(Error::invalid(
                            "a new key that is not for this new file or dir, under its dir, in a newest epoch".into(),
                        ));
                    }
                }
                Act::Change {
                    file,
                    parents,
                    name,
                    content,
                    key,
                } => {
                    if !good_name(name) {
                        return Err(Error::invalid(format!("{name:?} is not a good name")));
                    }
                    let found = self
                        .versions(*file)
                        .filter(|v| parents.contains(&v.version.id))
                        .count();
                    if parents.is_empty() || found != parents.len() {
                        return Err(Error::invalid(
                            "a change after versions that are not there".into(),
                        ));
                    }
                    if self.is_dir(*file) && (*content != Content::empty() || key.is_some()) {
                        return Err(Error::invalid("a dir with content".into()));
                    }
                    // A new data key: this act makes it. It is wrapped under
                    // the parent of the file here, or under the dir that a
                    // place in the same entry moves it into.
                    if let Some(w) = key {
                        let moved_in = acts.iter().any(|a| {
                            matches!(a, Act::Link { dir, child, place: true, .. }
                                if child == file && *dir == w.dir)
                        });
                        if w.to != For::Node(*file)
                            || !self.latest_epochs().contains(&w.epoch)
                            || !(self.key_dirs(*file).contains(&w.dir) || moved_in)
                        {
                            return Err(Error::invalid(
                                "a data key that is not for this file, under its dir, in a newest epoch"
                                    .into(),
                            ));
                        }
                    }
                    need(
                        Permission::FilesChange,
                        &self.target(&Resource::Node(*file)),
                    )?;
                }
                Act::Link {
                    dir,
                    child,
                    log,
                    place,
                    key,
                } => {
                    if log.is_some() {
                        return Err(Error::invalid(
                            "links to other logs are not built yet".into(),
                        ));
                    }
                    if !self.is_dir(*dir) {
                        return Err(Error::invalid(format!("{dir} is not a dir of this log")));
                    }
                    let Some(kind) = self.kind(*child) else {
                        return Err(Error::invalid(format!("{child} is not in this log")));
                    };
                    need(Permission::FilesCreate, &self.target(&Resource::Node(*dir)))?;
                    if !place {
                        // A reference shows the child, and gives nothing.
                        if key.is_some() {
                            return Err(Error::invalid("a reference with a key".into()));
                        }
                        let same = acts
                            .iter()
                            .filter(|a| {
                                matches!(a, Act::Link { dir: d, child: c, place: false, .. }
                                    if d == dir && c == child)
                            })
                            .count();
                        if same > 1 {
                            return Err(Error::invalid(format!(
                                "two references of {child} in {dir} in one entry"
                            )));
                        }
                        need(Permission::FilesRead, &self.target(&Resource::Node(*child)))?;
                        continue;
                    }
                    if *child == self.log.top() {
                        return Err(Error::invalid("a place for the top dir".into()));
                    }
                    if kind == FileKind::Dir && self.above(*dir).contains(child) {
                        return Err(Error::invalid("a link that puts a dir under itself".into()));
                    }
                    // One place only: a move takes the child out of every
                    // place it has, in the same entry.
                    let places = acts
                        .iter()
                        .filter(
                            |a| matches!(a, Act::Link { child: c, place: true, .. } if c == child),
                        )
                        .count();
                    if places > 1 {
                        return Err(Error::invalid(format!(
                            "{child} is put in two places: it has one place only"
                        )));
                    }
                    let unlinked = |from: Id| {
                        acts.iter().any(|a| {
                            matches!(a, Act::Unlink { dir: d, child: c } if *d == from && c == child)
                        })
                    };
                    if self.places_of(*child).any(|l| !unlinked(l.dir)) {
                        return Err(Error::invalid(format!(
                            "{child} has a place already: it has one place only"
                        )));
                    }
                    // A move changes where the child is, for everyone, and
                    // so its rights: it needs files.change, as a rename
                    // does. Delete is not change. For one in the trash,
                    // only grants on itself count.
                    let target = if self.in_tree(*child) {
                        self.target(&Resource::Node(*child))
                    } else {
                        Target::Node(*child, BTreeSet::from([*child]))
                    };
                    need(Permission::FilesChange, &target)?;
                    // The key of the child under its new dir: the same key
                    // that the act that made it says. A mover with no key
                    // gives none, and one who holds the key wraps it later.
                    if let Some(w) = key {
                        if w.dir != *dir {
                            return Err(Error::invalid(format!(
                                "the key of {child} wrapped under a dir that is not {dir}"
                            )));
                        }
                        self.check_wrap(w, *child)?;
                    }
                }
                Act::Unlink { dir, child } => {
                    if !self.links_of(*child).any(|l| l.dir == *dir) {
                        return Err(Error::invalid(format!("{child} is not in {dir}")));
                    }
                    let same = |d: Id, c: Id| {
                        acts.iter()
                            .filter(|a| matches!(a, Act::Unlink { dir, child } if *dir == d && *child == c))
                            .count()
                    };
                    if same(*dir, *child) > 1 {
                        return Err(Error::invalid(format!(
                            "{child} is taken out of {dir} twice in one entry"
                        )));
                    }
                    // Taking a file or dir out of the place that has effect
                    // (a delete) takes it out of every place it has, as a
                    // move does: else a place that lost would come back.
                    if self.parent(*child) == Some(*dir)
                        && self.places_of(*child).any(|l| same(l.dir, *child) == 0)
                    {
                        return Err(Error::invalid(format!(
                            "{child} is taken out of {dir} but not out of every other place it has"
                        )));
                    }
                    need(Permission::FilesDelete, &self.target(&Resource::Node(*dir)))?;
                }
                Act::Give {
                    effect,
                    permissions,
                    on,
                    ..
                } => {
                    let target = self.target(on);
                    if let Target::Node(id, ..) = &target
                        && self.kind(*id).is_none()
                    {
                        return Err(Error::invalid("a grant on a file that is not there".into()));
                    }
                    if let Target::Group(g) = &target
                        && self.group_owner(*g).is_none()
                    {
                        return Err(Error::invalid(
                            "a grant on a group that is not there".into(),
                        ));
                    }
                    need(Permission::AccessGive, &target)?;
                    if *effect == Effect::Allow {
                        // Give on only what you have: the same or less.
                        for permission in permissions {
                            need(*permission, &target)?;
                        }
                    }
                }
                Act::Take { grant } => {
                    let Some(g) = self
                        .state
                        .gives
                        .iter()
                        .find(|g| g.given.id == *grant && self.counts(g.at))
                    else {
                        return Err(Error::invalid(
                            "taking back a grant that is not there".into(),
                        ));
                    };
                    // The giver can always take back what it gave.
                    if g.given.giver != who {
                        need(Permission::AccessTake, &self.target(&g.given.on))?;
                    }
                }
                Act::Group { owner } => {
                    // You make groups that you own, or that a group you are
                    // in owns. Owners are fixed, and must be there first, so
                    // owners never make a cycle.
                    if let Principal::Group(g) = owner
                        && self.group_owner(*g).is_none()
                    {
                        return Err(Error::invalid(
                            "a group owned by a group that is not there".into(),
                        ));
                    }
                    if !self.acts_as(who, *owner, 0) {
                        return Err(Error::invalid(format!(
                            "{author} does not act as the owner {owner:?}"
                        )));
                    }
                }
                Act::Vouch { ops, cert } => {
                    if ops.len() > 64 {
                        return Err(Error::invalid(
                            "a vouch with too many DID operations".into(),
                        ));
                    }
                    let ops: Vec<DidOp> = ops
                        .iter()
                        .map(|o| DidOp::from_bytes(&o.0))
                        .collect::<Result<_, _>>()?;
                    let cert = NodeCert::from_bytes(&cert.0)?;
                    let did = fileos_id::did_hash(&cert.did)?;
                    let signing = self.signing_key(did, &ops).ok_or_else(|| {
                        Error::invalid("a vouch whose DID log has no signing key".into())
                    })?;
                    if !cert.verify(signing) {
                        return Err(Error::invalid(
                            "a vouch whose certificate is not signed by the signing key".into(),
                        ));
                    }
                }
                Act::Unvouch { revocation } => {
                    let r = NodeRevocation::from_bytes(&revocation.0)?;
                    let did = fileos_id::did_hash(&r.did)?;
                    let signing = self.signing_key(did, &[]).ok_or_else(|| {
                        Error::invalid("a revocation for an identity that is not shown here".into())
                    })?;
                    if !r.verify(signing) {
                        return Err(Error::invalid(
                            "a revocation not signed by the signing key".into(),
                        ));
                    }
                }
                Act::Recipient { key } => {
                    if key.0.len() != 32 {
                        return Err(Error::invalid(
                            "a recipient key that is not 32 bytes".into(),
                        ));
                    }
                    // Only a device that may read something here gets keys.
                    let reads = self.acts_as(who, self.log.owner, 0)
                        || self.grants().iter().any(|g| {
                            g.effect == Effect::Allow
                                && g.permissions.contains(&Permission::FilesRead)
                                && self.acts_as(who, g.to, 0)
                        });
                    if !reads {
                        return Err(Error::invalid(format!("{author} may read nothing here")));
                    }
                }
                Act::Keys {
                    epoch,
                    sealed,
                    rewrap,
                } => {
                    let top = self.log.top();
                    let whole = self.target(&Resource::Node(top));
                    if let Some(e) = epoch {
                        need(Permission::DataCheckpoint, &whole)?;
                        // The new keys of the epoch: this act makes them.
                        for (id, w) in rewrap {
                            if w.to != For::Node(*id) || w.epoch != *e {
                                return Err(Error::invalid(format!(
                                    "a key of {id} in a new epoch that is not for it or not in that epoch"
                                )));
                            }
                        }
                    } else {
                        // With no new epoch, a key is wrapped again only
                        // under the dir it is in now: a key that was wrapped
                        // under a dir it was moved out of at the same time as
                        // a new epoch.
                        for (id, w) in rewrap {
                            if self.kind(*id).is_none() || *id == top {
                                return Err(Error::invalid(format!(
                                    "wraps the key of {id} again, which is not a file or a dir here"
                                )));
                            }
                            if !self.key_dirs(*id).contains(&w.dir) {
                                return Err(Error::invalid(format!(
                                    "wraps the key of {id} under {}, which it is not in",
                                    w.dir
                                )));
                            }
                            need(Permission::FilesChange, &self.target(&Resource::Node(*id)))?;
                            self.check_wrap(w, *id)?;
                        }
                    }
                    for (_, w) in rewrap {
                        if !self.is_dir(w.dir) {
                            return Err(Error::invalid(format!(
                                "a key wrapped under {}, which is not a dir",
                                w.dir
                            )));
                        }
                    }
                    for x in sealed {
                        for r in &x.refs {
                            let on = match r {
                                KeyRef::Dir(_, dir) => *dir,
                                KeyRef::File(id, _) => *id,
                            };
                            if matches!(r, KeyRef::Dir(_, d) if *d == top)
                                && self.holds(who, Permission::DataCheckpoint, &whole)
                            {
                                continue;
                            }
                            let target = self.target(&Resource::Node(on));
                            // Who may give the access may give the key; and a
                            // reader may give a key to a device that may read
                            // it too, such as another device of the same
                            // person, which leaks nothing.
                            let to = Principal::Key(x.to);
                            let shared = self.holds(who, Permission::FilesRead, &target)
                                && self.holds(to, Permission::FilesRead, &target);
                            if !shared {
                                need(Permission::AccessGive, &target)?;
                            }
                        }
                    }
                }
                Act::Checkpoint { state, retention } => {
                    if acts.len() != 1 {
                        return Err(Error::invalid("a checkpoint with other acts".into()));
                    }
                    need(
                        Permission::DataCheckpoint,
                        &self.target(&Resource::Node(self.log.top())),
                    )?;
                    if self.summary(entry.header.time, retention).hash() != *state {
                        return Err(Error::invalid("a checkpoint whose state is wrong".into()));
                    }
                }
            }
        }
        Ok(())
    }
}
