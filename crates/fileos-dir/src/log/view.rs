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

use super::{BASE, Given, Lnk, Log, Mov, State, Summary, Tree, Ver, Version};

/// What a permission is checked against.
#[derive(Clone, Debug)]
pub(super) enum Target {
    /// A file or a dir, with itself and every dir above it at that point.
    Node(Id, BTreeSet<Id>),
    /// A group: who is in it, and who manages it.
    Group(Id),
}

/// The most acts that one `Again` act may name.
const AGAIN_MAX: usize = 1024;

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
    /// For each file and dir that a `Moved` act that counts here took out
    /// of the log: the place of that act and the log it went to.
    pub(super) away: OnceCell<BTreeMap<Id, Vec<(usize, Hash)>>>,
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

    /// The files and dirs that `Moved` acts that count here took out of
    /// the log, with the place of each act and the log it went to.
    fn away(&self) -> &BTreeMap<Id, Vec<(usize, Hash)>> {
        self.away.get_or_init(|| {
            let mut out: BTreeMap<Id, Vec<(usize, Hash)>> = BTreeMap::new();
            for (id, to) in &self.state.away {
                out.entry(*id).or_default().push((BASE, *to));
            }
            for (id, to, ..) in &self.state.base_moves {
                out.entry(*id).or_default().push((BASE, *to));
            }
            for m in &self.state.moves {
                if !self.counts(m.at) {
                    continue;
                }
                let set = if self.causal.is_some() {
                    &m.valid
                } else {
                    &m.causal
                };
                for id in set {
                    out.entry(*id).or_default().push((m.at, m.to));
                }
            }
            out
        })
    }

    /// Says if what an entry at `at` says about `id` still counts: it is
    /// not from before a `Moved` act that took `id` out of the log. When a
    /// file or dir comes back, what was said of it before it left does not
    /// count.
    pub(super) fn fresh(&self, id: Id, at: usize) -> bool {
        self.away().get(&id).is_none_or(|moves| {
            moves.iter().all(|&(m, _)| {
                let old = at == m
                    || match (m, at) {
                        (BASE, _) => false,
                        (_, BASE) => true,
                        _ => self.state.past[m].has(at),
                    };
                !old
            })
        })
    }

    /// The log that a file or dir went to, when it is not in this log now
    /// because a `Moved` act took it out.
    pub(super) fn gone_to(&self, id: Id) -> Option<Hash> {
        if self.kind(id).is_some() {
            return None;
        }
        // The latest move: moves of one file or dir are in causal order.
        self.away()
            .get(&id)?
            .iter()
            .max_by_key(|(m, _)| m.wrapping_add(1))
            .map(|(_, to)| *to)
    }

    /// The log of the child of a link: the one it names, or the one its
    /// child went to.
    pub(super) fn link_log(&self, link: &Lnk) -> Option<Hash> {
        link.log.or_else(|| self.gone_to(link.child))
    }

    /// The files and dirs that a `Moved` of `node` at this point takes
    /// out: `node` and everything placed under it. For the top dir, every
    /// file and dir of the log.
    pub(super) fn moving(&self, node: Id) -> BTreeSet<Id> {
        if node == self.log.top() {
            return self
                .state
                .kinds
                .keys()
                .copied()
                .filter(|id| self.kind(*id).is_some())
                .collect();
        }
        let mut out = BTreeSet::new();
        if self.kind(node).is_none() {
            return out;
        }
        let tree = self.tree();
        let mut todo = vec![node];
        while let Some(id) = todo.pop() {
            if out.insert(id) {
                todo.extend_from_slice(tree.child_dirs(id));
                out.extend(tree.child_files(id).iter().copied());
            }
        }
        out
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
            .filter(move |v| !v.old && self.counts(v.at) && self.fresh(file, v.at))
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

    /// The kind of a file or dir, if it is in this log here: an act that
    /// made it or brought it in counts, and no `Moved` act took it out
    /// after that.
    pub(super) fn kind(&self, id: Id) -> Option<FileKind> {
        self.state
            .kinds
            .get(&id)?
            .iter()
            .rev()
            .find(|(at, _)| self.counts(*at) && self.fresh(id, *at))
            .map(|(_, kind)| *kind)
    }

    /// The kind `id` had here last, also when it went to another log since.
    pub(super) fn known_kind(&self, id: Id) -> Option<FileKind> {
        self.state
            .kinds
            .get(&id)?
            .iter()
            .rev()
            .find(|(at, _)| self.counts(*at))
            .map(|(_, kind)| *kind)
    }

    /// Says if `id` is a dir of this log here, or was one before it went to
    /// another log: its old keys still open what was wrapped under them.
    pub(super) fn was_dir(&self, id: Id) -> bool {
        self.state.kinds.get(&id).is_some_and(|ks| {
            ks.iter()
                .any(|(at, k)| *k == FileKind::Dir && self.counts(*at))
        })
    }

    /// Says if a wrap of the key of `id` under `w.dir` made at `at` counts
    /// here: its entry counts, and it is not from before a move of either.
    pub(super) fn wrap_counts(&self, at: usize, id: Id, w: &Wrapped) -> bool {
        self.counts(at) && self.fresh(id, at) && self.fresh(w.dir, at)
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
    /// it in its past. A link into a dir that left the log does not count.
    /// A link to a file or dir that left the log stays, and now names the
    /// log it went to; once it comes back, links from before do not count.
    /// A link that names another log counts only while its child is not in
    /// this log.
    pub(super) fn live(&self, link: &Lnk) -> bool {
        let here = self.kind(link.child).is_some();
        self.counts(link.at)
            && self.fresh(link.dir, link.at)
            && match link.log {
                Some(_) => !here,
                None => !here || self.fresh(link.child, link.at),
            }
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
            .filter(|(at, e, _)| *e == epoch && self.counts(*at) && self.fresh(id, *at))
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
    /// What this log shows of an identity: the operations of its DID
    /// log, and the node certificates that are good. None when it shows
    /// no signing key for it.
    pub(super) fn identity(&self, did: Hash) -> Option<(Vec<Bytes>, Vec<Bytes>)> {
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
        Some((ops, certs))
    }

    /// The node revocations of an identity that are good here.
    pub(super) fn revocations_of(&self, did: Hash) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = self
            .state
            .unvouches
            .iter()
            .filter(|(at, d, r)| {
                *d == did
                    && self.counts(*at)
                    && self.signing_key(*d, &[]).is_some_and(|s| r.verify(s))
            })
            .map(|(_, _, r)| Bytes(r.to_bytes()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup();
        out
    }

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
                || !self.gives_count(g)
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
    pub(super) fn group_owner(&self, group: Id) -> Option<Principal> {
        self.state
            .groups
            .iter()
            .find(|(at, id, _)| *id == group && self.counts(*at))
            .map(|(_, _, owner)| *owner)
    }

    /// Says if a grant counts here: its entry counts, and it is not on a
    /// file or dir from before that file or dir left the log.
    fn gives_count(&self, g: &super::Giv) -> bool {
        self.counts(g.at)
            && match g.given.on {
                Resource::Node(id) => self.fresh(id, g.at),
                Resource::Group(_) => true,
            }
    }

    /// The grants given and not taken back at this point.
    pub(super) fn grants(&self) -> Vec<&Given> {
        self.state
            .gives
            .iter()
            .filter(|g| self.gives_count(g) && !self.taken(g.given.id))
            .map(|g| &g.given)
            .collect()
    }

    /// The state at this point, as a checkpoint made at `time` with
    /// `retention` signs it. Files and dirs that went to the trash longer
    /// ago than the retention keeps deleted files are left out.
    /// The files and dirs that a summary at `time` with `retention` keeps.
    fn kept_ids(&self, time: u64, retention: &Retention) -> BTreeSet<Id> {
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
        kept
    }

    /// The newest checkpoint that counts in the past of the entry at `x`
    /// (or of all, for `None`): one that no other such checkpoint has in
    /// its past, the one with the highest hash of those.
    fn last_checkpoint(&self, x: Option<usize>) -> Option<usize> {
        let n = self.state.order.len();
        let found: Vec<usize> = (0..n)
            .filter(|&c| {
                x.is_none_or(|x| x != c && self.state.past[x].has(c))
                    && self.valid.get(c).copied().unwrap_or(false)
                    && self.log.is_checkpoint(self.state, c)
            })
            .collect();
        found
            .iter()
            .copied()
            .filter(|&c| !found.iter().any(|&d| d != c && self.state.past[d].has(c)))
            .max_by_key(|&c| self.state.order[c])
    }

    /// The files and dirs that a `Create` of this log made, at an entry
    /// that is not stale, that has `after` in its past, and (with
    /// `within`) is in the past of the entry at `within`.
    fn creates_after(&self, after: Option<usize>, within: Option<usize>) -> BTreeSet<Id> {
        let state = self.state;
        state
            .kinds
            .iter()
            .filter(|(id, records)| {
                records.iter().any(|(at, _)| {
                    *at != BASE
                        && state.order.get(*at) == Some(&id.entry)
                        && !state.stale.get(*at).copied().unwrap_or(false)
                        && after.is_none_or(|p| state.past[*at].has(p))
                        && within.is_none_or(|w| w != *at && state.past[w].has(*at))
                })
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// What the summary of the checkpoint at `c` says was made here (see
    /// `Summary::made_here`).
    fn made_at(&self, c: usize) -> std::sync::Arc<BTreeSet<Id>> {
        if let Some(set) = self.state.made.0.borrow().get(&c) {
            return std::sync::Arc::clone(set);
        }
        let base = self
            .log
            .base
            .as_ref()
            .filter(|b| b.snapshot.checkpoint.hash() == self.state.order[c]);
        let set: BTreeSet<Id> = if let Some(b) = base {
            b.snapshot.summary.made_here.iter().copied().collect()
        } else {
            let k = &self.log.known[&self.state.order[c]];
            let [Act::Checkpoint { retention, .. }] = k.acts.as_slice() else {
                return std::sync::Arc::new(BTreeSet::new());
            };
            let at = View {
                log: self.log,
                state: self.state,
                at: Some(c),
                valid: self.valid,
                causal: self.causal,
                known_tree: None,
                tree: std::cell::OnceCell::new(),
                chain: std::cell::RefCell::new(Vec::new()),
                away: std::cell::OnceCell::new(),
            };
            at.made_kept(&at.kept_ids(k.entry.header.time, retention))
        };
        let set = std::sync::Arc::new(set);
        self.state
            .made
            .0
            .borrow_mut()
            .insert(c, std::sync::Arc::clone(&set));
        set
    }

    /// Of `kept`, those made here: made here by the newest checkpoint
    /// before, or by a `Create` after it.
    fn made_kept(&self, kept: &BTreeSet<Id>) -> BTreeSet<Id> {
        // The checkpoint of the base: as its summary says.
        if let Some(c) = self.at
            && let Some(b) = self.log.base.as_ref()
            && b.snapshot.checkpoint.hash() == self.state.order[c]
        {
            return b.snapshot.summary.made_here.iter().copied().collect();
        }
        let prev = self.last_checkpoint(self.at);
        let before = prev.map(|p| self.made_at(p));
        let since = self.creates_after(prev, self.at);
        kept.iter()
            .copied()
            .filter(|id| since.contains(id) || before.as_ref().is_some_and(|b| b.contains(id)))
            .collect()
    }

    pub(super) fn summary(&self, time: u64, retention: &Retention) -> Summary {
        let kept = self.kept_ids(time, retention);
        let made_here: Vec<Id> = self.made_kept(&kept).into_iter().collect();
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
        let mut outside: Vec<(Id, Id, Id, Hash, bool)> = self
            .state
            .links
            .iter()
            .filter(|l| kept.contains(&l.dir) && self.kind(l.child).is_none() && self.live(l))
            .filter_map(|l| Some((l.id, l.dir, l.child, self.link_log(l)?, l.place)))
            .collect();
        outside.sort();
        outside.dedup();
        let mut moved: Vec<(Id, Hash)> = outside.iter().map(|o| (o.2, o.3)).collect();
        let top = self.log.top();
        if let Some(to) = self.gone_to(top) {
            moved.push((top, to));
        }
        moved.sort();
        moved.dedup();
        let mut moves: Vec<(Id, Hash, Id, Id, u64)> = self
            .state
            .base_moves
            .iter()
            .copied()
            .filter(|m| retention.keeps_deleted(m.4, time))
            .collect();
        for m in &self.state.moves {
            if !self.counts(m.at) {
                continue;
            }
            let at = self.log.known[&self.state.order[m.at]].entry.header.time;
            if !retention.keeps_deleted(at, time) {
                continue;
            }
            let set = if self.causal.is_some() {
                &m.valid
            } else {
                &m.causal
            };
            moves.extend(set.iter().map(|id| (*id, m.to, m.act, m.node, at)));
        }
        moves.sort();
        moves.dedup();
        let mut again: Vec<(PublicKey, Id, Option<Id>, Hash, u64)> = self
            .state
            .base_again
            .iter()
            .copied()
            .filter(|a| retention.keeps_deleted(a.4, time))
            .collect();
        for (j, h) in self.state.order.iter().enumerate() {
            if !self.before(j) || !self.counts(j) {
                continue;
            }
            let k = &self.log.known[h];
            let Some(Act::Again { log, of }) = k.acts.last() else {
                continue;
            };
            let at = k.entry.header.time;
            if !retention.keeps_deleted(at, time) {
                continue;
            }
            let others = k.acts.len() - 1;
            for (i, old) in of.iter().enumerate() {
                let new = (others > 0).then_some(Id {
                    entry: *h,
                    index: i as u32,
                });
                again.push((k.entry.header.author, *old, new, *log, at));
            }
        }
        again.sort();
        again.dedup();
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
        // Stale entries have no effect, so they are not counted here, as
        // in the check of the checkpoint (step 3).
        for (j, h) in self.state.order.iter().enumerate() {
            if self.before(j) && !self.state.stale[j] {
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
                let (ops, certs) = self.identity(did)?;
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
                self.wrap_counts(*at, *id, w)
                    && kept.contains(id)
                    && kept.contains(&w.dir)
                    && epochs.contains(&w.epoch)
            })
            .map(|(_, id, w)| (*id, w.as_written()))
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
                    .filter(|(at, e, _)| {
                        self.counts(*at) && self.fresh(*id, *at) && epochs.contains(e)
                    })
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
            .filter(|(at, x)| {
                x.refs.iter().any(|r| match r {
                    KeyRef::Dir(e, dir) => {
                        needed.contains(e) && kept.contains(dir) && self.fresh(*dir, *at)
                    }
                    KeyRef::File(id, _) => kept.contains(id) && self.fresh(*id, *at),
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
            outside,
            moved,
            moves,
            again,
            made_here,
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

    /// The files and dirs of this log that `acts` are about, as far as a
    /// `Moved` of `m.node` at the same time cares: the dirs they write in,
    /// the files and dirs they change, link or give access on, and the keys
    /// they wrap or give. A link of `m.node` itself in a dir that stays is
    /// not about it: that link stays in this log.
    fn touched(&self, acts: &[Act], m: &Mov) -> Option<Id> {
        acts.iter()
            .find_map(|act| self.act_touches(act, m.node, &m.causal))
    }

    /// The file or dir of `set` that `act` is about, as in
    /// [`touched`](Self::touched), for a move of `node`.
    pub(super) fn act_touches(&self, act: &Act, node: Id, set: &BTreeSet<Id>) -> Option<Id> {
        let link = |dir: Id, child: Id| {
            if set.contains(&dir) {
                Some(dir)
            } else if child != node && set.contains(&child) {
                Some(child)
            } else {
                None
            }
        };
        {
            match act {
                Act::Create { dir, .. } => set.contains(dir).then_some(*dir),
                Act::Change { file, .. } => set.contains(file).then_some(*file),
                Act::Link { dir, child, .. } | Act::Unlink { dir, child } => link(*dir, *child),
                Act::Give {
                    on: Resource::Node(id),
                    ..
                } => set.contains(id).then_some(*id),
                Act::Take { grant } => self
                    .state
                    .gives
                    .iter()
                    .find(|g| g.given.id == *grant)
                    .and_then(|g| match g.given.on {
                        Resource::Node(id) => set.contains(&id).then_some(id),
                        Resource::Group(_) => None,
                    }),
                Act::Keys { sealed, rewrap, .. } => rewrap
                    .iter()
                    .flat_map(|(id, w)| [*id, w.dir])
                    .chain(sealed.iter().flat_map(|x| {
                        x.refs.iter().map(|r| match r {
                            KeyRef::Dir(_, id) | KeyRef::File(id, _) => *id,
                        })
                    }))
                    .find(|id| set.contains(id)),
                _ => None,
            }
        }
    }

    /// In step 3: says why `acts` have no effect because of a `Moved` or
    /// an `Adopt` made at the same time (not in the past of the entry, and
    /// not after it):
    ///
    /// - Of two moves of the same files at the same time, the one with the
    ///   lowest act ID takes effect.
    /// - An entry about a file or dir that a move at the same time takes
    ///   out has no effect here: its author's node writes it again in the
    ///   log it went to.
    /// - Of two adopts of one ID at the same time, the one with the lowest
    ///   act ID takes effect.
    /// - An adopt of an ID that an entry of this log made has no effect,
    ///   unless a move took the ID out of this log.
    ///
    /// These use the results of step 1, as strong removal does, so they
    /// never depend on each other. Acts at the same time as a checkpoint
    /// count for nothing here, as they have no effect.
    fn check_at_same_time(&self, acts: &[Act]) -> Result<(), Error> {
        let (Some(i), Some(causal)) = (self.at, self.causal) else {
            return Ok(());
        };
        let state = self.state;
        let same_time =
            |a: usize, b: usize| a != b && !state.past[a].has(b) && !state.past[b].has(a);
        let stands = |k: usize| causal[k] && !state.stale.get(k).copied().unwrap_or(false);
        let overlap = |a: &Mov, b: &Mov| a.node == b.node || !a.causal.is_disjoint(&b.causal);
        let beaten = |m: &Mov| {
            state
                .moves
                .iter()
                .any(|o| o.act < m.act && stands(o.at) && same_time(o.at, m.at) && overlap(o, m))
        };
        let mine: Vec<&Mov> = state.moves.iter().filter(|m| m.at == i).collect();
        for m in &state.moves {
            if !stands(m.at) || !same_time(i, m.at) {
                continue;
            }
            if let Some(me) = mine.iter().find(|me| overlap(me, m)) {
                if m.act < me.act {
                    return Err(Error::invalid(format!(
                        "a move of {} at the same time came first",
                        m.node
                    )));
                }
                continue;
            }
            if beaten(m) {
                continue;
            }
            if let Some(id) = self.touched(acts, m) {
                return Err(Error::invalid(format!(
                    "made at the same time as {} went to log {}; it is written again there",
                    id, m.to
                )));
            }
        }
        // An ID that a `Create` of this log made belongs to it: an adopt of
        // an ID has no effect when a file or dir made here has an ID from
        // the same entry. Which ones count is what the summaries say (the
        // ones made here that every checkpoint since kept), and every
        // `Create` after the newest checkpoint before this entry, also at
        // the same time as it. So it is the same on every node with the
        // same entries, however each was compacted, and in any order. An
        // ID that a move took out of this log comes back.
        let adopts = state.adopts.iter().any(|(at, ..)| *at == i);
        let last = if adopts {
            self.last_checkpoint(Some(i))
        } else {
            None
        };
        let before = last.map(|c| self.made_at(c));
        let since = if adopts {
            self.creates_after(last, None)
        } else {
            BTreeSet::new()
        };
        let made_here = |x: Id| {
            let from = Id {
                entry: x.entry,
                index: 0,
            };
            let to = Id {
                entry: x.entry,
                index: u32::MAX,
            };
            since.range(from..=to).next().is_some()
                || before
                    .as_ref()
                    .is_some_and(|b| b.range(from..=to).next().is_some())
        };
        for (_, _, ids) in state.adopts.iter().filter(|(at, ..)| *at == i) {
            if let Some(id) = ids
                .iter()
                .find(|id| made_here(**id) && self.gone_to(**id).is_none())
            {
                return Err(Error::invalid(format!(
                    "an adopt of {id}, which an entry of this log made"
                )));
            }
        }
        for (_, act, ids) in state.adopts.iter().filter(|(at, ..)| *at == i) {
            let first = state.adopts.iter().find(|(at, other, theirs)| {
                stands(*at)
                    && same_time(i, *at)
                    && other < act
                    && theirs.iter().any(|id| ids.contains(id))
            });
            if let Some((_, other, _)) = first {
                return Err(Error::invalid(format!(
                    "an adopt of the same IDs at the same time came first: {other}"
                )));
            }
        }
        Ok(())
    }

    /// Says if `who` acts for the owner of the log.
    fn acts_for_owner(&self, who: Principal) -> bool {
        self.acts_as(who, self.log.owner, 0)
    }

    /// Says if `who` may write anything in this log: it acts for the owner,
    /// or a grant that counts gives it a permission to write.
    fn may_write(&self, who: Principal) -> bool {
        const WRITE: [Permission; 5] = [
            Permission::FilesCreate,
            Permission::FilesChange,
            Permission::FilesDelete,
            Permission::AccessGive,
            Permission::AccessTake,
        ];
        self.acts_for_owner(who)
            || self.state.gives.iter().any(|g| {
                self.gives_count(g)
                    && !self.taken(g.given.id)
                    && g.given.effect == Effect::Allow
                    && g.given.permissions.iter().any(|p| WRITE.contains(p))
                    && self.acts_as(who, g.given.to, 0)
            })
    }

    /// Says why a `Moved` act is not allowed here, if it is not.
    fn check_moved(
        &self,
        who: Principal,
        acts: &[Act],
        node: Id,
        to: Hash,
        genesis: Option<&Entry>,
    ) -> Result<(), Error> {
        let denied = |what: &str| Err(Error::denied(format!("{who} may not {what}")));
        if to == self.log.id {
            return Err(Error::invalid("a move to the same log".into()));
        }
        if acts
            .iter()
            .filter(|a| matches!(a, Act::Moved { .. }))
            .count()
            > 1
        {
            return Err(Error::invalid("two moves in one entry".into()));
        }
        if self.kind(node).is_none() {
            return Err(Error::invalid(format!("{node} is not in this log")));
        }
        if node == self.log.top() {
            // This log goes on in `to`, as when it lost to another split of
            // the same dir: only the owner may say so, alone in its entry,
            // and `to` must be a log of the same owner that took over the
            // same dir, as its first entry, held here, shows.
            if acts.len() != 1 {
                return Err(Error::invalid(
                    "a move of the top dir that is not alone in its entry".into(),
                ));
            }
            if !self.acts_for_owner(who) {
                return denied("move this log to another log: only the owner may");
            }
            let Some(g) = genesis else {
                return Err(Error::invalid(
                    "a move of the top dir with no first entry of the log it goes to".into(),
                ));
            };
            let (owner, top) = Log::genesis_of(g)?;
            if g.hash() != to || owner != self.log.owner || top != node {
                return Err(Error::invalid(format!(
                    "the first entry of log {to} is not one of the same owner that took over {node}"
                )));
            }
            return Ok(());
        }
        let unlinks = |child: Id| {
            acts.iter()
                .filter(|a| matches!(a, Act::Unlink { child: c, .. } if *c == child))
                .count()
        };
        if let Some(g) = genesis {
            // A split: `to` is a new log of the same owner that takes
            // over `node`. Every node checks it with the first entry of
            // `to`, which this act holds.
            if !self.is_dir(node) || !self.in_tree(node) {
                return Err(Error::invalid(format!(
                    "{node} is not a dir in the tree: it cannot get a log of its own"
                )));
            }
            let (owner, top) = Log::genesis_of(g)?;
            if g.hash() != to || owner != self.log.owner || top != node {
                return Err(Error::invalid(format!(
                    "the first entry of log {to} is not one of the same owner that takes over {node}"
                )));
            }
            if unlinks(node) > 0 {
                return Err(Error::invalid(
                    "a split keeps the links of the dir: they name the new log".into(),
                ));
            }
            // The new log trusts what the owner writes there, so only
            // the owner splits.
            if !self.acts_for_owner(who) {
                return denied(&format!("give {node} a log of its own: only the owner may"));
            }
        } else {
            // A move to another log: out of every place it has here, in
            // the same entry (each `Unlink` needs `files.delete`), and
            // `files.read` and `files.change` on what moves, as a move
            // in the log needs.
            if self.places_of(node).any(|l| {
                !acts.iter().any(
                    |a| matches!(a, Act::Unlink { dir, child } if *dir == l.dir && *child == node),
                )
            }) {
                return Err(Error::invalid(format!(
                    "{node} goes to another log but stays in a place here"
                )));
            }
            let target = if self.in_tree(node) {
                self.target(&Resource::Node(node))
            } else {
                Target::Node(node, BTreeSet::from([node]))
            };
            for p in [Permission::FilesRead, Permission::FilesChange] {
                if !self.holds(who, p, &target) {
                    return denied(&format!("move {node}: it needs {p}"));
                }
            }
        }
        Ok(())
    }

    /// Says why an `Adopt` act is not allowed here, if it is not. This log
    /// cannot see the old log, so it checks only what it can: that the
    /// IDs are new here and make a tree, that the keys are wrapped as here
    /// they must be, and who wrote it. What it says of the old log is
    /// trusted.
    fn check_adopt(
        &self,
        who: Principal,
        acts: &[Act],
        from: Hash,
        nodes: &[crate::entry::Adopted],
        (grants, groups): (&[crate::entry::AdoptedGrant], &[crate::entry::AdoptedGroup]),
    ) -> Result<(), Error> {
        let bad = |why: String| Err(Error::invalid(why));
        if acts
            .iter()
            .filter(|a| matches!(a, Act::Adopt { .. }))
            .count()
            > 1
        {
            return bad("two adopts in one entry".into());
        }
        if from == self.log.id {
            return bad("an adopt from the same log".into());
        }
        let Some(root) = nodes.first() else {
            return bad("an adopt of nothing".into());
        };
        let top = self.log.top();
        let mut kinds: BTreeMap<Id, (FileKind, Option<Id>)> = BTreeMap::new();
        for (i, n) in nodes.iter().enumerate() {
            let dir = match (i, n.dirs.as_slice()) {
                (0, []) => None,
                (1.., [dir]) => Some(*dir),
                _ => return bad(format!("{} must have one place, among what comes in", n.id)),
            };
            if kinds.insert(n.id, (n.kind, dir)).is_some() {
                return bad(format!("{} comes in twice", n.id));
            }
        }
        // Each place is a dir that comes in, and the places make a tree
        // under the first node.
        for n in nodes {
            let mut at = n.id;
            for _ in 0..=nodes.len() {
                match kinds[&at] {
                    (_, None) => break,
                    (_, Some(dir)) => match kinds.get(&dir) {
                        Some((FileKind::Dir, _)) => at = dir,
                        _ => {
                            return bad(format!(
                                "{} is placed in {dir}, which is not a dir that comes in",
                                n.id
                            ));
                        }
                    },
                }
            }
            if at != root.id {
                return bad(format!("{} is not under {}", n.id, root.id));
            }
        }
        // Where the first node goes: the top dir of a split, or the dir of
        // the place `Link` in the same entry.
        let links: Vec<Id> = acts
            .iter()
            .filter_map(|a| match a {
                Act::Link {
                    dir,
                    child,
                    place: true,
                    log: None,
                    ..
                } if *child == root.id => Some(*dir),
                _ => None,
            })
            .collect();
        let root_dir = if root.id == top {
            // Only into a log that took over its top dir from another log
            // (a split), once, as a dir.
            let split = top
                != Id {
                    entry: self.log.id,
                    index: 0,
                };
            if !split || root.kind != FileKind::Dir {
                return bad("the top dir of this log cannot come in".into());
            }
            if !links.is_empty() || self.versions(top).next().is_some() {
                return bad("the top dir of this log came in already".into());
            }
            // This log trusts the owner alone with what was in the old one.
            if !self.acts_for_owner(who) {
                return Err(Error::denied(format!(
                    "{who} may not write what comes into a split: only the owner may"
                )));
            }
            None
        } else {
            let [dir] = links.as_slice() else {
                return bad(format!(
                    "{} comes in with no place Link in the same entry",
                    root.id
                ));
            };
            Some(*dir)
        };
        let epochs = self.latest_epochs();
        let key_ok = |w: &Wrapped, id: Id, dir: Option<Id>| {
            w.to == For::Node(id) && Some(w.dir) == dir && epochs.contains(&w.epoch)
        };
        for n in nodes {
            // The top dir comes in only as the first node of a split.
            if n.id == top && n.id != root.id {
                return bad("the top dir of this log cannot come in under another dir".into());
            }
            if n.id != top {
                if self.kind(n.id).is_some() {
                    return bad(format!("{} is in this log already", n.id));
                }
                // One that comes back has the kind it had.
                if self.known_kind(n.id).is_some_and(|k| k != n.kind) {
                    return bad(format!("{} comes back as another kind", n.id));
                }
                // One that comes back: the links to it from before it left
                // stop counting, so taking them away needs files.delete.
                let dirs: BTreeSet<Id> = self.links_of(n.id).map(|l| l.dir).collect();
                for dir in dirs {
                    if !self.holds(
                        who,
                        Permission::FilesDelete,
                        &self.target(&Resource::Node(dir)),
                    ) {
                        return Err(Error::denied(format!(
                            "{who} may not bring {} back: a link to it in {dir} would stop counting",
                            n.id
                        )));
                    }
                }
            }
            let dir = if n.id == root.id {
                root_dir
            } else {
                kinds[&n.id].1
            };
            if n.heads.is_empty() {
                return bad(format!("{} comes in with no version", n.id));
            }
            let versions: BTreeSet<Id> = n.heads.iter().map(|h| h.version).collect();
            if versions.len() != n.heads.len() {
                return bad(format!("{} comes in with one version twice", n.id));
            }
            for h in &n.heads {
                if !(good_name(&h.name) || n.id == top && h.name.is_empty()) {
                    return bad(format!("{:?} is not a good name", h.name));
                }
                let ok = match (n.kind, &h.key) {
                    (FileKind::Dir, key) => h.content == Content::empty() && key.is_none(),
                    (FileKind::File, Some(w)) => key_ok(w, n.id, dir),
                    (FileKind::File, None) => true,
                };
                if !ok {
                    return bad(format!("a version of {} that is not good here", n.id));
                }
            }
            let keys_ok = match n.kind {
                FileKind::File => n.keys.is_empty(),
                FileKind::Dir if n.id == top => n.keys.is_empty(),
                FileKind::Dir => n.keys.iter().all(|w| key_ok(w, n.id, dir)),
            };
            if !keys_ok {
                return bad(format!(
                    "a key of {} that is not for it, under its dir, in a newest epoch",
                    n.id
                ));
            }
        }
        let split = root_dir.is_none();
        if split {
            // The groups that come in are new here, and their owners are
            // here or come in too.
            let ids: BTreeSet<Id> = groups.iter().map(|g| g.id).collect();
            if ids.len() != groups.len() {
                return bad("a group comes in twice".into());
            }
            for g in groups {
                if self.group_owner(g.id).is_some() {
                    return bad(format!("the group {} is in this log already", g.id));
                }
                if let Principal::Group(o) = g.owner
                    && !ids.contains(&o)
                    && self.group_owner(o).is_none()
                {
                    return bad(format!("the group {} has an owner that is not here", g.id));
                }
            }
        } else if !groups.is_empty() {
            return bad("only a split brings groups".into());
        }
        // A move gives the grants as its author: who moves must be able to
        // give them again where it goes, so no grant is lost.
        let place = root_dir.map(|d| self.target(&Resource::Node(d)));
        for g in grants {
            let on_ok = match &g.on {
                Resource::Node(id) => kinds.contains_key(id),
                Resource::Group(id) => split && groups.iter().any(|x| x.id == *id),
            };
            if !on_ok || g.permissions.is_empty() {
                return bad("a grant that is not on what comes in".into());
            }
            let Some(place) = &place else {
                continue;
            };
            if let Principal::Group(to) = g.to
                && self.group_owner(to).is_none()
            {
                return bad(format!(
                    "this move would take a grant to the group {to}, which is not in the log it \
                     goes to; ask the owner to share the dir instead"
                ));
            }
            let can = g.giver == who
                && self.holds(who, Permission::AccessGive, place)
                && (g.effect == Effect::Deny
                    || g.permissions.iter().all(|p| self.holds(who, *p, place)));
            if !can {
                let given: Vec<String> = g.permissions.iter().map(ToString::to_string).collect();
                return Err(Error::denied(format!(
                    "{who} may not move this: it would take a grant ({} to {}) that {who} \
                     cannot give again where it goes; ask someone who can give access there, \
                     or the owner",
                    given.join(", "),
                    g.to
                )));
            }
        }
        Ok(())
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
        self.check_at_same_time(acts)?;
        // A dir that an earlier `Create` of this entry makes.
        let made_before = |dir: Id, index: usize| {
            dir.is_this_entry()
                && (dir.index as usize) < index
                && matches!(
                    acts.get(dir.index as usize),
                    Some(Act::Create {
                        kind: FileKind::Dir,
                        ..
                    })
                )
        };
        for (index, act) in acts.iter().enumerate() {
            if act.names_this_entry() {
                return Err(Error::invalid(
                    "an act that names an act of its own entry where it may not".into(),
                ));
            }
            match act {
                Act::Genesis { .. } => {
                    if !genesis || acts.len() != 1 {
                        return Err(Error::invalid(
                            "a genesis act that is not the first entry".into(),
                        ));
                    }
                }
                Act::Moved { node, to, genesis } => {
                    self.check_moved(who, acts, *node, *to, genesis.as_deref())?;
                }
                Act::Again { of, .. } => {
                    // Alone, or last with one ID for each other act.
                    let last = matches!(acts.last(), Some(Act::Again { .. }));
                    let others = acts.len() - 1;
                    if of.is_empty() || !last || (others > 0 && of.len() != others) {
                        return Err(Error::invalid(
                            "an `Again` act that does not name one act for each other act".into(),
                        ));
                    }
                    if of.len() > AGAIN_MAX {
                        return Err(Error::invalid(format!(
                            "an `Again` act that names more than {AGAIN_MAX} acts"
                        )));
                    }
                    // Only for acts of its own author, and only by one who
                    // may write here.
                    let names_here =
                        others == 0 || matches!(act, Act::Again { log, .. } if *log == self.log.id);
                    if names_here
                        && of.iter().any(|id| {
                            self.log
                                .known
                                .get(&id.entry)
                                .is_none_or(|k| k.entry.header.author != author)
                        })
                    {
                        return Err(Error::invalid(
                            "an `Again` act that names acts of another author".into(),
                        ));
                    }
                    if !self.may_write(who) {
                        return Err(Error::denied(format!("{who} may not write in this log")));
                    }
                }
                Act::Adopt {
                    from,
                    nodes,
                    grants,
                    groups,
                    ..
                } => {
                    self.check_adopt(who, acts, *from, nodes, (grants, groups))?;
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
                    // The dir it goes in, or the dir that the first new dir
                    // of this entry above it goes in.
                    let mut outer = *dir;
                    while made_before(outer, index) {
                        match &acts[outer.index as usize] {
                            Act::Create { dir, .. } => outer = *dir,
                            _ => break,
                        }
                    }
                    if dir.is_this_entry() {
                        if !made_before(*dir, index) {
                            return Err(Error::invalid(format!(
                                "{dir} is not a dir that an earlier act of this entry makes"
                            )));
                        }
                    } else if !self.is_dir(*dir) {
                        return Err(Error::invalid(format!("{dir} is not a dir of this log")));
                    }
                    if *kind == FileKind::Dir && *content != Content::empty() {
                        return Err(Error::invalid("a dir with content".into()));
                    }
                    need(
                        Permission::FilesCreate,
                        &self.target(&Resource::Node(outer)),
                    )?;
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
                    if self.kind(*file).is_none() {
                        return Err(Error::invalid(format!("{file} is not in this log")));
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
                    if !self.is_dir(*dir) {
                        return Err(Error::invalid(format!("{dir} is not a dir of this log")));
                    }
                    let places = acts
                        .iter()
                        .filter(
                            |a| matches!(a, Act::Link { child: c, place: true, .. } if c == child),
                        )
                        .count();
                    if *place && places > 1 {
                        return Err(Error::invalid(format!(
                            "{child} is put in two places: it has one place only"
                        )));
                    }
                    let unlinked = |from: Id| {
                        acts.iter().any(|a| {
                            matches!(a, Act::Unlink { dir: d, child: c } if *d == from && c == child)
                        })
                    };
                    if let Some(other) = log {
                        // A link to a file or dir in another log: it shows
                        // it here, and gives nothing here.
                        if *other == self.log.id || key.is_some() {
                            return Err(Error::invalid(
                                "a link to another log that names this log, or has a key".into(),
                            ));
                        }
                        if self.kind(*child).is_some() {
                            return Err(Error::invalid(format!("{child} is in this log")));
                        }
                        if *place && self.places_of(*child).any(|l| !unlinked(l.dir)) {
                            return Err(Error::invalid(format!(
                                "{child} has a place already: it has one place only"
                            )));
                        }
                        need(Permission::FilesCreate, &self.target(&Resource::Node(*dir)))?;
                        continue;
                    }
                    // The node that an `Adopt` in this entry brings: its
                    // first place here. Its key is in the `Adopt`.
                    if acts.iter().any(|a| {
                        matches!(a, Act::Adopt { nodes, .. }
                            if nodes.first().is_some_and(|n| n.id == *child))
                    }) {
                        if !place || key.is_some() {
                            return Err(Error::invalid(format!(
                                "the link of {child}, which comes in, is not a place with no key"
                            )));
                        }
                        need(Permission::FilesCreate, &self.target(&Resource::Node(*dir)))?;
                        continue;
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
                    if self.kind(*dir).is_none() {
                        return Err(Error::invalid(format!("{dir} is not in this log")));
                    }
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
                        .find(|g| g.given.id == *grant && self.gives_count(g))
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
                    // The DID log may be shown by a `Vouch` in the same
                    // entry (as in a split, which brings both).
                    let more: Vec<DidOp> = acts
                        .iter()
                        .filter_map(|a| match a {
                            Act::Vouch { ops, cert } => Some((ops, cert)),
                            _ => None,
                        })
                        .filter(|(_, cert)| {
                            NodeCert::from_bytes(&cert.0)
                                .ok()
                                .and_then(|c| fileos_id::did_hash(&c.did).ok())
                                == Some(did)
                        })
                        .flat_map(|(ops, _)| ops.iter())
                        .filter_map(|o| DidOp::from_bytes(&o.0).ok())
                        .collect();
                    let signing = self.signing_key(did, &more).ok_or_else(|| {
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
                    // The state is checked in step 3 only. The state is the
                    // one after strong removal, which step 1 does not know:
                    // else a checkpoint after a take-back at the same time
                    // as a write would not make the entries at the same
                    // time as it stale on a node that has every entry, but
                    // would on a node that compacted at it.
                    if self.causal.is_some()
                        && self.summary(entry.header.time, retention).hash() != *state
                    {
                        return Err(Error::invalid("a checkpoint whose state is wrong".into()));
                    }
                }
            }
        }
        Ok(())
    }
}
