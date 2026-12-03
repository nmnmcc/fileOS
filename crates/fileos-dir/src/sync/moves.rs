// SPDX-License-Identifier: AGPL-3.0-only

//! Splits and moves between logs, on a node.
//!
//! - [`Node::share`] gives access on a dir. When the one it is given to
//!   cannot keep the log already, the dir first gets a log of its own
//!   ([`Node::split`]), so they get that dir and nothing else.
//! - [`Node::move_to`] moves a file or dir into a dir of another log.
//! - After every change, the node settles what moves left: it follows the
//!   logs that files went to, writes its acts made at the same time as a
//!   move again in the log the files went to, and puts right its own moves
//!   that had no effect.

use std::collections::BTreeMap;

use fileos_core::{Error, Hash, SecretKey};

use super::{Event, Node, Step};
use crate::crypto::{self, For, Key};
use crate::entry::{
    Act, Adopted, Effect, Entry, FileKind, Head, Id, Permission, Principal, Resource,
};
use crate::log::{Leave, Log, Unsettled};

/// The most times a node follows a log that went on in another log, so a
/// loop of such logs ends.
const CHAIN_MAX: usize = 16;

impl Node {
    /// Says if `who` can keep `log` already, so that a grant to it needs
    /// no log of its own: the owner, a principal with `files.read` or
    /// `data.keep` on the whole log, and keys this node shares with the
    /// other nodes of the owner (the keys of apps).
    pub fn keeps_already(&self, log: &Log, who: Principal) -> bool {
        log.acts_for_owner(who)
            || log.keeps(who)
            || matches!(who, Principal::Key(k) if self.shared.iter().any(|s| s.public() == k))
    }

    /// Gives `to` the permissions on the file or dir `on` of `log`. When
    /// `on` is a dir that went to another log, the grant is given there.
    /// When `to` cannot keep the log already and `on` is a dir under the
    /// top dir, the dir first gets a log of its own (a split), so `to`
    /// gets only that dir. Gives back the log of the grant and its ID.
    ///
    /// # Errors
    ///
    /// When this node may not give it, or must split and may not.
    pub fn share(
        &mut self,
        log: Hash,
        on: Id,
        to: Principal,
        permissions: &[Permission],
        time: u64,
    ) -> Result<(Hash, Id, Step), Error> {
        let mut log = log;
        for _ in 0..CHAIN_MAX {
            match self.logs.get(&log).and_then(|s| s.moved(on)) {
                Some(next) if self.logs.contains_key(&next) => log = next,
                _ => break,
            }
        }
        let s = self
            .logs
            .get(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?;
        let is_dir = s.file(on).is_some_and(|f| f.is_dir());
        let mut step = Step::default();
        if is_dir && on != s.top() && !self.keeps_already(s, to) {
            let (new, more) = self.split(log, on, time)?;
            step.out.extend(more.out);
            step.events.extend(more.events);
            log = new;
        }
        let give = Act::Give {
            to,
            effect: Effect::Allow,
            permissions: permissions.to_vec(),
            on: Resource::Node(on),
        };
        let (entry, more) = self.write(log, time, vec![give])?;
        step.out.extend(more.out);
        step.events.extend(more.events);
        let id = Id {
            entry: entry.hash(),
            index: 0,
        };
        Ok((log, id, step))
    }

    /// Gives the dir `dir` of `log` a log of its own, owned by the owner of
    /// `log`: a new log takes over `dir` (`Genesis` with the dir), `log`
    /// says that it went there (`Moved`, with that first entry), and the
    /// new log adopts what is under it (`Adopt`), with new keys for the
    /// dirs and the grants that reached it. The paths do not change: the
    /// links to `dir` stay, and now name the new log. Gives back the new
    /// log.
    ///
    /// # Errors
    ///
    /// When this node does not act for the owner of `log` (the new log
    /// trusts only the owner with what was in `log`), when `dir` is not a
    /// dir in the tree under the top dir, or when this node lacks a key.
    pub fn split(&mut self, log: Hash, dir: Id, time: u64) -> Result<(Hash, Step), Error> {
        let s = self
            .logs
            .get(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?;
        let owner = s.owner();
        let author = self
            .mine()
            .into_iter()
            .find(|k| s.acts_for_owner(Principal::Key(k.public())))
            .ok_or_else(|| {
                Error::denied(format!(
                    "only the owner of the log ({owner}) can give this dir a log of its own, to \
                     share it with someone who cannot keep the whole log"
                ))
            })?;
        let leave = s
            .leave(dir, true)
            .filter(|l| l.nodes.first().is_some_and(|n| n.kind == FileKind::Dir))
            .ok_or_else(|| Error::invalid(format!("{dir} is not a dir under the top dir")))?;
        let data = self.data_keys_of(log, &leave)?;
        self.nonce += 1;
        let (new, genesis) = Log::create_split(owner, &author, time, self.nonce, dir);
        let id = new.id();
        let moved = Act::Moved {
            node: dir,
            to: id,
            genesis: Some(Box::new(genesis)),
        };
        let moved = self.logs[&log].prepare(&author, time, vec![moved])?;
        self.logs.insert(id, new);
        let mut step = Step::default();
        step.events.push(Event::Changed(id));
        // The keys of the new log first: what comes in is wrapped under
        // them.
        self.keep_keys(id, time, &mut step);
        let moved_id = Id {
            entry: moved.hash(),
            index: 0,
        };
        let adopt = self
            .adopt_acts(id, log, moved_id, &leave, None, &data)
            .and_then(|acts| self.logs[&id].prepare(&author, time, acts));
        let adopt = match adopt {
            Ok(adopt) => adopt,
            Err(e) => {
                self.logs.remove(&id);
                return Err(e);
            }
        };
        self.commit(log, moved, &mut step)?;
        self.commit(id, adopt, &mut step)?;
        self.upkeep_at(log, time, &mut step);
        self.upkeep_at(id, time, &mut step);
        Ok((id, step))
    }

    /// Moves the file or dir `node` of the log `from` into the dir `dir`
    /// of the log `to`: `Moved` and an `Unlink` of every place in `from`,
    /// and `Adopt` and a place `Link` in `to`, both checked before either
    /// is added. Its ID does not change. It keeps only the grants on what
    /// moves; the rest of its rights come from its new place.
    ///
    /// # Errors
    ///
    /// When a log is not here, this node may not do it (`files.delete` on
    /// the old dir, `files.read` and `files.change` on what moves,
    /// `files.create` on the new dir), or this node lacks a key.
    pub fn move_to(
        &mut self,
        from: Hash,
        node: Id,
        to: Hash,
        dir: Id,
        time: u64,
    ) -> Result<Step, Error> {
        if !self.logs.contains_key(&to) {
            return Err(Error::unavailable(format!("log {to} is not here")));
        }
        let s = self
            .logs
            .get(&from)
            .ok_or_else(|| Error::unavailable(format!("log {from} is not here")))?;
        let leave = s.leave(node, false).ok_or_else(|| {
            Error::invalid(format!("{node} is not a file or dir under the top dir"))
        })?;
        let mut acts = vec![Act::Moved {
            node,
            to,
            genesis: None,
        }];
        acts.extend(
            s.linked_in(node)
                .into_iter()
                .map(|dir| Act::Unlink { dir, child: node }),
        );
        let data = self.data_keys_of(from, &leave)?;
        let author = self.key.clone();
        let moved = self.logs[&from].prepare(&author, time, acts)?;
        let moved_id = Id {
            entry: moved.hash(),
            index: 0,
        };
        let acts = self.adopt_acts(to, from, moved_id, &leave, Some(dir), &data)?;
        let adopt = self.logs[&to].prepare(&author, time, acts)?;
        let mut step = Step::default();
        self.commit(from, moved, &mut step)?;
        self.commit(to, adopt, &mut step)?;
        self.upkeep_at(from, time, &mut step);
        self.upkeep_at(to, time, &mut step);
        Ok(step)
    }

    /// Adds an entry that [`Log::prepare`] made, and sends it on.
    fn commit(&mut self, log: Hash, entry: Entry, step: &mut Step) -> Result<(), Error> {
        self.logs
            .get_mut(&log)
            .ok_or_else(|| Error::unavailable(format!("log {log} is not here")))?
            .insert(vec![entry.clone()])?;
        step.events.push(Event::Changed(log));
        self.send_on(log, &[entry], None, step);
        Ok(())
    }

    /// The data keys of the newest versions of the files that leave `log`,
    /// by (file, commitment).
    fn data_keys_of(&self, log: Hash, leave: &Leave) -> Result<BTreeMap<(Id, Hash), Key>, Error> {
        let s = &self.logs[&log];
        let ring = self.keyring(log);
        let mut out = BTreeMap::new();
        for n in &leave.nodes {
            for v in &n.heads {
                let Some(w) = &v.key else {
                    continue;
                };
                let key = s
                    .data_keys(&ring, n.id, v)
                    .into_iter()
                    .find(|k| crypto::commit(k) == w.commit)
                    .ok_or_else(|| {
                        Error::unavailable(format!("this node has no key for {}", n.id))
                    })?;
                out.insert((n.id, w.commit), key);
            }
        }
        Ok(out)
    }

    /// The acts that bring `leave` into the log `log`: an `Adopt`, with new
    /// keys for the dirs and the data keys of the files wrapped under them
    /// in the newest epoch of `log`, and for a move (`dir`) the place
    /// `Link` of the node that moves.
    fn adopt_acts(
        &mut self,
        log: Hash,
        from: Hash,
        moved: Id,
        leave: &Leave,
        dir: Option<Id>,
        data: &BTreeMap<(Id, Hash), Key>,
    ) -> Result<Vec<Act>, Error> {
        let s = &self.logs[&log];
        let top = s.top();
        let epoch = s.epoch();
        let ring = self.keyring(log);
        let root = leave
            .nodes
            .first()
            .map(|n| n.id)
            .ok_or_else(|| Error::invalid("nothing moves".into()))?;
        let no_key = || Error::unavailable("this node has no key for the dir yet".into());
        // The key of each dir that comes in, and of the dir it goes into.
        let mut keys: BTreeMap<Id, Key> = BTreeMap::new();
        if let Some(epoch) = epoch {
            match dir {
                Some(d) => {
                    keys.insert(d, ring.dir(epoch, d).ok_or_else(no_key)?);
                }
                None => {
                    keys.insert(top, ring.dir(epoch, top).ok_or_else(no_key)?);
                }
            }
            for n in &leave.nodes {
                if n.kind == FileKind::Dir && n.id != top {
                    keys.insert(n.id, self.random.key());
                }
            }
        }
        let mut nodes = Vec::new();
        for n in &leave.nodes {
            let place = if n.id == root { dir } else { n.dir };
            let wrap = |random: &mut crypto::Random, key: &Key| -> Result<_, Error> {
                let (Some(epoch), Some(place)) = (epoch, place) else {
                    return Err(Error::unavailable("the log has no keys yet".into()));
                };
                Ok(crypto::wrap(
                    &keys[&place],
                    epoch,
                    place,
                    For::Node(n.id),
                    key,
                    random,
                ))
            };
            let mut heads = Vec::new();
            for v in &n.heads {
                let key = match &v.key {
                    Some(w) if n.kind == FileKind::File => {
                        Some(wrap(&mut self.random, &data[&(n.id, w.commit)])?)
                    }
                    _ => None,
                };
                heads.push(Head {
                    version: v.id,
                    name: v.name.clone(),
                    content: v.content,
                    author: v.author,
                    time: v.time,
                    key,
                });
            }
            let mut wraps = Vec::new();
            if n.kind == FileKind::Dir && n.id != top && epoch.is_some() {
                let key = keys[&n.id];
                wraps.push(wrap(&mut self.random, &key)?);
            }
            nodes.push(Adopted {
                id: n.id,
                kind: n.kind,
                heads,
                dirs: n.dir.filter(|_| n.id != root).into_iter().collect(),
                keys: wraps,
            });
        }
        // The grants of a move are given by its author: only they vouch
        // for them here.
        let mut grants = leave.grants.clone();
        if dir.is_some() {
            for g in &mut grants {
                g.giver = Principal::Key(self.key.public());
            }
        }
        let mut acts = vec![Act::Adopt {
            from,
            moved,
            nodes,
            grants,
            groups: leave.groups.clone(),
        }];
        if dir.is_none() {
            // A split: the identities its grants and groups name are shown
            // in the new log too.
            let dids: std::collections::BTreeSet<Hash> = leave
                .grants
                .iter()
                .flat_map(|g| [g.giver, g.to])
                .chain(leave.groups.iter().map(|g| g.owner))
                .filter_map(|p| match p {
                    Principal::Identity(d) => Some(d),
                    _ => None,
                })
                .collect();
            acts.extend(self.logs[&from].vouches_of(&dids));
        }
        if let Some(dir) = dir {
            acts.push(Act::Link {
                dir,
                child: root,
                log: None,
                place: true,
                key: None,
            });
        }
        Ok(acts)
    }

    /// Settles what moves between logs left, in every log here that has
    /// a move: follows the logs that files and dirs went to (when this
    /// node could read them), and does what is unsettled for each of its
    /// keys. What is left to do comes from the logs alone, and each thing
    /// is marked done in the logs (with `Again` acts), so a node that stops
    /// does it when it starts again, and never does it twice.
    pub(super) fn settle(&mut self, time: u64, step: &mut Step) {
        if self.settling {
            return;
        }
        self.settling = true;
        // What one round writes can leave more to do, such as the acts of a
        // log that now goes on in another.
        for _ in 0..CHAIN_MAX {
            let logs: Vec<Hash> = self
                .logs
                .values()
                .filter(|s| s.has_moves())
                .map(Log::id)
                .collect();
            let mut wrote = false;
            for log in logs {
                wrote |= self.settle_log(log, time, step);
            }
            if !wrote {
                break;
            }
        }
        self.settling = false;
    }

    /// Settles what moves left in `log`. Gives back true when it wrote.
    fn settle_log(&mut self, log: Hash, time: u64, step: &mut Step) -> bool {
        let Some(s) = self.logs.get(&log) else {
            return false;
        };
        let mine = self.mine();
        let mut follow = Vec::new();
        for m in s.moves() {
            if m.ids.is_empty() || self.logs.contains_key(&m.to) || self.wanted.contains(&m.to) {
                continue;
            }
            let read = mine.iter().any(|k| {
                s.may_before(
                    m.act.entry,
                    Principal::Key(k.public()),
                    Permission::FilesRead,
                    &Resource::Node(m.node),
                )
            });
            if read {
                follow.push(m.to);
            }
        }
        for to in follow {
            let more = self.follow(to);
            step.out.extend(more.out);
        }
        let mut wrote = false;
        for key in mine {
            let Some(items) = self.logs.get(&log).map(|s| s.unsettled(key.public())) else {
                break;
            };
            for item in items {
                wrote |= self.settle_one(log, &key, &item, time, step);
            }
        }
        wrote
    }

    /// Does one unsettled thing, if it can now. Gives back true when it
    /// wrote.
    fn settle_one(
        &mut self,
        from: Hash,
        key: &SecretKey,
        item: &Unsettled,
        time: u64,
        step: &mut Step,
    ) -> bool {
        match item {
            Unsettled::Lost {
                act,
                node,
                to,
                split,
                ..
            } => self.lost(from, key, (*act, *node), *to, *split, time, step),
            Unsettled::Adopt {
                entry,
                time: at,
                acts,
            } => self.adopt_again(from, key, *entry, *at, acts, step),
            Unsettled::Carry {
                to,
                time: at,
                acts,
                node,
                moved,
                ..
            } => {
                let Some(end) = self.end_of(*to) else {
                    if !self.wanted.contains(to) {
                        let more = self.follow(*to);
                        step.out.extend(more.out);
                    }
                    return false;
                };
                // Wait for what moved to be there: the `Adopt` of this
                // move, or the top dir of the log it went on in.
                let t = &self.logs[&end];
                // Never into a log of another owner: what this node wrote
                // there would go to people it was not for. It stays out;
                // the person is told.
                if self.logs.get(&from).is_some_and(|s| s.owner() != t.owner()) {
                    return self.not_carried(from, end, *node, key, acts, *at, step);
                }
                let whole = self.logs.get(&from).is_some_and(|s| s.top() == *node);
                let there = if end == from {
                    true
                } else if end == *to && !whole {
                    t.adopted(*moved)
                } else {
                    t.file(t.top()).is_some()
                };
                if !there {
                    return false;
                }
                self.carry(from, end, *node, key, *at, acts, step)
            }
        }
    }

    /// Acts of this node that had no effect in `from` because of a move to
    /// `to`, a log of another owner: they are not written there. `from`
    /// says so (an `Again` act alone), and the person is told once.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is a part of what was moved, and they come from one place"
    )]
    fn not_carried(
        &mut self,
        from: Hash,
        to: Hash,
        node: Id,
        key: &SecretKey,
        acts: &[(Id, Act)],
        time: u64,
        step: &mut Step,
    ) -> bool {
        let of: Vec<Id> = acts.iter().map(|(id, _)| *id).collect();
        let note = Act::Again { log: to, of };
        let Ok((_, more)) = self.write_entry(from, key, time, vec![note]) else {
            return false;
        };
        step.out.extend(more.out);
        step.events.push(Event::NotCarried { log: from, node });
        true
    }

    /// The log that `log` goes on in, after every log that went on in
    /// another; `None` when one on the way is not here.
    fn end_of(&self, log: Hash) -> Option<Hash> {
        let mut at = log;
        for _ in 0..CHAIN_MAX {
            match self.logs.get(&at)?.moved_to() {
                Some(next) => at = next,
                None => return Some(at),
            }
        }
        Some(at)
    }

    /// A move of `node` by this node, from `from` to `to`, had no effect in
    /// `from`. For a split, the log that lost goes on in the log that won,
    /// or in a new split when the dir is still in `from`. For a move, what
    /// it brought into `to` is taken out of the tree there, when no other
    /// move took `node` to `to`.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is a part of what was moved, and they come from one place"
    )]
    fn lost(
        &mut self,
        from: Hash,
        key: &SecretKey,
        (moved, node): (Id, Id),
        to: Hash,
        split: bool,
        time: u64,
        step: &mut Step,
    ) -> bool {
        let Some(s) = self.logs.get(&from) else {
            return false;
        };
        let went = s.moved(node);
        if went == Some(to) {
            return false;
        }
        let still = s.file(node).is_some();
        let Some(t) = self.logs.get(&to) else {
            return false;
        };
        if split {
            // The log that lost goes on where the dir is now. Once it says
            // so, or once this node has said it cannot, there is nothing
            // more to do.
            if t.moved_to().is_some() || s.written_again(key.public()).contains_key(&moved) {
                return false;
            }
            let genesis = match went {
                Some(_) => s.split_genesis(node),
                None if still => self.split(from, node, time).ok().and_then(|(w, more)| {
                    step.out.extend(more.out);
                    step.events.extend(more.events);
                    self.logs.get(&w).and_then(Log::genesis).cloned()
                }),
                None => None,
            };
            let Some(genesis) = genesis else {
                // The dir went elsewhere (a move into a log of another
                // owner), or is gone: the log that lost stays a log of its
                // own, with what it has. The old log says this node knows,
                // and the person is told once.
                let note = Act::Again {
                    log: to,
                    of: vec![moved],
                };
                if let Ok((_, more)) = self.write_entry(from, key, time, vec![note]) {
                    step.out.extend(more.out);
                    step.events.push(Event::MoveLost { log: from, node });
                    return true;
                }
                return false;
            };
            let act = Act::Moved {
                node: self.logs[&to].top(),
                to: genesis.hash(),
                genesis: Some(Box::new(genesis)),
            };
            let Ok(more) = self.write_inner(to, key, time, vec![act]) else {
                return false;
            };
            step.out.extend(more.out);
            step.events.extend(more.events);
            step.events.push(Event::MoveLost { log: from, node });
            return true;
        }
        // A move: take its copy out of the tree in `to`, once. The `Again`
        // act says it was done, so links made later stay.
        if t.written_again(key.public()).contains_key(&moved) || t.file(node).is_none() {
            return false;
        }
        let mut acts: Vec<Act> = t
            .linked_in(node)
            .into_iter()
            .map(|dir| Act::Unlink { dir, child: node })
            .collect();
        if acts.is_empty() {
            return false;
        }
        acts.push(Act::Again {
            log: from,
            of: vec![moved; acts.len()],
        });
        let Ok(more) = self.write_inner(to, key, time, acts) else {
            return false;
        };
        step.out.extend(more.out);
        step.events.extend(more.events);
        step.events.push(Event::MoveLost { log: from, node });
        true
    }

    /// An `Adopt` by this node in `log` had no effect: it was made at the
    /// same time as a checkpoint, or an adopt of the same IDs at the same
    /// time came first (which may be a false copy from someone who may
    /// write here). When the move it is for took effect in the old log,
    /// what it brings must not be lost:
    ///
    /// - when its IDs are free here, it is written again on top, with its
    ///   keys wrapped again in the newest epoch;
    /// - when they are taken, it is written as a copy with new IDs, in the
    ///   same dir;
    /// - when that is not allowed, the copy goes back to the old log, in
    ///   the dir it was in (or the top dir).
    ///
    /// The person is told when it is a copy. Each way ends with an `Again`
    /// act that names the acts of the first entry, so it is done once.
    fn adopt_again(
        &mut self,
        log: Hash,
        key: &SecretKey,
        entry: Hash,
        time: u64,
        acts: &[Act],
        step: &mut Step,
    ) -> bool {
        let Some(Act::Adopt {
            from, nodes, moved, ..
        }) = acts.iter().find(|a| matches!(a, Act::Adopt { .. }))
        else {
            return false;
        };
        let (from, moved) = (*from, *moved);
        let Some(root) = nodes.first().map(|n| n.id) else {
            return false;
        };
        let Some(s) = self.logs.get(&log) else {
            return false;
        };
        let of: Vec<Id> = (0..acts.len())
            .map(|index| Id {
                entry,
                index: index as u32,
            })
            .collect();
        let me = key.public();
        // Done only when an entry that wrote it again, or a copy of it,
        // takes effect: one that lost to something at the same time does
        // not count, and the next way is tried.
        let done = |l: Option<&Log>| l.is_some_and(|l| l.again_in_effect(me, of[0]));
        if done(Some(s)) || done(self.logs.get(&from)) {
            return false;
        }
        let taken = s.file(root).is_some();
        let split = s.top() == root;
        if taken && split {
            return false;
        }
        match self.logs.get(&from) {
            Some(old) if old.moved(root) == Some(log) => {}
            _ => return false,
        }
        if !taken && let Some(mut again) = self.rekey_adopt(log, acts) {
            again.push(Act::Again {
                log,
                of: of.clone(),
            });
            if let Ok(more) = self.write_inner(log, key, time, again) {
                step.out.extend(more.out);
                step.events.extend(more.events);
                step.events.push(Event::Again { log, entries: 1 });
                return true;
            }
        }
        // A copy, made of new files and dirs: first where it was to go,
        // then back where it came from. Their IDs are those of their own
        // `Create` acts, so no one can take them.
        let link = acts.iter().find_map(|a| match a {
            Act::Link {
                dir,
                child,
                place: true,
                ..
            } if *child == root => Some(*dir),
            _ => None,
        });
        let back = self.logs.get(&from).map(|old| {
            let dir = old
                .acts_of(moved.entry)
                .and_then(|acts| {
                    acts.iter().find_map(|a| match a {
                        Act::Unlink { dir, child } if *child == root => Some(*dir),
                        _ => None,
                    })
                })
                .filter(|d| old.file(*d).is_some())
                .unwrap_or_else(|| old.top());
            (from, dir)
        });
        let Some(data) = self.adopt_data_keys((log, from), nodes) else {
            if self.told.insert(of[0]) {
                step.events.push(Event::MoveLost { log, node: root });
            }
            return false;
        };
        for (into, dir) in link.map(|d| (log, d)).into_iter().chain(back) {
            let mark = Act::Again {
                log,
                of: vec![of[0]],
            };
            if self.copy_as_creates((into, dir), key, time, nodes, &data, mark, step) {
                step.events.push(Event::MoveLost { log, node: root });
                return true;
            }
        }
        // No way works now: it is tried again on later changes.
        if self.told.insert(of[0]) {
            step.events.push(Event::MoveLost { log, node: root });
        }
        false
    }

    /// The data key of each head of `nodes` (by file and version), opened
    /// with the keys this node holds for `log`, or else for the log `from`
    /// where the version was written. `None` when one cannot be opened.
    fn adopt_data_keys(
        &mut self,
        (log, from): (Hash, Hash),
        nodes: &[crate::entry::Adopted],
    ) -> Option<BTreeMap<(Id, Id), Key>> {
        let mut old: BTreeMap<(Hash, Id), Key> = self.keyring(log).dirs.clone();
        let from_ring = self.keyring(from);
        let mut out = BTreeMap::new();
        for n in nodes {
            if n.kind == FileKind::Dir {
                for w in &n.keys {
                    if let Some(key) = old
                        .get(&(w.epoch, w.dir))
                        .and_then(|kek| crypto::unwrap(kek, w))
                    {
                        old.insert((w.epoch, n.id), key);
                    }
                }
            }
            for h in &n.heads {
                let Some(w) = &h.key else {
                    continue;
                };
                let data = old
                    .get(&(w.epoch, w.dir))
                    .and_then(|kek| crypto::unwrap(kek, w))
                    .or_else(|| {
                        self.logs
                            .get(&from)?
                            .version_key(&from_ring, n.id, h.version, w.commit)
                    })?;
                out.insert((n.id, h.version), data);
            }
        }
        Some(out)
    }

    /// Writes `nodes` (each after the dir it is in) as new files and dirs
    /// under `dir` of the log `into`: one entry for each depth, as a
    /// `Create` can only name a dir that is there. A file with more than
    /// one newest version becomes one file for each. The first entry ends
    /// with `mark`, one ID for each `Create`. Gives back true when the
    /// first entry was written.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is a part of the copy, and they come from one place"
    )]
    fn copy_as_creates(
        &mut self,
        (into, dir): (Hash, Id),
        key: &SecretKey,
        time: u64,
        nodes: &[crate::entry::Adopted],
        data: &BTreeMap<(Id, Id), Key>,
        mark: Act,
        step: &mut Step,
    ) -> bool {
        let Some(s) = self.logs.get(&into) else {
            return false;
        };
        let epoch = s.epoch();
        let me = key.public();
        // The new ID and key of each dir that is made.
        let mut dirs: BTreeMap<Id, (Id, Option<Key>)> = BTreeMap::new();
        let top = match epoch {
            Some(e) => match self.keyring(into).dir(e, dir) {
                Some(k) => Some(k),
                None => return false,
            },
            None => None,
        };
        let root = nodes.first().map(|n| n.id);
        let mut level: Vec<&crate::entry::Adopted> = nodes.iter().take(1).collect();
        let mut first = true;
        while !level.is_empty() {
            let mut acts = Vec::new();
            // For each act: the node it makes, when it is a dir, with the
            // new key.
            let mut made: Vec<Option<(Id, Option<Key>)>> = Vec::new();
            for n in &level {
                let (place, kek) = if Some(n.id) == root {
                    (dir, top)
                } else {
                    let parent = n.dirs.first().copied();
                    match parent.and_then(|p| dirs.get(&p)) {
                        Some((id, k)) => (*id, *k),
                        None => continue,
                    }
                };
                let wrap = |random: &mut crypto::Random, k: &Key| match (epoch, kek) {
                    (Some(e), Some(kek)) => {
                        Some(crypto::wrap(&kek, e, place, For::New(me), k, random))
                    }
                    _ => None,
                };
                if n.kind == FileKind::Dir {
                    let new = epoch.map(|_| self.random.key());
                    let name = n.heads.first().map_or("dir", |h| h.name.as_str());
                    acts.push(Act::Create {
                        kind: FileKind::Dir,
                        dir: place,
                        name: name.to_string(),
                        content: crate::Content::empty(),
                        key: new.as_ref().and_then(|k| wrap(&mut self.random, k)),
                    });
                    made.push(Some((n.id, new)));
                } else {
                    for h in &n.heads {
                        let k = data.get(&(n.id, h.version));
                        acts.push(Act::Create {
                            kind: FileKind::File,
                            dir: place,
                            name: h.name.clone(),
                            content: h.content,
                            key: k.and_then(|k| wrap(&mut self.random, k)),
                        });
                        made.push(None);
                    }
                }
            }
            if acts.is_empty() {
                break;
            }
            if first {
                let Act::Again { log, of } = &mark else {
                    return false;
                };
                acts.push(Act::Again {
                    log: *log,
                    of: vec![of[0]; acts.len()],
                });
            }
            let Ok((entry, more)) = self.write_entry(into, key, time, acts) else {
                return !first;
            };
            first = false;
            step.out.extend(more.out);
            step.events.extend(more.events);
            let hash = entry.hash();
            for (index, m) in made.into_iter().enumerate() {
                if let Some((was, k)) = m {
                    dirs.insert(
                        was,
                        (
                            Id {
                                entry: hash,
                                index: index as u32,
                            },
                            k,
                        ),
                    );
                }
            }
            let ids: std::collections::BTreeSet<Id> = level.iter().map(|n| n.id).collect();
            level = nodes
                .iter()
                .filter(|n| n.dirs.first().is_some_and(|d| ids.contains(d)))
                .collect();
        }
        !first
    }

    /// The acts of an `Adopt` (and its `Link`), with its keys opened with
    /// the keys this node holds for `log`, and wrapped again in the newest
    /// epoch there: new keys for the dirs, and the same data keys. `None`
    /// when it cannot open them.
    fn rekey_adopt(&mut self, log: Hash, acts: &[Act]) -> Option<Vec<Act>> {
        let s = self.logs.get(&log)?;
        let Some(epoch) = s.epoch() else {
            return Some(acts.to_vec());
        };
        let top = s.top();
        let ring = self.keyring(log);
        let link = acts.iter().find_map(|a| match a {
            Act::Link {
                dir, place: true, ..
            } => Some(*dir),
            _ => None,
        });
        let mut out = Vec::new();
        for act in acts {
            let Act::Adopt {
                from,
                moved,
                nodes,
                grants,
                groups,
            } = act
            else {
                out.push(act.clone());
                continue;
            };
            // The old keys of the dirs, opened from the top down, and new
            // ones.
            let mut old: BTreeMap<(Hash, Id), Key> = ring.dirs.clone();
            let mut new: BTreeMap<Id, Key> = BTreeMap::new();
            new.insert(top, ring.dir(epoch, top)?);
            if let Some(d) = link {
                new.insert(d, ring.dir(epoch, d)?);
            }
            let mut nodes = nodes.clone();
            for n in &mut nodes {
                let place = n.dirs.first().copied().or(link);
                if n.kind == FileKind::Dir && n.id != top {
                    for w in &n.keys {
                        if let Some(key) = old
                            .get(&(w.epoch, w.dir))
                            .and_then(|kek| crypto::unwrap(kek, w))
                        {
                            old.insert((w.epoch, n.id), key);
                        }
                    }
                    let key = self.random.key();
                    new.insert(n.id, key);
                    let place = place?;
                    n.keys = vec![crypto::wrap(
                        &new[&place],
                        epoch,
                        place,
                        For::Node(n.id),
                        &key,
                        &mut self.random,
                    )];
                }
                for h in &mut n.heads {
                    let Some(w) = &h.key else {
                        continue;
                    };
                    let data = old
                        .get(&(w.epoch, w.dir))
                        .and_then(|kek| crypto::unwrap(kek, w))?;
                    let place = place?;
                    h.key = Some(crypto::wrap(
                        &new[&place],
                        epoch,
                        place,
                        For::Node(n.id),
                        &data,
                        &mut self.random,
                    ));
                }
            }
            out.push(Act::Adopt {
                from: *from,
                moved: *moved,
                nodes,
                grants: grants.clone(),
                groups: groups.clone(),
            });
        }
        Some(out)
    }

    /// Writes again, in the log `to`, acts of this node from `from` that
    /// were about files that went to `to` at the same time (or in a log
    /// that went on in `to`), or (for `to` the same as `from`) acts that
    /// had no effect for another reason. Keys are wrapped again under the
    /// keys of `to`, and IDs that this node made again there are used in
    /// place of the old ones. Each entry ends with an `Again` act that
    /// names the acts it writes again; then an `Again` act in `from` says
    /// that all of them are done, also those that could not be written
    /// there (they are left out, and the person is told). Acts that an
    /// `Again` act in `to` names already are not written twice. Gives back
    /// true when it wrote, and writes nothing while this node lacks the
    /// keys of `to` that it needs.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is a part of what was moved, and they come from one place"
    )]
    fn carry(
        &mut self,
        from: Hash,
        to: Hash,
        node: Id,
        key: &SecretKey,
        time: u64,
        acts: &[(Id, Act)],
        step: &mut Step,
    ) -> bool {
        let done = self.logs[&to].written_again(key.public());
        let mut out = Vec::new();
        // The act that each act in `out` writes again.
        let mut of = Vec::new();
        for (old, act) in acts {
            if done.contains_key(old) {
                continue;
            }
            if to == from {
                out.push(act.clone());
                of.push(*old);
                continue;
            }
            let Some(again) = self.translate((from, &done), to, node, key, act) else {
                return false;
            };
            for again in again {
                out.push(again);
                of.push(*old);
            }
        }
        let mut written = 0;
        if !out.is_empty() {
            // All in one entry; when that is not allowed, each act alone.
            let mut all = out.clone();
            all.push(Act::Again {
                log: from,
                of: of.clone(),
            });
            match self.write_entry(to, key, time, all) {
                Ok((_, more)) => {
                    written += 1;
                    step.out.extend(more.out);
                }
                Err(_) => {
                    for (act, old) in out.into_iter().zip(of) {
                        let one = vec![
                            act,
                            Act::Again {
                                log: from,
                                of: vec![old],
                            },
                        ];
                        if let Ok((_, more)) = self.write_entry(to, key, time, one) {
                            written += 1;
                            step.out.extend(more.out);
                        }
                    }
                }
            }
        }
        if written > 0 {
            step.events.push(Event::Changed(to));
            step.events.push(Event::Again {
                log: to,
                entries: written,
            });
        }
        // Then `from` says that all of them are done.
        let noted = self.logs[&from].written_again(key.public());
        let left: Vec<Id> = acts
            .iter()
            .map(|(old, _)| *old)
            .filter(|old| !noted.contains_key(old))
            .collect();
        if !left.is_empty() {
            let note = Act::Again { log: to, of: left };
            if let Ok((_, more)) = self.write_entry(from, key, time, vec![note]) {
                step.out.extend(more.out);
                written += 1;
            }
        }
        written > 0
    }

    /// `act` of the log `from`, as it is written again in the log `to`:
    /// none, one, or (for a take-back of an adopted grant) more acts.
    /// `None` while this node lacks a key of `to` that it needs.
    fn translate(
        &mut self,
        (from, done): (Hash, &BTreeMap<Id, Option<Id>>),
        to: Hash,
        node: Id,
        key: &SecretKey,
        act: &Act,
    ) -> Option<Vec<Act>> {
        let t = self.logs.get(&to)?;
        let here = |id: Id| t.file(id).is_some();
        let map = |id: Id| done.get(&id).copied().flatten().unwrap_or(id);
        match act {
            Act::Create {
                kind,
                dir,
                name,
                content,
                key: wrapped,
            } => {
                let dir = map(*dir);
                if !here(dir) {
                    return Some(Vec::new());
                }
                let key = match (kind, wrapped) {
                    (_, None) => None,
                    (FileKind::Dir, Some(_)) => self.new_dir_key(to, dir, key.public()).ok()?,
                    (FileKind::File, Some(w)) => {
                        let Some(data) = self.open_wrap(from, w) else {
                            return Some(Vec::new());
                        };
                        Some(self.wrap_in(to, dir, For::New(key.public()), &data)?)
                    }
                };
                Some(vec![Act::Create {
                    kind: *kind,
                    dir,
                    name: name.clone(),
                    content: *content,
                    key,
                }])
            }
            Act::Change {
                file,
                name,
                content,
                key: wrapped,
                ..
            } => {
                let file = map(*file);
                let Some(f) = t.file(file) else {
                    return Some(Vec::new());
                };
                let parents = f.versions.iter().map(|v| v.id).collect();
                let dir = t.key_dirs(file).first().copied();
                let key = match wrapped {
                    None => None,
                    Some(w) => {
                        let (Some(data), Some(dir)) = (self.open_wrap(from, w), dir) else {
                            return Some(Vec::new());
                        };
                        Some(self.wrap_in(to, dir, For::Node(file), &data)?)
                    }
                };
                Some(vec![Act::Change {
                    file,
                    parents,
                    name: name.clone(),
                    content: *content,
                    key,
                }])
            }
            Act::Link {
                dir,
                child,
                log,
                place,
                ..
            } => {
                let (dir, child) = (map(*dir), map(*child));
                if !here(dir) {
                    return Some(Vec::new());
                }
                let key = if *place && log.is_none() {
                    self.link_key(to, child, dir).ok().flatten()
                } else {
                    None
                };
                Some(vec![Act::Link {
                    dir,
                    child,
                    log: *log,
                    place: *place,
                    key,
                }])
            }
            Act::Unlink { dir, child } => Some(vec![Act::Unlink {
                dir: map(*dir),
                child: map(*child),
            }]),
            Act::Give {
                to: who,
                effect,
                permissions,
                on,
            } => {
                let on = match on {
                    // A grant on a dir above the dir that went to its own
                    // log at the same time reaches it there as a grant on
                    // it.
                    Resource::Node(id) => {
                        let id = map(*id);
                        Resource::Node(if here(id) { id } else { node })
                    }
                    Resource::Group(_) => return Some(Vec::new()),
                };
                Some(vec![Act::Give {
                    to: *who,
                    effect: *effect,
                    permissions: permissions.clone(),
                    on,
                }])
            }
            Act::Take { grant } => {
                let adopted = t.adopted_grants(*grant);
                Some(if adopted.is_empty() {
                    vec![Act::Take { grant: map(*grant) }]
                } else {
                    adopted
                        .into_iter()
                        .map(|grant| Act::Take { grant })
                        .collect()
                })
            }
            _ => Some(Vec::new()),
        }
    }

    /// Opens a key wrapped in the log `log`, with the keys this node holds.
    fn open_wrap(&self, log: Hash, w: &crypto::Wrapped) -> Option<Key> {
        let kek = self.keyring(log).dir(w.epoch, w.dir)?;
        crypto::unwrap(&kek, w)
    }

    /// Wraps `key` for `to` under the key of `dir` in the newest epoch of
    /// `log`. `None` when this node lacks the key of the dir.
    fn wrap_in(&mut self, log: Hash, dir: Id, to: For, key: &Key) -> Option<crypto::Wrapped> {
        let epoch = self.logs.get(&log)?.epoch()?;
        let kek = self.keyring(log).dir(epoch, dir)?;
        Some(crypto::wrap(&kek, epoch, dir, to, key, &mut self.random))
    }
}
