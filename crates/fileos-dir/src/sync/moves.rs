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
        let mut acts = vec![Act::Adopt {
            from,
            moved,
            nodes,
            grants: leave.grants.clone(),
        }];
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

    /// Settles what moves between logs left in `log`: follows the logs
    /// that files and dirs went to (when this node could read them), takes
    /// what is unsettled for each of its keys, and does what it can of all
    /// that waits.
    pub(super) fn settle(&mut self, log: Hash, time: u64, step: &mut Step) {
        let Some(s) = self.logs.get(&log) else {
            return;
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
        for key in mine {
            let items = self
                .logs
                .get_mut(&log)
                .map(|s| s.unsettled(key.public()))
                .unwrap_or_default();
            self.pending
                .extend(items.into_iter().map(|u| (log, key.clone(), u)));
        }
        if self.pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending);
        for (from, key, item) in pending {
            if !self.settle_one(from, &key, &item, time, step) {
                self.pending.push((from, key, item));
            }
        }
    }

    /// Does one unsettled thing. Gives back false when it must wait, for
    /// a log that is not here yet.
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
                node, to, split, ..
            } => {
                self.lost(from, key, *node, *to, *split, time, step);
                true
            }
            Unsettled::Adopt { time: at, acts, .. } => {
                self.adopt_again(from, key, *at, acts, step);
                true
            }
            Unsettled::Carry {
                to,
                time: at,
                acts,
                node,
                moved,
                ..
            } => {
                let Some(end) = self.end_of(*to) else {
                    let more = self.follow(*to);
                    step.out.extend(more.out);
                    return false;
                };
                // Wait for what moved to be there: the `Adopt` of this
                // move, or the top dir of the log it went on in.
                let t = &self.logs[&end];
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
        node: Id,
        to: Hash,
        split: bool,
        time: u64,
        step: &mut Step,
    ) {
        let Some(s) = self.logs.get(&from) else {
            return;
        };
        let went = s.moved(node);
        if went == Some(to) {
            return;
        }
        let still = s.file(node).is_some();
        step.events.push(Event::MoveLost { log: from, node });
        if !self.logs.contains_key(&to) {
            return;
        }
        if split {
            // The log that lost goes on where the dir is now.
            let winner = match went {
                Some(w) => Some(w),
                None if still => self.split(from, node, time).ok().map(|(w, more)| {
                    step.out.extend(more.out);
                    step.events.extend(more.events);
                    w
                }),
                None => None,
            };
            let Some(winner) = winner else {
                return;
            };
            let t = &self.logs[&to];
            if t.moved_to().is_none() {
                let act = Act::Moved {
                    node: t.top(),
                    to: winner,
                    genesis: None,
                };
                if let Ok(more) = self.write_inner(to, key, time, vec![act]) {
                    step.out.extend(more.out);
                    step.events.extend(more.events);
                    // Its acts go on in the log that won.
                    self.settle(to, time, step);
                }
            }
            return;
        }
        // A move: take its copy out of the tree in `to`, if it is there.
        let t = &self.logs[&to];
        if t.file(node).is_none() {
            return;
        }
        let acts: Vec<Act> = t
            .linked_in(node)
            .into_iter()
            .map(|dir| Act::Unlink { dir, child: node })
            .collect();
        if !acts.is_empty()
            && let Ok(more) = self.write_inner(to, key, time, acts)
        {
            step.out.extend(more.out);
            step.events.extend(more.events);
        }
    }

    /// An `Adopt` by this node in `log` had no effect (it was made at the
    /// same time as a checkpoint). When the move it is for took effect in
    /// the old log and what it brings is not here, it is written again on
    /// top, with its keys wrapped again in the newest epoch.
    fn adopt_again(
        &mut self,
        log: Hash,
        key: &SecretKey,
        time: u64,
        acts: &[Act],
        step: &mut Step,
    ) {
        let Some(Act::Adopt { from, nodes, .. }) =
            acts.iter().find(|a| matches!(a, Act::Adopt { .. }))
        else {
            return;
        };
        let Some(root) = nodes.first().map(|n| n.id) else {
            return;
        };
        let Some(s) = self.logs.get(&log) else {
            return;
        };
        if s.file(root).is_some() {
            return;
        }
        if let Some(old) = self.logs.get(from)
            && old.moved(root) != Some(log)
        {
            return;
        }
        let Some(acts) = self.rekey_adopt(log, acts) else {
            step.events.push(Event::MoveLost { log, node: root });
            return;
        };
        if let Ok(more) = self.write_inner(log, key, time, acts) {
            step.out.extend(more.out);
            step.events.extend(more.events);
            step.events.push(Event::Again { log, entries: 1 });
        }
    }

    /// The acts of an `Adopt` (and its `Link`) with every key wrapped again
    /// in the newest epoch of `log`: new keys for the dirs, and the same
    /// data keys, opened with the keys this node holds. `None` when it
    /// cannot open them.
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
            });
        }
        Some(out)
    }

    /// Writes again, in the log `to`, acts of this node from `from` that
    /// were about files that went to `to` at the same time (or in a log
    /// that went on in `to`). Keys are wrapped again under the keys of
    /// `to`, and IDs that this node made again there are used in place of
    /// the old ones. Acts that cannot be written there are left out; the
    /// person is told. Gives back false, and writes nothing, while this
    /// node lacks the keys of `to` that it needs.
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
        let mut out = Vec::new();
        // (the place in `out`, the old ID) of each file, dir or grant that
        // is made again.
        let mut made: Vec<(usize, Id)> = Vec::new();
        for (old, act) in acts {
            if to == from {
                out.push(act.clone());
                continue;
            }
            let Some(again) = self.translate(from, to, node, key, act) else {
                return false;
            };
            for again in again {
                if matches!(again, Act::Create { .. } | Act::Give { .. }) {
                    made.push((out.len(), *old));
                }
                out.push(again);
            }
        }
        if out.is_empty() {
            return true;
        }
        // All in one entry; when that is not allowed, each act alone.
        let mut written = 0;
        let mut ids = BTreeMap::new();
        match self.write_entry(to, key, time, out.clone()) {
            Ok((entry, more)) => {
                written += 1;
                step.out.extend(more.out);
                for (i, old) in &made {
                    ids.insert(
                        *old,
                        Id {
                            entry: entry.hash(),
                            index: *i as u32,
                        },
                    );
                }
            }
            Err(_) => {
                for (i, act) in out.into_iter().enumerate() {
                    if let Ok((entry, more)) = self.write_entry(to, key, time, vec![act]) {
                        written += 1;
                        step.out.extend(more.out);
                        if let Some((_, old)) = made.iter().find(|(j, _)| *j == i) {
                            ids.insert(
                                *old,
                                Id {
                                    entry: entry.hash(),
                                    index: 0,
                                },
                            );
                        }
                    }
                }
            }
        }
        for (old, new) in ids {
            self.carried.insert((from, old), new);
        }
        if written > 0 {
            step.events.push(Event::Changed(to));
            step.events.push(Event::Again {
                log: to,
                entries: written,
            });
        }
        true
    }

    /// The ID in `to` of a file, dir or grant of `from`: the same, or the
    /// one this node made again in `to`.
    fn carried_id(&self, from: Hash, id: Id) -> Id {
        self.carried.get(&(from, id)).copied().unwrap_or(id)
    }

    /// `act` of the log `from`, as it is written again in the log `to`:
    /// none, one, or (for a take-back of an adopted grant) more acts.
    /// `None` while this node lacks a key of `to` that it needs.
    fn translate(
        &mut self,
        from: Hash,
        to: Hash,
        node: Id,
        key: &SecretKey,
        act: &Act,
    ) -> Option<Vec<Act>> {
        let t = self.logs.get(&to)?;
        let here = |id: Id| t.file(id).is_some();
        let map = |id: Id| self.carried_id(from, id);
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
