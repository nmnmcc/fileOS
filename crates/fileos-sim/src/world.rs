// SPDX-License-Identifier: AGPL-3.0-only

//! A deterministic simulation of fileOS nodes ([`fileos_dir`]).
//!
//! Each node is a [`Node`] with its content in memory. Messages go through
//! one queue, in order, and only between nodes that are connected. A message
//! to a node that is not connected is lost, as on a real network.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fileos_core::{Error, Hash, PublicKey, SecretKey};
use fileos_dir::crypto::{For, Wrapped};
use fileos_dir::{
    Act, Content, Contents, Effect, Event, File, FileKind, Id, Log, Msg, Node, Permission,
    Principal, Resource, Retention, Step,
};

/// Content in memory.
#[derive(Debug, Default)]
pub struct MemContents(pub BTreeMap<Hash, Vec<u8>>);

impl Contents for MemContents {
    fn has(&self, hash: Hash) -> bool {
        self.0.contains_key(&hash)
    }

    fn get(&self, hash: Hash) -> Option<Vec<u8>> {
        self.0.get(&hash).cloned()
    }
}

/// One simulated node.
#[derive(Debug)]
pub struct WorldNode {
    pub key: SecretKey,
    pub node: Node,
    pub contents: MemContents,
    pub events: Vec<Event>,
}

/// Many nodes and the links between them.
#[derive(Debug, Default)]
pub struct World {
    pub nodes: Vec<WorldNode>,
    /// The time now, in milliseconds since 1970. Every act moves it on by a
    /// second; [`World::wait`] moves it on more.
    pub time: u64,
    links: BTreeSet<(usize, usize)>,
    /// How many times a node was started again, so each start has its own
    /// nonce.
    restarts: u32,
    queue: VecDeque<(usize, PublicKey, Msg)>,
}

impl World {
    /// Adds a node. Its key comes from `n`, so runs are the same every time.
    pub fn add(&mut self, n: u8) -> usize {
        let key = SecretKey::from_seed(&[n; 32]);
        let mut node = Node::new(key.clone(), u64::from(n) << 32);
        let _ = node.rotate_recipient(self.time);
        self.nodes.push(WorldNode {
            node,
            key,
            contents: MemContents::default(),
            events: Vec::new(),
        });
        self.nodes.len() - 1
    }

    /// Makes a node change its recipient key, and destroy all but the one
    /// before it.
    pub fn rotate(&mut self, node: usize) {
        let time = self.tick();
        let step = self.nodes[node].node.rotate_recipient(time);
        self.apply(node, step);
        self.run();
    }

    /// Lets `ms` milliseconds go by.
    pub fn wait(&mut self, ms: u64) {
        self.time += ms;
    }

    fn tick(&mut self) -> u64 {
        self.time += 1000;
        self.time
    }

    pub fn key(&self, node: usize) -> PublicKey {
        self.nodes[node].key.public()
    }

    pub fn who(&self, node: usize) -> Principal {
        Principal::Key(self.key(node))
    }

    fn index(&self, key: PublicKey) -> usize {
        self.nodes
            .iter()
            .position(|n| n.key.public() == key)
            .expect("a known node")
    }

    fn linked(&self, a: usize, b: usize) -> bool {
        self.links.contains(&(a.min(b), a.max(b)))
    }

    pub fn connect(&mut self, a: usize, b: usize) {
        self.links.insert((a.min(b), a.max(b)));
        let (ka, kb) = (self.key(a), self.key(b));
        let step = self.nodes[a].node.connected(kb);
        self.apply(a, step);
        let step = self.nodes[b].node.connected(ka);
        self.apply(b, step);
        self.run();
    }

    /// Stops a node and starts it again from what it keeps on disk: its
    /// key, its recipient keys and its logs (made again from their entries
    /// and base). Everything else it had in memory is gone. It is offline
    /// after.
    ///
    /// # Panics
    ///
    /// When a log of the node cannot be made again from what it keeps,
    /// which is a bug.
    pub fn restart(&mut self, node: usize) {
        let peers: Vec<usize> = (0..self.nodes.len())
            .filter(|&other| other != node && self.linked(node, other))
            .collect();
        for other in peers {
            self.disconnect(node, other);
        }
        let old = &self.nodes[node].node;
        let logs: Vec<Log> = old
            .logs()
            .map(|s| {
                let mut log = if let Some(base) = s.base() {
                    Log::from_snapshot(base.clone()).expect("a good base")
                } else {
                    Log::from_genesis(s.genesis().expect("the genesis")).expect("a good genesis")
                };
                // What the node saves of the log besides its entries.
                log.set_local_state(s.local_state()).expect("its own state");
                log.insert(s.entries()).expect("good entries");
                log
            })
            .collect();
        let recipients = old.recipients();
        self.restarts += 1;
        let key = self.nodes[node].key.clone();
        let mut fresh = Node::new(key, (u64::from(self.restarts) << 40) | node as u64);
        fresh.set_recipients(recipients);
        for log in logs {
            fresh.insert(log);
        }
        self.nodes[node].node = fresh;
        let time = self.tick();
        let step = self.nodes[node].node.resume(time);
        self.apply(node, step);
        self.run();
    }

    pub fn disconnect(&mut self, a: usize, b: usize) {
        self.links.remove(&(a.min(b), a.max(b)));
        let (ka, kb) = (self.key(a), self.key(b));
        self.nodes[a].node.disconnected(kb);
        self.nodes[b].node.disconnected(ka);
    }

    /// Makes a node a node of an identity: `ops` is the DID log, and `cert`
    /// the node certificate.
    ///
    /// # Errors
    ///
    /// When the certificate is not good for the node.
    pub fn set_identity(
        &mut self,
        node: usize,
        ops: Vec<fileos_core::Bytes>,
        cert: fileos_core::Bytes,
    ) -> Result<(), Error> {
        let step = self.nodes[node].node.set_identity(ops, cert)?;
        self.apply(node, step);
        self.run();
        Ok(())
    }

    /// The identity that `peer` showed `node` it is a node of, when `node`
    /// took it.
    pub fn peer_identity(&self, node: usize, peer: usize) -> Option<Hash> {
        self.nodes[node].node.peer_identity(self.key(peer))
    }

    /// Makes a node sign its addresses, and send them to the nodes of its
    /// identity. The record is good for a day from the time now.
    ///
    /// # Errors
    ///
    /// When the record is not good.
    pub fn set_addresses(&mut self, node: usize, addrs: &[&str], seq: u64) -> Result<(), Error> {
        let record = fileos_id::address::AddressRecord::sign(
            &self.nodes[node].key,
            addrs.iter().map(|a| (*a).to_string()).collect(),
            seq,
            self.time + 24 * 60 * 60 * 1000,
        )?;
        let time = self.time;
        let step = self.nodes[node]
            .node
            .set_addresses(fileos_core::Bytes(record.to_bytes()), time)?;
        self.apply(node, step);
        self.run();
        Ok(())
    }

    /// The addresses that a node knows for the nodes of its identity.
    pub fn addresses(&self, node: usize) -> BTreeMap<PublicKey, Vec<String>> {
        self.nodes[node]
            .node
            .addresses()
            .into_iter()
            .map(|(n, addrs, _)| (n, addrs))
            .collect()
    }

    /// Lets time go by on every node, so records may end.
    pub fn pass(&mut self, ms: u64) {
        self.time += ms;
        let time = self.time;
        for n in &mut self.nodes {
            n.node.set_time(time);
        }
    }

    /// Gives a node revocations of nodes of an identity, as its identity
    /// space would.
    pub fn revoke(&mut self, node: usize, revocations: Vec<fileos_core::Bytes>) {
        let step = self.nodes[node].node.add_revocations(revocations);
        self.apply(node, step);
        self.run();
    }

    /// Gives a principal (a key, a group or an identity) permissions.
    ///
    /// # Errors
    ///
    /// When the node may not give them.
    pub fn give_to(
        &mut self,
        node: usize,
        space: Hash,
        to: Principal,
        permissions: &[Permission],
        on: Resource,
    ) -> Result<Id, Error> {
        self.write(
            node,
            space,
            vec![Act::Give {
                to,
                effect: Effect::Allow,
                permissions: permissions.to_vec(),
                on,
            }],
        )
    }

    /// Makes a log owned by `owner`, such as an identity; the node signs
    /// its first entry.
    pub fn create_owned(&mut self, node: usize, owner: Principal) -> Hash {
        let time = self.tick();
        let (id, step) = self.nodes[node].node.create_owned(owner, time);
        self.apply(node, step);
        self.run();
        id
    }

    /// Gives `to` permissions on `on`, as a node does when a person shares
    /// it: a dir that `to` could not keep the log of gets a log of its own
    /// first. Gives back the log of the grant and its ID.
    ///
    /// # Errors
    ///
    /// When the node may not.
    pub fn share(
        &mut self,
        node: usize,
        log: Hash,
        on: Id,
        to: Principal,
        permissions: &[Permission],
    ) -> Result<(Hash, Id), Error> {
        let time = self.tick();
        let (log, id, step) = self.nodes[node]
            .node
            .share(log, on, to, permissions, time)?;
        self.apply(node, step);
        self.run();
        Ok((log, id))
    }

    /// Gives a dir a log of its own. Gives back the new log.
    ///
    /// # Errors
    ///
    /// When the node may not.
    pub fn split(&mut self, node: usize, log: Hash, dir: Id) -> Result<Hash, Error> {
        let time = self.tick();
        let (new, step) = self.nodes[node].node.split(log, dir, time)?;
        self.apply(node, step);
        self.run();
        Ok(new)
    }

    /// Moves `child` of the log `from` into the dir `dir` of the log `to`.
    ///
    /// # Errors
    ///
    /// When the node may not.
    pub fn move_to(
        &mut self,
        node: usize,
        from: Hash,
        child: Id,
        to: Hash,
        dir: Id,
    ) -> Result<(), Error> {
        let time = self.tick();
        let step = self.nodes[node].node.move_to(from, child, to, dir, time)?;
        self.apply(node, step);
        self.run();
        Ok(())
    }

    /// Makes a space owned by the node's key.
    pub fn create(&mut self, node: usize) -> Hash {
        let time = self.tick();
        let (id, step) = self.nodes[node].node.create(time);
        self.apply(node, step);
        self.run();
        id
    }

    pub fn follow(&mut self, node: usize, space: Hash) {
        let step = self.nodes[node].node.follow(space);
        self.apply(node, step);
        self.run();
    }

    /// Writes acts signed by the node's key.
    ///
    /// # Errors
    ///
    /// When the node may not do them.
    pub fn write(&mut self, node: usize, space: Hash, acts: Vec<Act>) -> Result<Id, Error> {
        let time = self.tick();
        let (entry, step) = self.nodes[node].node.write(space, time, acts)?;
        self.apply(node, step);
        self.run();
        Ok(Id {
            entry: entry.hash(),
            index: 0,
        })
    }

    /// Makes a file at `path`, with the dirs on the way that are not there
    /// (as `mkdir -p`). Gives back its ID.
    ///
    /// # Errors
    ///
    /// When the node may not make it.
    pub fn put(&mut self, node: usize, space: Hash, path: &str, bytes: &[u8]) -> Result<Id, Error> {
        let (dir, name) = match path.rsplit_once('/') {
            Some((dir, name)) => (self.mkdir(node, space, dir)?, name),
            None => (self.top_of(node, space), path),
        };
        self.put_in(node, space, dir, name, bytes)
    }

    /// Makes a file named `name` in the dir `dir`. Gives back its ID.
    ///
    /// # Errors
    ///
    /// When the node may not make it.
    pub fn put_in(
        &mut self,
        node: usize,
        space: Hash,
        dir: Id,
        name: &str,
        bytes: &[u8],
    ) -> Result<Id, Error> {
        let (content, mut keys) = self.keep(node, space, &[dir], None, bytes)?;
        self.write(
            node,
            space,
            vec![Act::Create {
                kind: FileKind::File,
                dir,
                name: name.into(),
                content,
                key: keys.pop(),
            }],
        )
    }

    /// The top dir of a log as a node has it: also the dir that a log
    /// took over in a split.
    pub fn top_of(&self, node: usize, log: Hash) -> Id {
        self.log(node, log).map_or_else(|| Self::top(log), Log::top)
    }

    /// The top dir of a log that was not split from another.
    pub fn top(space: Hash) -> Id {
        Id {
            entry: space,
            index: 0,
        }
    }

    /// The dir at `path`, made with the dirs above it when it is not there.
    ///
    /// # Errors
    ///
    /// When the node may not make it.
    pub fn mkdir(&mut self, node: usize, space: Hash, path: &str) -> Result<Id, Error> {
        let mut dir = self.top_of(node, space);
        let mut at = String::new();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(part);
            let found = self
                .log(node, space)
                .and_then(|s| s.lookup(&at).into_iter().find(File::is_dir));
            if let Some(found) = found {
                dir = found.id;
                continue;
            }
            let me = self.nodes[node].node.me();
            let key = self.nodes[node].node.new_dir_key(space, dir, me)?;
            dir = self.write(
                node,
                space,
                vec![Act::Create {
                    kind: FileKind::Dir,
                    dir,
                    name: part.into(),
                    content: Content::empty(),
                    key,
                }],
            )?;
        }
        Ok(dir)
    }

    /// Moves `child` from every place it has on the node into `to`, in one
    /// entry.
    ///
    /// # Errors
    ///
    /// When the node may not move it.
    pub fn mv(&mut self, node: usize, space: Hash, child: Id, to: Id) -> Result<Id, Error> {
        let from = self.in_dirs(node, space, child);
        let key = self.nodes[node].node.link_key(space, child, to)?;
        let mut acts: Vec<Act> = from
            .into_iter()
            .map(|dir| Act::Unlink { dir, child })
            .collect();
        acts.push(Act::Link {
            dir: to,
            child,
            log: None,
            place: true,
            key,
        });
        self.write(node, space, acts)
    }

    /// The dirs where `child` has a live place on the node, also places
    /// with no effect.
    fn in_dirs(&self, node: usize, space: Hash, child: Id) -> Vec<Id> {
        self.log(node, space)
            .map(|s| s.linked_in(child))
            .unwrap_or_default()
    }

    /// Puts a reference to `child` into `dir`: it shows there, and gives
    /// no rights and no key.
    ///
    /// # Errors
    ///
    /// When the node may not.
    pub fn link(&mut self, node: usize, space: Hash, child: Id, dir: Id) -> Result<Id, Error> {
        self.write(
            node,
            space,
            vec![Act::Link {
                dir,
                child,
                log: None,
                place: false,
                key: None,
            }],
        )
    }

    /// Takes `child` out of `dir`.
    ///
    /// # Errors
    ///
    /// When the node may not.
    pub fn unlink(&mut self, node: usize, space: Hash, child: Id, dir: Id) -> Result<Id, Error> {
        self.write(node, space, vec![Act::Unlink { dir, child }])
    }

    /// Changes a file: a new version after the newest ones here, with the
    /// name `name` (one part) in the same dirs. With no bytes, takes the
    /// file out of its dir (to the trash).
    ///
    /// # Errors
    ///
    /// When the file is not here or the node may not change it.
    pub fn change(
        &mut self,
        node: usize,
        space: Hash,
        file: Id,
        name: &str,
        bytes: Option<&[u8]>,
    ) -> Result<Id, Error> {
        let s = self
            .log(node, space)
            .ok_or_else(|| Error::invalid("no such space".into()))?;
        let parents = s
            .file(file)
            .ok_or_else(|| Error::invalid("no such file".into()))?
            .versions
            .iter()
            .map(|v| v.id)
            .collect();
        let dirs = s.dirs_of(file);
        let Some(bytes) = bytes else {
            // Out of every place, also places that lost.
            let acts = s
                .linked_in(file)
                .into_iter()
                .map(|dir| Act::Unlink { dir, child: file })
                .collect();
            return self.write(node, space, acts);
        };
        let (content, keys) = self.keep(node, space, &dirs, Some(file), bytes)?;
        let mut keys = keys.into_iter();
        let mut acts = vec![Act::Change {
            file,
            parents,
            name: name.into(),
            content,
            key: keys.next(),
        }];
        let rewrap: Vec<(Id, Wrapped)> = keys.map(|w| (file, w)).collect();
        if !rewrap.is_empty() {
            acts.push(Act::Keys {
                epoch: None,
                sealed: Vec::new(),
                rewrap,
            });
        }
        self.write(node, space, acts)
    }

    /// Gives `to` the permissions on `on`. Gives back the ID of the grant.
    ///
    /// # Errors
    ///
    /// When the node may not give them.
    pub fn give(
        &mut self,
        node: usize,
        space: Hash,
        to: usize,
        permissions: &[Permission],
        on: Resource,
    ) -> Result<Id, Error> {
        let to = self.who(to);
        self.write(
            node,
            space,
            vec![Act::Give {
                to,
                effect: Effect::Allow,
                permissions: permissions.to_vec(),
                on,
            }],
        )
    }

    /// Takes a grant back.
    ///
    /// # Errors
    ///
    /// When the node may not take it back.
    pub fn take(&mut self, node: usize, space: Hash, grant: Id) -> Result<Id, Error> {
        self.write(node, space, vec![Act::Take { grant }])
    }

    /// Makes a checkpoint on a node, with the default retention.
    ///
    /// # Errors
    ///
    /// When the node may not make checkpoints.
    pub fn checkpoint(&mut self, node: usize, space: Hash) -> Result<(), Error> {
        let time = self.tick();
        let step = self.nodes[node]
            .node
            .checkpoint(space, time, Retention::default())?;
        self.apply(node, step);
        self.run();
        Ok(())
    }

    /// Compacts a space on a node. Gives back false when nothing was dropped.
    pub fn compact(&mut self, node: usize, space: Hash) -> bool {
        let (done, step) = self.nodes[node].node.compact(space);
        self.apply(node, step);
        self.run();
        done
    }

    /// Every event of every node, in order.
    pub fn events(&self, node: usize) -> &[Event] {
        &self.nodes[node].events
    }

    /// Makes the content of a file on a node, encrypted as the node does it,
    /// and keeps its pieces.
    fn keep(
        &mut self,
        node: usize,
        space: Hash,
        dirs: &[Id],
        file: Option<Id>,
        bytes: &[u8],
    ) -> Result<(Content, Vec<Wrapped>), Error> {
        let n = &mut self.nodes[node];
        let to = file.map_or_else(|| For::New(n.node.me()), For::Node);
        let (content, keys, pieces) = n.node.seal(space, dirs, to, bytes)?;
        n.contents.0.extend(pieces);
        Ok((content, keys))
    }

    pub fn log(&self, node: usize, id: Hash) -> Option<&Log> {
        self.nodes[node].node.log(id)
    }

    /// The files (not dirs) at `path` on a node.
    pub fn find(&self, node: usize, space: Hash, path: &str) -> Vec<File> {
        self.log(node, space)
            .map(|s| s.lookup(path))
            .unwrap_or_default()
            .into_iter()
            .filter(|f| !f.is_dir())
            .collect()
    }

    /// The content of every newest version of the files at `path`, as this
    /// node has it.
    pub fn read(&mut self, node: usize, space: Hash, path: &str) -> Vec<Vec<u8>> {
        let files = self.find(node, space, path);
        let n = &mut self.nodes[node];
        files
            .into_iter()
            .flat_map(|f| f.versions.into_iter().map(move |v| (f.id, v)))
            .filter_map(|(id, v)| n.node.open(space, id, &v, &n.contents))
            .collect()
    }

    /// The content of the newest versions of the file `file`, as this node
    /// has it.
    pub fn read_id(&mut self, node: usize, space: Hash, file: Id) -> Vec<Vec<u8>> {
        let Some(f) = self.log(node, space).and_then(|s| s.file(file)) else {
            return Vec::new();
        };
        let n = &mut self.nodes[node];
        f.versions
            .into_iter()
            .filter_map(|v| n.node.open(space, file, &v, &n.contents))
            .collect()
    }

    fn apply(&mut self, node: usize, step: Step) {
        for (to, msg) in step.out {
            self.queue.push_back((node, to, msg));
        }
        for event in step.events {
            if let Event::Content { from, data } = &event {
                let n = &mut self.nodes[node];
                n.contents.0.insert(Hash::of(data), data.clone());
                let more = n.node.content_saved(*from, &n.contents);
                self.queue
                    .extend(more.out.into_iter().map(|(to, msg)| (node, to, msg)));
            }
            self.nodes[node].events.push(event);
        }
    }

    /// Delivers messages until there are none.
    ///
    /// # Panics
    ///
    /// When the messages do not stop (a million of them).
    pub fn run(&mut self) {
        // Nodes that ask for and send the same entries again and again
        // never stop: a test fails then, and does not hang.
        let mut count = 0usize;
        while let Some((from, to, msg)) = self.queue.pop_front() {
            count += 1;
            assert!(count < 1_000_000, "the messages do not stop");
            let to = self.index(to);
            if !self.linked(from, to) {
                continue;
            }
            let key = self.key(from);
            let n = &mut self.nodes[to];
            let step = n.node.receive(key, msg, &n.contents);
            self.apply(to, step);
        }
    }
}

#[cfg(test)]
mod address_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod work_tests;

#[cfg(test)]
mod state_tests;

#[cfg(test)]
mod dir_tests;

#[cfg(test)]
mod split_tests;
