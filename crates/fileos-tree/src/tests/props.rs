// SPDX-License-Identifier: AGPL-3.0-only

//! Property tests: many random changes over files, grants and groups, from
//! a generator with a fixed seed (no new dependency).

use super::*;
use crate::entry::{DeleteStale, NameTaken, StaleWrite, WriteToTrashed};

/// xorshift64*: small, and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())])
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

/// Names that often clash, also by case and by NFC.
const NAMES: [&str; 8] = ["a", "A", "b", "B.txt", "b.TXT", "ß", "SS", "e\u{301}"];

const PERMISSIONS: [Permission; 8] = [
    Permission::FilesList,
    Permission::FilesRead,
    Permission::FilesCreate,
    Permission::FilesChange,
    Permission::FilesDelete,
    Permission::AccessGive,
    Permission::AccessTake,
    Permission::RulesSet,
];

/// The world of the test: the admin, two people and an app key.
struct World {
    j: Journal,
    keys: Vec<SecretKey>,
    rng: Rng,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut j = Journal::new();
        j.person(2, "Ann");
        j.person(3, "Bob");
        let admin = key(1);
        // The app key has a grant, so it is known.
        j.take(
            &admin,
            &[give(
                who(&key(40)),
                &[Permission::FilesCreate, Permission::FilesChange],
                j.top(),
            )],
        )
        .unwrap();
        Self {
            j,
            keys: vec![key(1), key(2), key(3), key(40)],
            rng: Rng(seed),
        }
    }

    fn nodes(&self) -> Vec<Id> {
        self.j.state.nodes.keys().copied().collect()
    }

    fn dirs(&self) -> Vec<Id> {
        self.j
            .state
            .nodes
            .iter()
            .filter(|(_, n)| n.kind == FileKind::Dir)
            .map(|(id, _)| *id)
            .collect()
    }

    fn principal(&mut self) -> Principal {
        let accounts: Vec<Id> = self.j.state.accounts.keys().copied().collect();
        let groups: Vec<Id> = self.j.state.groups.keys().copied().collect();
        match self.rng.below(3) {
            0 => Principal::Key(self.keys[self.rng.below(self.keys.len())].public()),
            1 => self
                .rng
                .pick(&groups)
                .map_or(Principal::Key(key(41).public()), Principal::Group),
            _ => Principal::Account(self.rng.pick(&accounts).unwrap_or(id(0, 1))),
        }
    }

    fn name(&mut self) -> String {
        NAMES[self.rng.below(NAMES.len())].to_string()
    }

    fn if_exists(&mut self) -> IfExists {
        [IfExists::Fail, IfExists::Rename, IfExists::Replace][self.rng.below(3)]
    }

    /// One random act. `make` and `index` give the IDs the act may make.
    fn act(&mut self, make: Hash, index: u32) -> Act {
        let nodes = self.nodes();
        let dirs = self.dirs();
        let any = |w: &mut Self| w.rng.pick(&nodes).unwrap_or(id(0, 0));
        let dir = |w: &mut Self| w.rng.pick(&dirs).unwrap_or(id(0, 0));
        let bytes = |w: &mut Self| {
            let n = w.rng.below(40);
            (0..n).map(|_| w.rng.below(256) as u8).collect::<Vec<u8>>()
        };
        match self.rng.below(19) {
            0..=4 => {
                let kind = if self.rng.chance(3) {
                    FileKind::Dir
                } else {
                    FileKind::File
                };
                let content = (kind == FileKind::File).then(|| Content::of(&bytes(self)));
                Act::Create {
                    kind,
                    dir: dir(self),
                    name: self.name(),
                    content,
                    if_exists: self.if_exists(),
                }
            }
            5 | 6 => {
                let file = any(self);
                let heads = self
                    .j
                    .state
                    .file(&file)
                    .map(|f| f.heads.iter().map(|v| v.id).collect::<Vec<_>>())
                    .unwrap_or_default();
                let base = if self.rng.chance(4) {
                    Some(file)
                } else {
                    self.rng.pick(&heads)
                };
                Act::Write {
                    file,
                    base,
                    content: Content::of(&bytes(self)),
                }
            }
            7 | 8 => {
                let node = any(self);
                Act::Move {
                    node,
                    from: self.j.state.parent(&node).unwrap_or(id(0, 0)),
                    to: dir(self),
                    name: self.name(),
                    if_exists: self.if_exists(),
                }
            }
            9 => {
                if self.rng.chance(2) {
                    Act::Ref {
                        dir: dir(self),
                        child: any(self),
                        name: self.name(),
                    }
                } else {
                    let child = any(self);
                    let refs: Vec<Id> = self
                        .j
                        .state
                        .nodes
                        .get(&child)
                        .map(|n| n.refs.keys().copied().collect())
                        .unwrap_or_default();
                    Act::Unref {
                        dir: self.rng.pick(&refs).unwrap_or(id(0, 0)),
                        child,
                    }
                }
            }
            10 => {
                let node = any(self);
                let head = self
                    .j
                    .state
                    .file(&node)
                    .and_then(|f| f.heads.first().map(|v| v.id));
                Act::Delete {
                    node,
                    from: self.j.state.parent(&node).unwrap_or(id(0, 0)),
                    base: if self.rng.chance(5) { Some(node) } else { head },
                }
            }
            11 => {
                let trash: Vec<Id> = self.j.state.trash().iter().map(|(id, _)| *id).collect();
                let node = self.rng.pick(&trash).unwrap_or_else(|| any(self));
                let to = self.rng.chance(2).then(|| dir(self));
                if self.rng.chance(6) {
                    Act::Purge { node }
                } else {
                    Act::Restore { node, to }
                }
            }
            12 => {
                let file = any(self);
                let heads: Vec<Id> = self
                    .j
                    .state
                    .file(&file)
                    .map(|f| f.heads.iter().map(|v| v.id).collect())
                    .unwrap_or_default();
                Act::Resolve {
                    file,
                    keep: self.rng.pick(&heads).unwrap_or(file),
                }
            }
            13 | 14 => {
                let groups: Vec<Id> = self.j.state.groups.keys().copied().collect();
                let on = if self.rng.chance(4)
                    && let Some(g) = self.rng.pick(&groups)
                {
                    Resource::Group(g)
                } else {
                    Resource::Node(any(self))
                };
                let mut permissions: Vec<Permission> = (0..=self.rng.below(3))
                    .map(|_| PERMISSIONS[self.rng.below(PERMISSIONS.len())])
                    .collect();
                if matches!(on, Resource::Group(_)) && self.rng.chance(2) {
                    permissions = vec![Permission::Member];
                }
                Act::Give {
                    to: self.principal(),
                    on,
                    permissions,
                    effect: if self.rng.chance(4) {
                        Effect::Deny
                    } else {
                        Effect::Allow
                    },
                }
            }
            15 => {
                let grants: Vec<Id> = self.j.state.grants.keys().copied().collect();
                Act::Take {
                    grant: self.rng.pick(&grants).unwrap_or(id(9, 9)),
                }
            }
            16 => {
                let groups: Vec<Id> = self.j.state.groups.keys().copied().collect();
                let group = if self.rng.chance(2) {
                    Id { entry: make, index }
                } else {
                    self.rng.pick(&groups).unwrap_or(Id { entry: make, index })
                };
                let members = (0..self.rng.below(3)).map(|_| self.principal()).collect();
                Act::Group {
                    group,
                    members,
                    owner: self.principal(),
                }
            }
            17 => {
                let conflicts = Conflicts {
                    stale_write: [
                        StaleWrite::KeepBoth,
                        StaleWrite::Refuse,
                        StaleWrite::LastWins,
                    ][self.rng.below(3)],
                    name_taken: [NameTaken::Refuse, NameTaken::Rename][self.rng.below(2)],
                    delete_stale: [DeleteStale::Refuse, DeleteStale::DeleteAnyway]
                        [self.rng.below(2)],
                    write_to_trashed: [WriteToTrashed::Restore, WriteToTrashed::KeepInTrash]
                        [self.rng.below(2)],
                };
                if self.rng.chance(3) {
                    Act::SetRetention {
                        dir: dir(self),
                        retention: Retention::default(),
                    }
                } else {
                    Act::SetPolicy {
                        dir: dir(self),
                        conflicts,
                    }
                }
            }
            _ => {
                // Not on the top dir, so the tree can grow.
                let d = dir(self);
                let on = if self.rng.chance(3) || Some(d) == self.j.state.top() {
                    Resource::Account(id(2, 0))
                } else {
                    Resource::Node(d)
                };
                Act::SetQuota {
                    on,
                    bytes: (!self.rng.chance(3)).then(|| 100 + self.rng.below(1000) as u64),
                }
            }
        }
    }

    /// One random change, sent to the authority.
    fn step(&mut self) -> bool {
        // Half of the changes are by the admin, so the tree grows.
        let by = if self.rng.chance(2) {
            key(1)
        } else {
            self.keys[self.rng.below(self.keys.len())].clone()
        };
        let number = self.j.state.last_number(&by.public()) + 1;
        let make = Header::make_of(by.public(), number);
        let count = 1 + self.rng.below(3);
        let acts: Vec<Act> = (0..count).map(|i| self.act(make, i as u32)).collect();
        let change = Change::sign(&by, self.j.tree(), number, make, Pos::default(), 7, &acts);
        self.j.submit(&change).is_ok()
    }
}

#[test]
fn applying_recorded_effects_equals_running_take_again() {
    for seed in [1, 2, 3] {
        let mut w = World::new(seed);
        let mut taken = 0;
        for _ in 0..400 {
            // `Journal::submit` checks every taken change with `replays`.
            if w.step() {
                taken += 1;
            }
        }
        assert!(taken > 100, "seed {seed}: only {taken} changes were taken");
        assert!(w.j.state.nodes.len() > 20, "seed {seed}: the tree grew");
        // The same records give the same state on another node.
        let mut other = State::new();
        for record in &w.j.records {
            apply(&mut other, record);
        }
        assert_eq!(other, w.j.state);
        assert_eq!(other.digest(), w.j.state.digest());
        // And the bytes used are the sums of the tree.
        for (id, node) in &w.j.state.nodes {
            let own: u64 = node.versions.iter().map(|v| v.content.size).sum();
            let under: u64 =
                w.j.state
                    .nodes
                    .values()
                    .filter(|n| n.place.as_ref().is_some_and(|(d, _)| d == id))
                    .map(|n| n.bytes)
                    .sum();
            assert_eq!(node.bytes, own + under, "seed {seed}: the bytes of {id}");
        }
    }
}

#[test]
fn encode_then_decode_has_the_same_digest() {
    let mut w = World::new(7);
    for step in 0..300 {
        w.step();
        if step % 25 == 0 {
            let bytes = w.j.state.encode();
            let back = State::decode(&bytes).unwrap();
            assert_eq!(back, w.j.state);
            assert_eq!(back.digest(), w.j.state.digest());
            assert_eq!(back.encode(), bytes);
        }
    }
}
