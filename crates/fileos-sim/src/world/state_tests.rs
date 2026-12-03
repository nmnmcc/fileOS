// SPDX-License-Identifier: AGPL-3.0-only

//! The state of a log is made step by step when new entries come after
//! every entry, and worked out again from all entries in any other case.
//! These tests make random histories and check, after every step, that the
//! state on every node is the same as the state worked out from all its
//! entries, and at the end that every node that may read agrees with the
//! owner.

use fileos_dir::Permission::{
    AccessGive, AccessTake, DataCheckpoint, DataKeep, FilesChange, FilesCreate, FilesDelete,
    FilesRead,
};

use super::*;

/// A small random number maker (`SplitMix64`), so a seed gives the same
/// history every time.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("a small number")
    }
}

/// The whole log: its top dir.
fn all(space: Hash) -> Resource {
    Resource::Node(World::top(space))
}

/// Checks the state of the space on every node that has it.
fn check(world: &World, space: Hash, seed: u64, step: usize) {
    for n in 0..world.nodes.len() {
        if let Some(s) = world.log(n, space) {
            assert!(
                s.matches_full_work_out(),
                "seed {seed}, step {step}: node {n} has a state that is not the full one"
            );
        }
    }
}

/// One random history: an owner and two other nodes that write, make dirs,
/// move, link and unlink files and dirs, give and take back access (on the
/// whole log and on dirs), go offline and come back, make checkpoints and
/// compact.
fn history(seed: u64, steps: usize) {
    let mut random = Random(seed);
    let mut world = World::default();
    let nodes = [world.add(1), world.add(2), world.add(3)];
    let owner = nodes[0];
    let space = world.create(owner);
    for &n in &nodes[1..] {
        world.connect(owner, n);
        world.follow(n, space);
    }
    world.connect(nodes[1], nodes[2]);
    let mut grants: Vec<Id> = Vec::new();
    let mut files: Vec<(Id, String)> = Vec::new();
    let mut dirs: Vec<Id> = vec![World::top(space)];
    // Every entry any node had, to make a copy that is never compacted.
    let mut seen: BTreeMap<Hash, fileos_dir::Entry> = BTreeMap::new();
    let permissions = [
        DataKeep,
        FilesRead,
        FilesCreate,
        FilesChange,
        FilesDelete,
        AccessGive,
        AccessTake,
    ];
    for step in 0..steps {
        let node = nodes[random.below(nodes.len())];
        match random.below(17) {
            0..=2 => {
                let name = format!("f{}", random.below(6));
                let dir = dirs[random.below(dirs.len())];
                if let Ok(id) = world.put_in(node, space, dir, &name, &step.to_le_bytes()) {
                    files.push((id, name));
                }
            }
            3 => {
                let dir = dirs[random.below(dirs.len())];
                let name = format!("d{}", random.below(4));
                let me = world.nodes[node].node.me();
                let key = world.nodes[node].node.new_dir_key(space, dir, me);
                let act = Act::Create {
                    kind: FileKind::Dir,
                    dir,
                    name,
                    content: Content::empty(),
                    key: key.ok().flatten(),
                };
                if let Ok(id) = world.write(node, space, vec![act]) {
                    dirs.push(id);
                }
            }
            4 if !files.is_empty() => {
                let (file, name) = files[random.below(files.len())].clone();
                let bytes = step.to_le_bytes();
                let content = (random.below(4) != 0).then_some(&bytes[..]);
                let _ = world.change(node, space, file, &name, content);
            }
            // Moves of dirs: at the same time on nodes that are offline,
            // they make the cases of the tree rule.
            13 | 14 if dirs.len() > 1 => {
                let dir = dirs[1 + random.below(dirs.len() - 1)];
                let to = dirs[random.below(dirs.len())];
                let _ = world.mv(node, space, dir, to);
            }
            15 if !files.is_empty() => {
                let (file, _) = files[random.below(files.len())];
                let dir = dirs[random.below(dirs.len())];
                let _ = if random.below(2) == 0 {
                    world.link(node, space, file, dir)
                } else {
                    world.mv(node, space, file, dir)
                };
            }
            16 => {
                let child = if random.below(2) == 0 && !files.is_empty() {
                    files[random.below(files.len())].0
                } else {
                    dirs[random.below(dirs.len())]
                };
                let dir = world
                    .log(node, space)
                    .and_then(|s| s.linked_in(child).first().copied());
                if let Some(dir) = dir {
                    let _ = world.unlink(node, space, child, dir);
                }
            }
            5 => {
                let to = nodes[random.below(nodes.len())];
                let count = 1 + random.below(permissions.len());
                let mut given = permissions[..count].to_vec();
                if random.below(4) == 0 {
                    given.push(DataCheckpoint);
                }
                let on = if random.below(2) == 0 {
                    all(space)
                } else {
                    Resource::Node(dirs[random.below(dirs.len())])
                };
                if let Ok(id) = world.give(node, space, to, &given, on) {
                    grants.push(id);
                }
            }
            // Strong removal: a take-back, often while the other side is
            // offline and still writes.
            6 | 7 if !grants.is_empty() => {
                let grant = grants[random.below(grants.len())];
                let _ = world.take(node, space, grant);
            }
            8 => {
                let other = nodes[random.below(nodes.len())];
                if other != node {
                    world.disconnect(node, other);
                }
            }
            9 => {
                let other = nodes[random.below(nodes.len())];
                if other != node {
                    world.connect(node, other);
                }
            }
            10 => {
                let _ = world.checkpoint(node, space);
            }
            11 => {
                world.compact(node, space);
            }
            _ => world.wait(random.next() % 60_000),
        }
        check(&world, space, seed, step);
        for &n in &nodes {
            if let Some(s) = world.log(n, space) {
                seen.extend(s.entries().into_iter().map(|e| (e.hash(), e)));
            }
        }
    }
    // Everyone online again. The state on every node is still the full one,
    // and every node that may still read has the same state as the owner.
    for (i, &a) in nodes.iter().enumerate() {
        for &b in &nodes[i + 1..] {
            world.connect(a, b);
        }
    }
    check(&world, space, seed, steps);
    let owner_space = world.log(owner, space).expect("the owner's space");
    for &n in &nodes[1..] {
        if !owner_space.may(world.who(n), FilesRead, &all(space)) {
            continue;
        }
        if let Some(s) = world.log(n, space) {
            // A gap older than dirs: two checkpoints made at the same time.
            // Each makes the entries made at the same time as it stale, so
            // the owner, who has both, finds the state of one of them wrong;
            // but a node that got only that one first took it as its base.
            // Only such a node is not compared, and only for that reason.
            if let Some(base) = s.base()
                && owner_space.rejected().contains_key(&base.checkpoint.hash())
            {
                assert!(
                    concurrent_checkpoint(owner_space, base.checkpoint.hash()),
                    "seed {seed}: node {n} has a base that the owner finds wrong, with no \
                     checkpoint at the same time"
                );
                continue;
            }
            assert_eq!(
                s.digest(),
                owner_space.digest(),
                "seed {seed}: node {n} does not agree with the owner"
            );
        }
    }
    // A node that compacted has the same places and rights as a copy made
    // from every entry, whenever it has the same state.
    let genesis = seen
        .values()
        .find(|e| e.header.log.is_none())
        .expect("the genesis")
        .clone();
    let mut full = Log::from_genesis(&genesis).unwrap();
    full.insert(seen.into_values().filter(|e| *e != genesis).collect())
        .unwrap();
    let ids: Vec<Id> = full.files().into_iter().map(|f| f.id).collect();
    for &n in &nodes {
        let Some(s) = world.log(n, space) else {
            continue;
        };
        if s.base().is_none() || s.digest() != full.digest() {
            continue;
        }
        for &id in &ids {
            assert_eq!(s.parent(id), full.parent(id), "seed {seed}: node {n}, {id}");
            for &who in &nodes {
                for p in [FilesRead, FilesChange, AccessGive] {
                    assert_eq!(
                        s.may(world.who(who), p, &Resource::Node(id)),
                        full.may(world.who(who), p, &Resource::Node(id)),
                        "seed {seed}: node {n}, {p} of node {who} on {id}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_state_made_step_by_step_is_the_full_state_for_random_histories() {
    for seed in 0..400 {
        history(seed, 120);
    }
}

#[test]
fn a_take_back_at_the_same_time_as_a_write_undoes_the_write_on_both_ways() {
    let mut world = World::default();
    let (ming, mom) = (world.add(1), world.add(2));
    let space = world.create(ming);
    let grant = world
        .give(
            ming,
            space,
            mom,
            &[DataKeep, FilesRead, FilesCreate, FilesChange],
            all(space),
        )
        .unwrap();
    world.connect(ming, mom);
    world.follow(mom, space);
    world.disconnect(ming, mom);
    // Mom writes on top of what she has: step by step on her node.
    world.put(mom, space, "a", b"mom").unwrap();
    world.put(mom, space, "b", b"mom").unwrap();
    check(&world, space, 0, 0);
    // Ming takes her access back at the same time.
    world.take(ming, space, grant).unwrap();
    world.checkpoint(ming, space).unwrap();
    check(&world, space, 0, 1);
    world.connect(ming, mom);
    check(&world, space, 0, 2);
    // On the owner's node, what Mom wrote has no effect. Her node gets no
    // more entries, as she may no longer read.
    assert_eq!(world.find(ming, space, "a"), []);
    assert_eq!(world.find(ming, space, "b"), []);
}

/// A take-back made at the same time as a checkpoint is stale, but step 1
/// still counts it, as `work_out` does. An entry after both (made by hand:
/// a node's own writes do not come after stale entries) gets the same state
/// step by step as in one batch.
#[test]
fn an_entry_after_a_stale_take_back_gets_the_same_state_both_ways() {
    let (owner, ana, bo) = (
        SecretKey::from_seed(&[1; 32]),
        SecretKey::from_seed(&[2; 32]),
        SecretKey::from_seed(&[3; 32]),
    );
    let key = |k: &SecretKey| Principal::Key(k.public());
    let (mut space, genesis) = Log::create(key(&owner), &owner, 1, 7);
    let top = space.top();
    let give = |to, permissions: &[Permission]| Act::Give {
        to,
        effect: Effect::Allow,
        permissions: permissions.to_vec(),
        on: Resource::Node(top),
    };
    let grant = space
        .write(
            &owner,
            2,
            vec![give(key(&ana), &[DataKeep, FilesRead, FilesCreate])],
        )
        .unwrap();
    let grant = Id {
        entry: grant.hash(),
        index: 0,
    };
    space
        .write(&owner, 3, vec![give(key(&bo), &[AccessTake])])
        .unwrap();
    // Bo takes Ana's grant back while the owner makes a checkpoint.
    let mut other = space.clone();
    let take = other.write(&bo, 4, vec![Act::Take { grant }]).unwrap();
    space.checkpoint(&owner, 5, Retention::default()).unwrap();
    space.insert(vec![take]).unwrap();
    assert!(space.matches_full_work_out());
    // Ana writes after both.
    let after = fileos_dir::Entry::sign(
        Some(space.id()),
        0,
        None,
        space.heads(),
        6,
        &[Act::Create {
            kind: FileKind::File,
            dir: top,
            name: "a".into(),
            content: Content::of(b"a"),
            key: None,
        }],
        &ana,
    );
    space.insert(vec![after]).unwrap();
    assert!(space.matches_full_work_out());
    // A node that gets all the entries in one batch has the same state.
    let mut batch = Log::from_genesis(&genesis).unwrap();
    batch.insert(space.entries()).unwrap();
    assert_eq!(batch.digest(), space.digest());
    assert_eq!(batch.rejected(), space.rejected());
}

/// Says if `log` has a checkpoint that was made at the same time as the
/// checkpoint `checkpoint`: neither is in the past of the other.
fn concurrent_checkpoint(log: &Log, checkpoint: Hash) -> bool {
    let entries = log.entries();
    let by: BTreeMap<Hash, &fileos_dir::Entry> = entries.iter().map(|e| (e.hash(), e)).collect();
    let past = |from: Hash| {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(h) = stack.pop() {
            if seen.insert(h)
                && let Some(e) = by.get(&h)
            {
                stack.extend(e.header.parents());
            }
        }
        seen
    };
    let before = past(checkpoint);
    entries.iter().any(|e| {
        e.hash() != checkpoint
            && matches!(e.open().ok().as_deref(), Some([Act::Checkpoint { .. }]))
            && !before.contains(&e.hash())
            && !past(e.hash()).contains(&checkpoint)
    })
}
