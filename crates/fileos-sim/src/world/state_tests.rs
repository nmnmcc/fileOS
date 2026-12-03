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
                "seed {seed}, step {step}: node {n} has a state of {space} that is not the full one"
            );
        }
    }
}

/// The log that has `id` in its tree on `node`, of `logs`.
fn log_of(world: &World, node: usize, logs: &[Hash], id: Id) -> Option<Hash> {
    logs.iter()
        .copied()
        .find(|&l| world.log(node, l).is_some_and(|s| s.file(id).is_some()))
}

/// One random history: an owner and two other nodes that write, make dirs,
/// move, link and unlink files and dirs, give and take back access (on the
/// whole log and on dirs), split dirs into logs of their own and move files
/// and dirs between logs, go offline and come back, make checkpoints and
/// compact.
#[allow(
    clippy::too_many_lines,
    reason = "one match with a case for each kind of step"
)]
fn history(seed: u64, steps: usize) {
    let mut random = Random(seed);
    let mut world = World::default();
    let nodes = [world.add(1), world.add(2), world.add(3)];
    let owner = nodes[0];
    let space = world.create(owner);
    // A second log of the owner, for moves between logs from the start.
    let second = world.create(owner);
    let mut logs = vec![space, second];
    for &n in &nodes[1..] {
        world.connect(owner, n);
        world.follow(n, space);
        world.follow(n, second);
    }
    world.connect(nodes[1], nodes[2]);
    let mut grants: Vec<(Hash, Id)> = Vec::new();
    let mut files: Vec<(Id, String)> = Vec::new();
    let mut dirs: Vec<Id> = vec![World::top(space), World::top(second)];
    // Every entry and snapshot any node had, by log, to make copies that
    // get them in other orders.
    let mut seen: BTreeMap<Hash, BTreeMap<Hash, fileos_dir::Entry>> = BTreeMap::new();
    let mut bases: BTreeMap<Hash, BTreeMap<Hash, fileos_dir::Snapshot>> = BTreeMap::new();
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
        let pick_dir = |random: &mut Random| dirs[random.below(dirs.len())];
        match random.below(20) {
            0..=2 => {
                let name = format!("f{}", random.below(6));
                let dir = pick_dir(&mut random);
                if let Some(log) = log_of(&world, node, &logs, dir)
                    && let Ok(id) = world.put_in(node, log, dir, &name, &step.to_le_bytes())
                {
                    files.push((id, name));
                }
            }
            3 => {
                let dir = pick_dir(&mut random);
                let name = format!("d{}", random.below(4));
                if let Some(log) = log_of(&world, node, &logs, dir) {
                    let me = world.nodes[node].node.me();
                    let key = world.nodes[node].node.new_dir_key(log, dir, me);
                    let act = Act::Create {
                        kind: FileKind::Dir,
                        dir,
                        name,
                        content: Content::empty(),
                        key: key.ok().flatten(),
                    };
                    if let Ok(id) = world.write(node, log, vec![act]) {
                        dirs.push(id);
                    }
                }
            }
            4 if !files.is_empty() => {
                let (file, name) = files[random.below(files.len())].clone();
                let bytes = step.to_le_bytes();
                let content = (random.below(4) != 0).then_some(&bytes[..]);
                if let Some(log) = log_of(&world, node, &logs, file) {
                    let _ = world.change(node, log, file, &name, content);
                }
            }
            // Moves of dirs: at the same time on nodes that are offline,
            // they make the cases of the tree rule.
            13 | 14 => {
                let dir = pick_dir(&mut random);
                let to = pick_dir(&mut random);
                if let Some(log) = log_of(&world, node, &logs, dir) {
                    let _ = world.mv(node, log, dir, to);
                }
            }
            15 if !files.is_empty() => {
                let (file, _) = files[random.below(files.len())];
                let dir = pick_dir(&mut random);
                if let Some(log) = log_of(&world, node, &logs, file) {
                    let _ = if random.below(2) == 0 {
                        world.link(node, log, file, dir)
                    } else {
                        world.mv(node, log, file, dir)
                    };
                }
            }
            16 => {
                let child = if random.below(2) == 0 && !files.is_empty() {
                    files[random.below(files.len())].0
                } else {
                    pick_dir(&mut random)
                };
                if let Some(log) = log_of(&world, node, &logs, child) {
                    let dir = world
                        .log(node, log)
                        .and_then(|s| s.linked_in(child).first().copied());
                    if let Some(dir) = dir {
                        let _ = world.unlink(node, log, child, dir);
                    }
                }
            }
            5 => {
                let to = nodes[random.below(nodes.len())];
                let count = 1 + random.below(permissions.len());
                let mut given = permissions[..count].to_vec();
                if random.below(4) == 0 {
                    given.push(DataCheckpoint);
                }
                let log = logs[random.below(logs.len())];
                let on = if random.below(2) == 0 {
                    world.log(node, log).map(Log::top)
                } else {
                    let dir = pick_dir(&mut random);
                    log_of(&world, node, &[log], dir).map(|_| dir)
                };
                if let Some(on) = on
                    && let Ok(id) = world.give(node, log, to, &given, Resource::Node(on))
                {
                    grants.push((log, id));
                }
            }
            // Strong removal: a take-back, often while the other side is
            // offline and still writes.
            6 | 7 if !grants.is_empty() => {
                let (log, grant) = grants[random.below(grants.len())];
                let _ = world.take(node, log, grant);
            }
            // A dir gets a log of its own: often at the same time as
            // writes in it, or as a split of it on another node.
            17 => {
                let dir = pick_dir(&mut random);
                if let Some(log) = log_of(&world, node, &logs, dir)
                    && let Ok(new) = world.split(node, log, dir)
                {
                    logs.push(new);
                    for &n in &nodes {
                        world.follow(n, new);
                    }
                }
            }
            // A file or dir moves to another log.
            18 => {
                let child = if random.below(2) == 0 && !files.is_empty() {
                    files[random.below(files.len())].0
                } else {
                    pick_dir(&mut random)
                };
                let dir = pick_dir(&mut random);
                if let (Some(from), Some(to)) = (
                    log_of(&world, node, &logs, child),
                    log_of(&world, node, &logs, dir),
                ) && from != to
                {
                    let _ = world.move_to(node, from, child, to, dir);
                }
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
                let log = logs[random.below(logs.len())];
                let _ = world.checkpoint(node, log);
            }
            11 => {
                let log = logs[random.below(logs.len())];
                world.compact(node, log);
            }
            // A node stops and starts again from its logs: what moves left
            // to do is found again.
            12 if random.below(3) == 0 => world.restart(node),
            _ => world.wait(random.next() % 60_000),
        }
        // Logs that nodes made on their own (a split that lost goes on in
        // a new one) are found here too.
        for &n in &nodes {
            for log in world.nodes[n].node.logs().map(Log::id).collect::<Vec<_>>() {
                if !logs.contains(&log) {
                    logs.push(log);
                }
            }
        }
        for &log in &logs {
            check(&world, log, seed, step);
        }
        for &n in &nodes {
            for &log in &logs {
                if let Some(s) = world.log(n, log) {
                    seen.entry(log)
                        .or_default()
                        .extend(s.entries().into_iter().map(|e| (e.hash(), e)));
                    let b = bases.entry(log).or_default();
                    if let Some(base) = s.base() {
                        b.insert(base.checkpoint.hash(), base.clone());
                    }
                }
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
    for &log in &logs {
        check(&world, log, seed, steps);
        agree_with_owner(&world, &nodes, log, seed);
        all_orders_agree(
            &world,
            &nodes,
            log,
            &seen[&log],
            &bases.get(&log).cloned().unwrap_or_default(),
            seed,
        );
    }
}

/// Every node that may read `log` has the same state as the owner.
fn agree_with_owner(world: &World, nodes: &[usize], log: Hash, seed: u64) {
    let Some(owner_log) = world.log(nodes[0], log) else {
        return;
    };
    let all = Resource::Node(owner_log.top());
    for &n in &nodes[1..] {
        if !owner_log.may(world.who(n), FilesRead, &all) {
            continue;
        }
        if let Some(s) = world.log(n, log) {
            // A gap older than dirs: two checkpoints made at the same time.
            // Each makes the entries made at the same time as it stale, so
            // the owner, who has both, finds the state of one of them wrong;
            // but a node that got only that one first took it as its base.
            // Only such a node is not compared, and only for that reason.
            if let Some(base) = s.base()
                && owner_log.rejected().contains_key(&base.checkpoint.hash())
            {
                assert!(
                    concurrent_checkpoint(&owner_log.entries(), base.checkpoint.hash()),
                    "seed {seed}: node {n} has a base of {log} that the owner finds wrong, \
                     with no checkpoint at the same time"
                );
                continue;
            }
            assert_eq!(
                s.digest(),
                owner_log.digest(),
                "seed {seed}: node {n} does not agree with the owner on {log}"
            );
        }
    }
}

/// Logs made from every entry and snapshot any node had: from the first
/// entry or from each snapshot, then the entries in one batch, one by one in
/// a random order, or backwards. Each compacts at its newest checkpoint of
/// the owner as entries come, so at other times. Those that lack no entry
/// all have the same state, and so does every node with that state, in
/// places and rights too. (An entry can be dropped before it was seen: a
/// node writes it and a checkpoint on it in one step, with no peer online.)
fn all_orders_agree(
    world: &World,
    nodes: &[usize],
    log: Hash,
    seen: &BTreeMap<Hash, fileos_dir::Entry>,
    bases: &BTreeMap<Hash, fileos_dir::Snapshot>,
    seed: u64,
) {
    let Some(genesis) = nodes
        .iter()
        .find_map(|&n| world.log(n, log).and_then(|s| s.genesis().cloned()))
    else {
        return;
    };
    let rest: Vec<fileos_dir::Entry> = seen.values().filter(|e| **e != genesis).cloned().collect();
    let every: Vec<fileos_dir::Entry> = seen.values().cloned().collect();
    let mut random = Random(seed);
    let mut shuffled = rest.clone();
    for i in (1..shuffled.len()).rev() {
        shuffled.swap(i, random.below(i + 1));
    }
    let mut starts: Vec<(String, Log)> = vec![(
        "the first entry".into(),
        Log::from_genesis(&genesis).unwrap(),
    )];
    for (h, snapshot) in bases {
        if let Ok(s) = Log::from_snapshot(snapshot.clone()) {
            starts.push((format!("the snapshot at {h}"), s));
        }
    }
    let mut logs: Vec<(String, Log)> = Vec::new();
    for (from, start) in starts {
        let mut batch = start.clone();
        let _ = batch.insert(rest.clone());
        logs.push((format!("from {from}, in one batch"), batch));
        let mut one_by_one = start.clone();
        for e in &shuffled {
            let _ = one_by_one.insert(vec![e.clone()]);
        }
        logs.push((format!("from {from}, one by one"), one_by_one));
        let mut backwards = start;
        let _ = backwards.insert(rest.iter().rev().cloned().collect());
        logs.push((format!("from {from}, backwards"), backwards));
    }
    logs.retain(|(_, s)| s.lacking().is_empty());
    // The gap of `agree_with_owner`: a checkpoint made at the same time as
    // another. A log that has both finds the state of one of them wrong,
    // but a log that started from it took it as its base.
    let rejected: BTreeSet<Hash> = logs
        .iter()
        .flat_map(|(_, s)| s.rejected().keys().copied().collect::<Vec<_>>())
        .collect();
    logs.retain(|(_, s)| {
        s.base().is_none_or(|b| {
            let h = b.checkpoint.hash();
            !rejected.contains(&h) || {
                assert!(
                    concurrent_checkpoint(&every, h),
                    "seed {seed}: a base of {log} that is wrong, with no checkpoint at the same time"
                );
                false
            }
        })
    });
    let Some((_, full)) = logs.first() else {
        return;
    };
    let ids: Vec<Id> = full.files().into_iter().map(|f| f.id).collect();
    let mut all: Vec<(String, &Log)> = logs.iter().map(|(n, s)| (n.clone(), s)).collect();
    for &n in nodes {
        if let Some(s) = world.log(n, log)
            && s.digest() == full.digest()
        {
            all.push((format!("node {n}"), s));
        }
    }
    for (name, s) in all {
        assert_eq!(
            s.digest(),
            full.digest(),
            "seed {seed}: {name} does not agree on {log}"
        );
        assert_eq!(s.moved_to(), full.moved_to(), "seed {seed}: {name}");
        for &id in &ids {
            assert_eq!(s.parent(id), full.parent(id), "seed {seed}: {name}, {id}");
            assert_eq!(s.moved(id), full.moved(id), "seed {seed}: {name}, {id}");
            for &who in nodes {
                for p in [FilesRead, FilesChange, AccessGive] {
                    assert_eq!(
                        s.may(world.who(who), p, &Resource::Node(id)),
                        full.may(world.who(who), p, &Resource::Node(id)),
                        "seed {seed}: {name}, {p} of node {who} on {id} in {log}"
                    );
                }
            }
            assert_eq!(s.outside(id), full.outside(id), "seed {seed}: {name}, {id}");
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
    let mut every = space.entries();
    every.push(space.checkpoint(&owner, 5, Retention::default()).unwrap());
    every.push(take.clone());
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
    every.push(after.clone());
    space.insert(vec![after]).unwrap();
    assert!(space.matches_full_work_out());
    // A node that gets all the entries in one batch has the same state.
    let mut batch = Log::from_genesis(&genesis).unwrap();
    batch.insert(every).unwrap();
    assert_eq!(batch.digest(), space.digest());
    // There the stale entries went with the compaction: each entry is the
    // same, or has no effect and is gone.
    for (h, why) in space.rejected() {
        assert!(
            batch.rejected().get(h) == Some(why) || !batch.has(*h),
            "{h}: {why}"
        );
    }
}

/// A checkpoint after a take-back made at the same time as a write has the
/// state after strong removal. A node that gets an entry made at the same
/// time as that checkpoint before it finds the entry stale, as a node that
/// compacted at it first does.
#[test]
fn a_checkpoint_after_strong_removal_makes_entries_stale_in_every_order() {
    let (owner, ana) = (
        SecretKey::from_seed(&[1; 32]),
        SecretKey::from_seed(&[2; 32]),
    );
    let key = |k: &SecretKey| Principal::Key(k.public());
    let (mut log, _) = Log::create(key(&owner), &owner, 1, 7);
    let top = log.top();
    let give = Act::Give {
        to: key(&ana),
        effect: Effect::Allow,
        permissions: vec![DataKeep, FilesRead, FilesCreate],
        on: Resource::Node(top),
    };
    let create = |name: &str| Act::Create {
        kind: FileKind::File,
        dir: top,
        name: name.into(),
        content: Content::of(name.as_bytes()),
        key: None,
    };
    let grant = log.write(&owner, 2, vec![give.clone()]).unwrap();
    let grant = Id {
        entry: grant.hash(),
        index: 0,
    };
    // Ana writes while the owner takes her access back: strong removal.
    let mut ana_log = log.clone();
    let a = ana_log.write(&ana, 3, vec![create("a")]).unwrap();
    log.write(&owner, 4, vec![Act::Take { grant }]).unwrap();
    log.insert(vec![a]).unwrap();
    log.write(&owner, 5, vec![give]).unwrap();
    // Ana writes again while the owner makes a checkpoint.
    let mut ana_log = log.clone();
    let b = ana_log.write(&ana, 6, vec![create("b")]).unwrap();
    let mut batch = log.clone();
    let checkpoint = log.checkpoint(&owner, 7, Retention::default()).unwrap();
    log.insert(vec![b.clone()]).unwrap();
    assert!(log.matches_full_work_out());
    assert!(log.rejected().contains_key(&b.hash()), "b is stale");
    // A node that gets b and the checkpoint in one batch, with b first.
    batch.insert(vec![b.clone(), checkpoint]).unwrap();
    assert!(batch.base().is_some() && log.base().is_some());
    assert!(
        !batch.has(b.hash()),
        "b is stale, and went with the compaction"
    );
    assert_eq!(log.digest(), batch.digest());
}

/// Says if `entries` have a checkpoint that was made at the same time as the
/// checkpoint `checkpoint`: neither is in the past of the other.
fn concurrent_checkpoint(entries: &[fileos_dir::Entry], checkpoint: Hash) -> bool {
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
