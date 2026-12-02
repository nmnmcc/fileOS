// SPDX-License-Identifier: AGPL-3.0-only

//! Dirs across nodes: moves at the same time, moves that would make a loop,
//! a place at the same time as an unlink, references, grants on dirs after moves, and the
//! keys of dirs after moves and new epochs.

use fileos_dir::Permission::{DataKeep, FilesChange, FilesCreate, FilesDelete, FilesRead};

use super::*;

const WRITE: [Permission; 5] = [DataKeep, FilesRead, FilesCreate, FilesChange, FilesDelete];

/// Ming (the owner) and Mom, who may write everywhere, both with the log.
fn family() -> (World, usize, usize, Hash, Id) {
    let mut world = World::default();
    let (ming, mom) = (world.add(1), world.add(2));
    let space = world.create(ming);
    let top = World::top(space);
    let grant = world
        .give(ming, space, mom, &WRITE, Resource::Node(top))
        .unwrap();
    world.connect(ming, mom);
    world.follow(mom, space);
    (world, ming, mom, space, grant)
}

/// Every node with the log has the full state, and all have the same one.
fn agree(world: &World, nodes: &[usize], space: Hash) {
    let first = world.log(nodes[0], space).unwrap();
    for &n in nodes {
        let s = world.log(n, space).unwrap();
        assert!(s.matches_full_work_out(), "node {n} has the full state");
        assert_eq!(s.digest(), first.digest(), "node {n} agrees");
    }
}

#[test]
fn two_moves_of_one_dir_at_the_same_time_leave_it_in_one_place() {
    let (mut world, ming, mom, space, _) = family();
    let x = world.mkdir(ming, space, "x").unwrap();
    world.put(ming, space, "x/note", b"hi").unwrap();
    let a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    world.disconnect(ming, mom);
    world.mv(ming, space, x, a).unwrap();
    world.mv(mom, space, x, b).unwrap();
    world.connect(ming, mom);
    agree(&world, &[ming, mom], space);
    let s = world.log(ming, space).unwrap();
    let parent = s.parent(x).unwrap();
    assert!(parent == a || parent == b);
    assert_eq!(s.paths(x).len(), 1, "one place only");
    assert_eq!(
        world
            .read(mom, space, &format!("{}/note", s.paths(x)[0]))
            .len(),
        1
    );
}

#[test]
fn two_moves_that_would_make_a_loop_do_not() {
    let (mut world, ming, mom, space, _) = family();
    let a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    world.disconnect(ming, mom);
    world.mv(ming, space, a, b).unwrap();
    world.mv(mom, space, b, a).unwrap();
    world.connect(ming, mom);
    agree(&world, &[ming, mom], space);
    let s = world.log(ming, space).unwrap();
    let top = World::top(space);
    // One move wins; the dir of the other stays in the tree.
    let (pa, pb) = (s.parent(a).unwrap(), s.parent(b).unwrap());
    assert!((pa == b && pb == top) || (pb == a && pa == top));
    assert_eq!(s.paths(a).len(), 1);
    assert_eq!(s.paths(b).len(), 1);
}

#[test]
fn a_place_at_the_same_time_as_an_unlink_wins() {
    let (mut world, ming, mom, space, _) = family();
    let a = world.mkdir(ming, space, "a").unwrap();
    let f = world.put(ming, space, "a/f", b"f").unwrap();
    world.disconnect(ming, mom);
    world.unlink(mom, space, f, a).unwrap();
    // Ming puts it in a again (a move from a to a).
    world.mv(ming, space, f, a).unwrap();
    world.connect(ming, mom);
    agree(&world, &[ming, mom], space);
    let s = world.log(mom, space).unwrap();
    assert_eq!(s.dirs_of(f), [a], "the place that Mom did not see stays");
    // An unlink that saw the link takes the file out.
    world.unlink(mom, space, f, a).unwrap();
    let s = world.log(ming, space).unwrap();
    assert_eq!(s.dirs_of(f).len(), 0);
    assert_eq!(s.trash().iter().filter(|(t, _)| t.id == f).count(), 1);
}

#[test]
fn a_grant_on_a_dir_follows_what_is_in_the_dir() {
    let mut world = World::default();
    let (ming, chat) = (world.add(1), world.add(3));
    let space = world.create(ming);
    let shared = world.mkdir(ming, space, "shared").unwrap();
    let private = world.mkdir(ming, space, "private").unwrap();
    let inner = world.mkdir(ming, space, "private/inner").unwrap();
    let f = world.put(ming, space, "private/inner/f", b"f").unwrap();
    world
        .give(ming, space, chat, &[FilesRead], Resource::Node(shared))
        .unwrap();
    let s = world.log(ming, space).unwrap();
    assert!(!s.may_read(world.who(chat), f));
    world.mv(ming, space, inner, shared).unwrap();
    let s = world.log(ming, space).unwrap();
    assert!(s.may_read(world.who(chat), f), "moved in with its dir");
    world.mv(ming, space, inner, private).unwrap();
    let s = world.log(ming, space).unwrap();
    assert!(!s.may_read(world.who(chat), f), "moved out again");
}

#[test]
fn a_move_at_the_same_time_as_a_take_back_has_no_effect() {
    let (mut world, ming, mom, space, grant) = family();
    let a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    world.disconnect(ming, mom);
    world.mv(mom, space, a, b).unwrap();
    world.take(ming, space, grant).unwrap();
    world.connect(ming, mom);
    let s = world.log(ming, space).unwrap();
    assert!(s.matches_full_work_out());
    assert_eq!(s.parent(a), Some(World::top(space)), "the move is undone");
    // A grant on b does not reach into a, which the move did not put there.
    let reader = world.add(4);
    world
        .give(ming, space, reader, &[FilesRead], Resource::Node(b))
        .unwrap();
    let f = world.put(ming, space, "a/f", b"f").unwrap();
    let s = world.log(ming, space).unwrap();
    assert!(!s.may_read(world.who(reader), f));
}

#[test]
fn the_key_of_a_dir_opens_what_is_moved_in_and_not_what_is_moved_out_after_a_new_epoch() {
    let mut world = World::default();
    let (ming, chat) = (world.add(1), world.add(3));
    let space = world.create(ming);
    let top = World::top(space);
    let shared = world.mkdir(ming, space, "shared").unwrap();
    let private = world.mkdir(ming, space, "private").unwrap();
    let inner = world.mkdir(ming, space, "private/inner").unwrap();
    let f = world
        .put(ming, space, "private/inner/f", b"in a dir")
        .unwrap();
    let g = world.put(ming, space, "private/g", b"a file").unwrap();
    world
        .give(ming, space, chat, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, chat, &[FilesRead], Resource::Node(shared))
        .unwrap();
    world.connect(ming, chat);
    world.follow(chat, space);
    assert_eq!(world.read_id(chat, space, f).len(), 0);
    assert_eq!(world.read_id(chat, space, g).len(), 0);

    // A dir moved in: its key is wrapped under the key of `shared`, so the
    // files in it open. A file moved in: its data key is.
    world.mv(ming, space, inner, shared).unwrap();
    world.mv(ming, space, g, shared).unwrap();
    assert_eq!(world.read_id(chat, space, f), [b"in a dir".to_vec()]);
    assert_eq!(world.read_id(chat, space, g), [b"a file".to_vec()]);

    // Moved out, then a new epoch: new versions get new keys that Chat's
    // node does not get.
    world.mv(ming, space, inner, private).unwrap();
    world.mv(ming, space, g, private).unwrap();
    let other = world.add(9);
    let grant = world
        .give(
            ming,
            space,
            other,
            &[DataKeep, FilesRead],
            Resource::Node(top),
        )
        .unwrap();
    world.connect(ming, other);
    world.follow(other, space);
    let epoch = world.log(ming, space).unwrap().epoch();
    world.take(ming, space, grant).unwrap();
    assert_ne!(world.log(ming, space).unwrap().epoch(), epoch);
    world.change(ming, space, f, "f", Some(b"new f")).unwrap();
    world.change(ming, space, g, "g", Some(b"new g")).unwrap();
    assert_eq!(world.read_id(ming, space, f), [b"new f".to_vec()]);
    assert_eq!(world.read_id(chat, space, f).len(), 0);
    assert_eq!(world.read_id(chat, space, g).len(), 0);
    // What is still in `shared` opens in the new epoch.
    let h = world.put(ming, space, "shared/h", b"still shared").unwrap();
    assert_eq!(world.read_id(chat, space, h), [b"still shared".to_vec()]);
    agree(&world, &[ming, chat], space);
}

#[test]
fn a_dir_moved_out_of_a_shared_dir_gets_new_keys() {
    let mut world = World::default();
    let (ming, eve) = (world.add(1), world.add(5));
    let space = world.create(ming);
    let top = World::top(space);
    let a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    let x = world.mkdir(ming, space, "a/x").unwrap();
    world
        .give(ming, space, eve, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, eve, &[FilesRead], Resource::Node(a))
        .unwrap();
    world.connect(ming, eve);
    world.follow(eve, space);
    let before = world.put(ming, space, "a/x/before", b"before").unwrap();
    assert_eq!(world.read_id(eve, space, before), [b"before".to_vec()]);
    let epoch = world.log(ming, space).unwrap().epoch();

    // X goes out of A, which Eve reads, into B, which she does not. She
    // holds the key of X in this epoch, so the keys change.
    world.mv(ming, space, x, b).unwrap();
    assert_ne!(world.log(ming, space).unwrap().epoch(), epoch);
    let after = world.put(ming, space, "b/x/after", b"after").unwrap();
    assert_eq!(world.read_id(ming, space, after), [b"after".to_vec()]);
    assert_eq!(world.read_id(eve, space, after).len(), 0);
    // No key of the new file is wrapped in a way her keys open.
    let s = world.log(eve, space).unwrap();
    let ring = s.keyring(&[&world.nodes[eve].key]);
    let v = s.file(after).unwrap().versions[0].clone();
    assert_eq!(s.data_keys(&ring, after, &v).len(), 0);
}

#[test]
fn a_move_at_the_same_time_as_a_new_epoch_is_keyed_under_the_new_dir() {
    let (mut world, ming, mom, space, _) = family();
    let top = World::top(space);
    let (bea, other) = (world.add(4), world.add(9));
    let _a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    let x = world.mkdir(ming, space, "a/x").unwrap();
    let f = world.put(ming, space, "a/x/f", b"f").unwrap();
    world
        .give(ming, space, bea, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, bea, &[FilesRead], Resource::Node(b))
        .unwrap();
    world.connect(ming, bea);
    world.follow(bea, space);
    let grant = world
        .give(
            ming,
            space,
            other,
            &[DataKeep, FilesRead],
            Resource::Node(top),
        )
        .unwrap();
    world.connect(ming, other);
    world.follow(other, space);
    let epoch = world.log(ming, space).unwrap().epoch();

    // Ming starts a new epoch (X under A), and Mom moves X into B in the
    // old epoch, at the same time.
    world.disconnect(ming, mom);
    world.disconnect(mom, bea);
    world.take(ming, space, grant).unwrap();
    let new_epoch = world.log(ming, space).unwrap().epoch();
    assert_ne!(new_epoch, epoch);
    world.mv(mom, space, x, b).unwrap();
    world.connect(ming, mom);
    world.connect(mom, bea);
    // No one who read A lost X, so the key of X is wrapped again under B
    // in the same epoch: no new epoch is needed.
    assert_eq!(world.log(ming, space).unwrap().epoch(), new_epoch);

    for n in [ming, mom, bea] {
        let s = world.log(n, space).unwrap();
        assert_eq!(s.parent(x), Some(b));
        assert_eq!(s.wrap_gaps(), [], "node {n}: every key is under its dir");
        assert!(!s.needs_new_epoch(world.time), "node {n}");
    }
    // Bea, who reads B, reads what is in X, also what is written now.
    assert_eq!(world.read_id(bea, space, f), [b"f".to_vec()]);
    let g = world.put(ming, space, "b/x/g", b"g").unwrap();
    assert_eq!(world.read_id(bea, space, g), [b"g".to_vec()]);
    agree(&world, &[ming, mom, bea], space);
}

#[test]
fn a_move_out_of_a_shared_dir_at_the_same_time_as_a_new_epoch_gets_new_keys() {
    let (mut world, ming, mom, space, _) = family();
    let top = World::top(space);
    let (ann, other) = (world.add(4), world.add(9));
    let a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    let x = world.mkdir(ming, space, "a/x").unwrap();
    world
        .give(ming, space, ann, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, ann, &[FilesRead], Resource::Node(a))
        .unwrap();
    world.connect(ming, ann);
    world.follow(ann, space);
    let grant = world
        .give(
            ming,
            space,
            other,
            &[DataKeep, FilesRead],
            Resource::Node(top),
        )
        .unwrap();
    world.connect(ming, other);
    world.follow(other, space);

    // A new epoch wraps the key of X under A, while Mom moves X into B.
    world.disconnect(ming, mom);
    world.disconnect(mom, ann);
    world.take(ming, space, grant).unwrap();
    let new_epoch = world.log(ming, space).unwrap().epoch();
    world.mv(mom, space, x, b).unwrap();
    world.connect(ming, mom);
    world.connect(mom, ann);

    // Ann holds the key of X in that epoch, and may not read X now: one
    // more epoch.
    assert_ne!(world.log(ming, space).unwrap().epoch(), new_epoch);
    let g = world.put(ming, space, "b/x/g", b"g").unwrap();
    assert_eq!(world.read_id(mom, space, g), [b"g".to_vec()]);
    assert_eq!(world.read_id(ann, space, g).len(), 0);
    agree(&world, &[ming, mom, ann], space);
}

#[test]
fn a_reference_to_a_file_the_reader_may_not_read_lists_but_does_not_open() {
    let mut world = World::default();
    let (ming, bob) = (world.add(1), world.add(2));
    let space = world.create(ming);
    let top = World::top(space);
    let shared = world.mkdir(ming, space, "shared").unwrap();
    let private = world.put(ming, space, "private/secret", b"secret").unwrap();
    let open = world.put(ming, space, "private/open", b"open").unwrap();
    world
        .give(ming, space, bob, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, bob, &[FilesRead], Resource::Node(shared))
        .unwrap();
    world
        .give(ming, space, bob, &[FilesRead], Resource::Node(open))
        .unwrap();
    world.connect(ming, bob);
    world.follow(bob, space);
    // References in the shared dir: they list there, and give no rights.
    world.link(ming, space, private, shared).unwrap();
    world.link(ming, space, open, shared).unwrap();
    let s = world.log(bob, space).unwrap();
    let names: Vec<String> = s
        .children(shared)
        .iter()
        .map(|f| f.name().to_string())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(!s.may_read(world.who(bob), private));
    assert_eq!(world.read_id(bob, space, private).len(), 0);
    // A file he may read opens, by its own grant and key.
    assert_eq!(world.read_id(bob, space, open), [b"open".to_vec()]);
}
