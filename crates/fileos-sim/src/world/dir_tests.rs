// SPDX-License-Identifier: AGPL-3.0-only

//! Dirs across nodes: moves at the same time, moves that would make a loop,
//! a place at the same time as an unlink, references, grants on dirs after moves, and the
//! keys of dirs after moves and new epochs: keys that cannot be copied or
//! made up, and old versions after a move.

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

#[test]
fn a_key_copied_from_another_file_or_dir_or_made_up_is_not_taken() {
    let mut world = World::default();
    let (ming, mal, pat) = (world.add(1), world.add(6), world.add(7));
    let space = world.create(ming);
    let top = World::top(space);
    let o = world.mkdir(ming, space, "o").unwrap();
    let y = world.mkdir(ming, space, "o/y").unwrap();
    let p = world.mkdir(ming, space, "p").unwrap();
    let x = world.put(ming, space, "p/x", b"x").unwrap();
    let w = world.put(ming, space, "o/w", b"w").unwrap();
    let inside = world.put(ming, space, "o/y/inside", b"inside").unwrap();
    // Mal may move Y out of O into P, and may read X, but holds no key of
    // P or Y. Pat reads P.
    for (perms, on) in [
        (&[DataKeep][..], top),
        (&[FilesChange][..], y),
        (&[FilesCreate][..], p),
        (&[FilesDelete][..], o),
        (&[FilesRead][..], x),
    ] {
        world
            .give(ming, space, mal, perms, Resource::Node(on))
            .unwrap();
    }
    world
        .give(ming, space, pat, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, pat, &[FilesRead], Resource::Node(p))
        .unwrap();
    for n in [mal, pat] {
        world.connect(ming, n);
        world.follow(n, space);
    }
    let s = world.log(mal, space).unwrap();
    let epoch = s.epoch().unwrap();
    let copy = |f: Id| s.file(f).unwrap().versions[0].key.clone().unwrap();
    let (of_x, of_w) = (copy(x), copy(w));
    let as_y = |mut k: Wrapped| {
        k.to = For::Node(y);
        k
    };
    // A key that Mal makes up, wrapped under a key she knows.
    let mut random = fileos_dir::crypto::Random::new([9; 32]);
    let kek = random.key();
    let made_up = |dir: Id, random: &mut fileos_dir::crypto::Random| {
        let key = random.key();
        fileos_dir::crypto::wrap(&kek, epoch, dir, For::Node(y), &key, random)
    };
    let mut keys = vec![of_x.clone(), as_y(of_x), made_up(p, &mut random)];
    for key in keys.drain(..) {
        let acts = vec![
            Act::Unlink { dir: o, child: y },
            Act::Link {
                dir: p,
                child: y,
                log: None,
                place: true,
                key: Some(key),
            },
        ];
        assert!(
            world.write(mal, space, acts).is_err(),
            "a move with a key not of Y"
        );
    }
    for key in [of_w.clone(), as_y(of_w), made_up(o, &mut random)] {
        let act = Act::Keys {
            epoch: None,
            sealed: Vec::new(),
            rewrap: vec![(y, key)],
        };
        assert!(
            world.write(mal, space, vec![act]).is_err(),
            "a wrap not of Y"
        );
    }
    // A move with no key is good: a node that holds the keys wraps the key
    // of Y under P, and Pat opens what is in Y.
    world
        .write(
            mal,
            space,
            vec![
                Act::Unlink { dir: o, child: y },
                Act::Link {
                    dir: p,
                    child: y,
                    log: None,
                    place: true,
                    key: None,
                },
            ],
        )
        .unwrap();
    let s = world.log(ming, space).unwrap();
    assert_eq!(s.parent(y), Some(p));
    assert_eq!(s.wrap_gaps(), []);
    assert_eq!(world.read_id(pat, space, inside), [b"inside".to_vec()]);
    // And an honest move by a node with the keys carries the key.
    let q = world.mkdir(ming, space, "p/q").unwrap();
    world.mv(ming, space, y, q).unwrap();
    assert_eq!(world.read_id(pat, space, inside), [b"inside".to_vec()]);
    agree(&world, &[ming, mal, pat], space);
}

/// Starts a new epoch: gives a new node read on everything, and takes it
/// back.
fn new_epoch(world: &mut World, owner: usize, space: Hash, seed: u8) {
    let top = World::top(space);
    let other = world.add(seed);
    let grant = world
        .give(
            owner,
            space,
            other,
            &[DataKeep, FilesRead],
            Resource::Node(top),
        )
        .unwrap();
    world.connect(owner, other);
    world.follow(other, space);
    let before = world.log(owner, space).unwrap().epoch();
    world.take(owner, space, grant).unwrap();
    assert_ne!(world.log(owner, space).unwrap().epoch(), before);
}

/// The bytes of each version of a file that a node can open with its keys,
/// oldest first (with the pieces of the node `pieces`).
fn open_history(world: &World, node: usize, pieces: usize, space: Hash, file: Id) -> Vec<String> {
    let s = world.log(pieces, space).unwrap();
    s.history(file)
        .iter()
        .map(|v| {
            world.nodes[node]
                .node
                .reader(space, file, v)
                .and_then(|r| r.join(&world.nodes[pieces].contents))
                .map(|b| String::from_utf8(b).unwrap())
                .unwrap_or_default()
        })
        .collect()
}

#[test]
fn old_versions_still_open_after_their_dir_moves() {
    let mut world = World::default();
    let (ming, olga, nina) = (world.add(1), world.add(2), world.add(3));
    let space = world.create(ming);
    let top = World::top(space);
    let o = world.mkdir(ming, space, "o").unwrap();
    let n = world.mkdir(ming, space, "n").unwrap();
    let x = world.mkdir(ming, space, "o/x").unwrap();
    // Olga reads O, Nina reads N.
    for (who, on) in [(olga, o), (nina, n)] {
        world
            .give(ming, space, who, &[DataKeep], Resource::Node(top))
            .unwrap();
        world
            .give(ming, space, who, &[FilesRead], Resource::Node(on))
            .unwrap();
        world.connect(ming, who);
        world.follow(who, space);
    }
    let f = world.put(ming, space, "o/x/f", b"v1").unwrap();
    new_epoch(&mut world, ming, space, 11);
    world.change(ming, space, f, "f", Some(b"v2")).unwrap();
    new_epoch(&mut world, ming, space, 12);
    world.change(ming, space, f, "f", Some(b"v3")).unwrap();
    world.mv(ming, space, x, n).unwrap();

    // The owner opens every version: the old keys of X are under the old
    // keys of O, and those wraps are still followed.
    assert_eq!(
        open_history(&world, ming, ming, space, f),
        ["v1", "v2", "v3"]
    );
    // Olga held the keys of O in every epoch, so she still opens every
    // version.
    assert_eq!(
        open_history(&world, olga, ming, space, f),
        ["v1", "v2", "v3"]
    );
    // Nina reads N now: she opens the newest version, and each version
    // whose key a new epoch wrapped again under X while X is in N. The
    // oldest key of X is only under the old key of O, which she never had.
    assert_eq!(open_history(&world, nina, ming, space, f), ["", "v2", "v3"]);
}

#[test]
fn a_wrap_with_the_right_commitment_that_does_not_open_is_wrapped_again() {
    let mut world = World::default();
    let (ming, mal, pat) = (world.add(1), world.add(6), world.add(7));
    let space = world.create(ming);
    let top = World::top(space);
    let o = world.mkdir(ming, space, "o").unwrap();
    let y = world.mkdir(ming, space, "o/y").unwrap();
    let p = world.mkdir(ming, space, "p").unwrap();
    let inside = world.put(ming, space, "o/y/inside", b"inside").unwrap();
    for (perms, on) in [
        (&[DataKeep][..], top),
        (&[FilesChange][..], y),
        (&[FilesCreate][..], p),
        (&[FilesDelete][..], o),
    ] {
        world
            .give(ming, space, mal, perms, Resource::Node(on))
            .unwrap();
    }
    world
        .give(ming, space, pat, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, pat, &[FilesRead], Resource::Node(p))
        .unwrap();
    for n in [mal, pat] {
        world.connect(ming, n);
        world.follow(n, space);
    }
    // Mal moves Y into P with a wrap that has the commitment of the key of
    // Y, but bytes that do not open with the key of P.
    let s = world.log(mal, space).unwrap();
    let epoch = s.epoch().unwrap();
    let commit = s.file(y).unwrap().versions[0].key.clone().unwrap().commit;
    let mut random = fileos_dir::crypto::Random::new([9; 32]);
    let (kek, key) = (random.key(), random.key());
    let mut bad = fileos_dir::crypto::wrap(&kek, epoch, p, For::Node(y), &key, &mut random);
    bad.commit = commit;
    world
        .write(
            mal,
            space,
            vec![
                Act::Unlink { dir: o, child: y },
                Act::Link {
                    dir: p,
                    child: y,
                    log: None,
                    place: true,
                    key: Some(bad),
                },
            ],
        )
        .unwrap();
    // A node with no key of P cannot check it; Ming's node can, finds it
    // bad, and wraps the key of Y again under P. Pat opens what is in Y.
    assert_eq!(world.log(pat, space).unwrap().wrap_gaps(), []);
    let s = world.log(ming, space).unwrap();
    assert_eq!(s.parent(y), Some(p));
    let ring = world.nodes[ming].node.keyring(space);
    assert_eq!(s.wrap_gaps_with(&ring), []);
    assert_eq!(world.read_id(pat, space, inside), [b"inside".to_vec()]);
    agree(&world, &[ming, mal, pat], space);
}

#[test]
fn a_change_at_the_same_time_as_a_move_gets_its_new_key_under_the_new_dir() {
    let (mut world, ming, mom, space, _) = family();
    let top = World::top(space);
    let bea = world.add(4);
    let _a = world.mkdir(ming, space, "a").unwrap();
    let b = world.mkdir(ming, space, "b").unwrap();
    world
        .give(ming, space, bea, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, bea, &[FilesRead], Resource::Node(b))
        .unwrap();
    world.connect(ming, bea);
    world.follow(bea, space);
    let f = world.put(ming, space, "a/f", b"v1").unwrap();
    new_epoch(&mut world, ming, space, 11);
    let epoch = world.log(ming, space).unwrap().epoch();

    // Ming moves F into B (its key K1 goes under B), while Mom changes F to
    // v2 (a new key K2, under A, its dir where she is).
    world.disconnect(ming, mom);
    world.disconnect(mom, bea);
    world.mv(ming, space, f, b).unwrap();
    world.change(mom, space, f, "f", Some(b"v2")).unwrap();
    world.connect(ming, mom);
    world.connect(mom, bea);

    // K2 is not under B: a gap, so a node with the keys wraps it there. No
    // one else held the key of A, so no new epoch is needed.
    assert_eq!(world.log(ming, space).unwrap().epoch(), epoch);
    for n in [ming, mom, bea] {
        assert_eq!(world.log(n, space).unwrap().wrap_gaps(), [], "node {n}");
    }
    assert_eq!(world.read_id(bea, space, f), [b"v2".to_vec()]);
    agree(&world, &[ming, mom, bea], space);
}

#[test]
fn a_change_wraps_its_new_key_only_under_the_dir_of_the_file() {
    let (mut world, ming, mom, space, _) = family();
    let a = world.mkdir(ming, space, "a").unwrap();
    let d = world.mkdir(ming, space, "d").unwrap();
    let f = world.put(ming, space, "a/f", b"v1").unwrap();
    let s = world.log(mom, space).unwrap();
    let epoch = s.epoch().unwrap();
    let parents: Vec<Id> = s.file(f).unwrap().versions.iter().map(|v| v.id).collect();
    let mut random = fileos_dir::crypto::Random::new([9; 32]);
    let (kek, key) = (random.key(), random.key());
    let change = |dir: Id, random: &mut fileos_dir::crypto::Random| Act::Change {
        file: f,
        parents: parents.clone(),
        name: "f".into(),
        content: Content::empty(),
        key: Some(fileos_dir::crypto::wrap(
            &kek,
            epoch,
            dir,
            For::Node(f),
            &key,
            random,
        )),
    };
    // Under another dir: not valid, so no one can force new keys with it.
    let under_d = change(d, &mut random);
    world.write(mom, space, vec![under_d]).unwrap_err();
    let under_a = change(a, &mut random);
    world.write(mom, space, vec![under_a]).unwrap();
}

#[test]
fn a_dir_whose_new_key_does_not_open_gets_a_key_in_a_new_epoch() {
    let mut world = World::default();
    let (ming, mal, pat) = (world.add(1), world.add(6), world.add(7));
    let space = world.create(ming);
    let top = World::top(space);
    let p = world.mkdir(ming, space, "p").unwrap();
    world
        .give(ming, space, mal, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, mal, &[FilesCreate], Resource::Node(p))
        .unwrap();
    world
        .give(ming, space, pat, &[DataKeep], Resource::Node(top))
        .unwrap();
    world
        .give(ming, space, pat, &[FilesRead], Resource::Node(p))
        .unwrap();
    for n in [mal, pat] {
        world.connect(ming, n);
        world.follow(n, space);
    }
    // Mal, with no key of P, makes a dir in P with a key she made up.
    let epoch = world.log(mal, space).unwrap().epoch().unwrap();
    let mut random = fileos_dir::crypto::Random::new([9; 32]);
    let (kek, key) = (random.key(), random.key());
    let me = world.nodes[mal].node.me();
    let made_up = fileos_dir::crypto::wrap(&kek, epoch, p, For::New(me), &key, &mut random);
    let z = world
        .write(
            mal,
            space,
            vec![Act::Create {
                kind: FileKind::Dir,
                dir: p,
                name: "z".into(),
                content: Content::empty(),
                key: Some(made_up),
            }],
        )
        .unwrap();
    // Ming's node holds the key of P, finds that the key of Z does not
    // open, and starts a new epoch, which gives Z a key.
    assert_ne!(world.log(ming, space).unwrap().epoch(), Some(epoch));
    let s = world.log(ming, space).unwrap();
    assert_eq!(s.parent(z), Some(p));
    let g = world.put(ming, space, "p/z/g", b"g").unwrap();
    assert_eq!(world.read_id(pat, space, g), [b"g".to_vec()]);
    agree(&world, &[ming, mal, pat], space);
}
