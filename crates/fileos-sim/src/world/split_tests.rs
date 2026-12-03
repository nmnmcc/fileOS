// SPDX-License-Identifier: AGPL-3.0-only

//! Dirs that get a log of their own when they are shared (a split), and
//! moves between logs: what goes and what stays, who may do it, and the
//! cases at the same time as a split (see the page "Files and dirs").

use fileos_dir::Permission::{
    AccessGive, AccessTake, DataCheckpoint, DataKeep, FilesChange, FilesCreate, FilesDelete,
    FilesList, FilesRead,
};

use super::*;

const READ: [Permission; 3] = [DataKeep, FilesList, FilesRead];
const WRITE: [Permission; 5] = [DataKeep, FilesRead, FilesCreate, FilesChange, FilesDelete];
const MANAGE: [Permission; 8] = [
    DataKeep,
    FilesRead,
    FilesCreate,
    FilesChange,
    FilesDelete,
    AccessGive,
    AccessTake,
    DataCheckpoint,
];

/// The top dir of a log on a node.
fn top(world: &World, node: usize, log: Hash) -> Id {
    world.log(node, log).unwrap().top()
}

/// Every node in `nodes` has the log, the full state, and the same state.
fn agree(world: &World, nodes: &[usize], log: Hash) {
    let first = world.log(nodes[0], log).expect("the log");
    for &n in nodes {
        let s = world
            .log(n, log)
            .unwrap_or_else(|| panic!("node {n} has the log"));
        assert!(s.matches_full_work_out(), "node {n} has the full state");
        assert_eq!(s.digest(), first.digest(), "node {n} agrees on {log}");
    }
}

/// A key and its secret, for entries made by hand.
fn person(n: u8) -> (SecretKey, Principal) {
    let key = SecretKey::from_seed(&[n; 32]);
    let who = Principal::Key(key.public());
    (key, who)
}

#[test]
fn a_dir_shared_with_someone_gets_a_log_of_its_own_and_paths_stay() {
    let mut world = World::default();
    let (ming, mom, dad) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let photos = world.mkdir(ming, home, "Photos").unwrap();
    let x = world.mkdir(ming, home, "Photos/2026").unwrap();
    let cat = world.put(ming, home, "Photos/2026/cat.jpg", b"cat").unwrap();
    world.put(ming, home, "Photos/2026/old/a", b"a").unwrap();
    world.put(ming, home, "Notes/n", b"not for Mom").unwrap();
    // Dad may read all of Photos, and the cat on its own.
    world
        .give(ming, home, dad, &[FilesRead], Resource::Node(photos))
        .unwrap();
    world.change(ming, home, cat, "cat.jpg", Some(b"cat 2")).unwrap();

    let (log, grant) = world
        .share(ming, home, x, world.who(mom), &READ)
        .unwrap();
    assert_ne!(log, home, "a new log");
    let s = world.log(ming, home).unwrap();
    assert!(s.matches_full_work_out());
    // The dir is out of the old log, and its link there names the new log.
    assert!(s.file(x).is_none() && s.file(cat).is_none());
    assert_eq!(s.lookup("Photos/2026"), []);
    assert_eq!(s.outside(photos), [(x, log, true)]);
    assert_eq!(s.moved(x), Some(log));
    assert_eq!(world.find(ming, home, "Notes/n").len(), 1);
    // The new log has the dir as its top dir, with what was under it, the
    // same IDs, and only the newest versions.
    let n = world.log(ming, log).unwrap();
    assert!(n.matches_full_work_out());
    assert_eq!(n.top(), x);
    assert_eq!(n.owner(), world.who(ming));
    assert_eq!(n.file(x).unwrap().name(), "2026");
    assert_eq!(n.lookup("cat.jpg")[0].id, cat);
    assert_eq!(n.history(cat).len(), 1, "history stays in the old log");
    // The grant on the dir above was given again, on the dir.
    assert!(n.may_read(world.who(dad), cat));
    assert!(n.may_read(world.who(mom), cat));
    assert!(n.grants().iter().any(|g| g.given.id == grant));
    assert_eq!(world.read(ming, log, "cat.jpg"), [b"cat 2".to_vec()]);
    assert_eq!(world.read(ming, log, "old/a"), [b"a".to_vec()]);

    // Mom gets the new log, and nothing of the old one.
    world.connect(ming, mom);
    world.follow(mom, log);
    world.follow(mom, home);
    assert!(world.log(mom, home).is_none());
    assert_eq!(world.read(mom, log, "cat.jpg"), [b"cat 2".to_vec()]);
    agree(&world, &[ming, mom], log);
    // What Mom writes stays in the new log.
    world.put(ming, log, "beach.jpg", b"beach").unwrap();
    assert_eq!(world.read(mom, log, "beach.jpg"), [b"beach".to_vec()]);
}

#[test]
fn a_grant_to_whom_can_keep_the_log_already_does_not_split() {
    let mut world = World::default();
    let (ming, ana) = (world.add(1), world.add(2));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "x").unwrap();
    world
        .give(ming, home, ana, &READ, Resource::Node(top(&world, ming, home)))
        .unwrap();
    let (log, _) = world
        .share(ming, home, x, world.who(ana), &WRITE)
        .unwrap();
    assert_eq!(log, home);
    // The owner too.
    let (log, _) = world
        .share(ming, home, x, world.who(ming), &WRITE)
        .unwrap();
    assert_eq!(log, home);
}

#[test]
fn a_move_between_logs_keeps_the_id_and_the_grants_on_what_moves() {
    let mut world = World::default();
    let (ming, mom, dad) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let (log, _) = world
        .share(ming, home, shared, world.who(mom), &READ)
        .unwrap();
    let private = world.mkdir(ming, home, "Private").unwrap();
    let f = world.put(ming, home, "Private/d/f", b"f").unwrap();
    let d = world.log(ming, home).unwrap().parent(f).unwrap();
    // Dad may read f itself.
    world.give(ming, home, dad, &[FilesRead], Resource::Node(f)).unwrap();
    world.connect(ming, mom);
    world.follow(mom, log);

    world.move_to(ming, home, d, log, shared).unwrap();
    let s = world.log(ming, home).unwrap();
    assert!(s.matches_full_work_out());
    assert!(s.file(d).is_none() && s.file(f).is_none());
    assert_eq!(s.outside(private), [], "a move takes the link too");
    let n = world.log(ming, log).unwrap();
    assert!(n.matches_full_work_out());
    assert_eq!(n.parent(d), Some(shared));
    assert_eq!(n.parent(f), Some(d));
    assert!(n.may_read(world.who(dad), f), "the grant on f came along");
    assert!(n.may_read(world.who(mom), f), "rights of the new place");
    assert_eq!(world.read(mom, log, "d/f"), [b"f".to_vec()]);
    agree(&world, &[ming, mom], log);

    // And back again: the ID is the same, and links from before do not
    // come back.
    world.move_to(ming, log, d, home, private).unwrap();
    let s = world.log(ming, home).unwrap();
    assert!(s.matches_full_work_out());
    assert_eq!(s.parent(d), Some(private));
    assert_eq!(s.paths(f), ["Private/d/f"]);
    assert_eq!(world.read(ming, home, "Private/d/f"), [b"f".to_vec()]);
    assert!(world.log(ming, log).unwrap().file(f).is_none());
    agree(&world, &[ming, mom], log);
}
