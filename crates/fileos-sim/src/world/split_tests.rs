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
    let cat = world
        .put(ming, home, "Photos/2026/cat.jpg", b"cat")
        .unwrap();
    world.put(ming, home, "Photos/2026/old/a", b"a").unwrap();
    world.put(ming, home, "Notes/n", b"not for Mom").unwrap();
    // Dad may read all of Photos, and the cat on its own.
    world
        .give(ming, home, dad, &[FilesRead], Resource::Node(photos))
        .unwrap();
    world
        .change(ming, home, cat, "cat.jpg", Some(b"cat 2"))
        .unwrap();

    let (log, grant) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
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
        .give(
            ming,
            home,
            ana,
            &READ,
            Resource::Node(top(&world, ming, home)),
        )
        .unwrap();
    let (log, _) = world.share(ming, home, x, world.who(ana), &WRITE).unwrap();
    assert_eq!(log, home);
    // The owner too.
    let (log, _) = world.share(ming, home, x, world.who(ming), &WRITE).unwrap();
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
    world
        .give(ming, home, dad, &[FilesRead], Resource::Node(f))
        .unwrap();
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

#[test]
fn a_write_in_the_old_log_at_the_same_time_as_the_split_is_written_again_in_the_new_one() {
    let mut world = World::default();
    let (ming, ana, mom) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let cat = world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &WRITE, all).unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    world.disconnect(ming, ana);

    // Ming shares Photos with Mom while Ana, offline, writes in it.
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    world.put(ana, home, "Photos/dog.jpg", b"dog").unwrap();
    world
        .change(ana, home, cat, "cat.jpg", Some(b"cat by Ana"))
        .unwrap();
    world
        .put(ana, home, "Notes/n", b"not about Photos")
        .unwrap();
    world.connect(ming, ana);

    // In the old log, what Ana did in Photos has no effect; her other
    // write stays.
    agree(&world, &[ming, ana], home);
    let s = world.log(ming, home).unwrap();
    assert!(s.file(x).is_none());
    assert_eq!(world.find(ming, home, "Notes/n").len(), 1);
    // Ana's node followed the new log and wrote it again there, and told
    // her.
    agree(&world, &[ming, ana], log);
    assert_eq!(world.read(ming, log, "dog.jpg"), [b"dog".to_vec()]);
    assert_eq!(world.read(ming, log, "cat.jpg"), [b"cat by Ana".to_vec()]);
    assert!(
        world
            .events(ana)
            .iter()
            .any(|e| matches!(e, Event::Again { log: l, .. } if *l == log))
    );
    world.connect(ming, mom);
    world.follow(mom, log);
    assert_eq!(world.read(mom, log, "dog.jpg"), [b"dog".to_vec()]);
    agree(&world, &[ming, ana, mom], log);
}

#[test]
fn a_take_back_at_the_same_time_as_a_move_between_logs_reaches_the_new_log() {
    let mut world = World::default();
    let (ming, ana, mom, dad) = (world.add(1), world.add(2), world.add(3), world.add(4));
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &MANAGE, all).unwrap();
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let (log, _) = world
        .share(ming, home, shared, world.who(mom), &READ)
        .unwrap();
    let f = world.put(ming, home, "Private/f", b"f").unwrap();
    let grant = world
        .give(ming, home, dad, &[DataKeep, FilesRead], Resource::Node(f))
        .unwrap();
    for n in [ana, mom] {
        world.connect(ming, n);
    }
    world.follow(ana, home);
    world.follow(ana, log);
    world.follow(mom, log);
    world.disconnect(ming, ana);

    // Ming moves f into the shared dir while Ana takes Dad's grant back.
    world.move_to(ming, home, f, log, shared).unwrap();
    let n = world.log(ming, log).unwrap();
    assert!(n.may_read(world.who(dad), f), "the grant came along");
    world.take(ana, home, grant).unwrap();
    world.connect(ming, ana);

    // The take-back had no effect in the old log, where f is no more; Ana's
    // node wrote it again on the grant in the new log.
    agree(&world, &[ming, ana], home);
    agree(&world, &[ming, ana, mom], log);
    for n in [ming, ana, mom] {
        let s = world.log(n, log).unwrap();
        assert!(
            !s.may_read(world.who(dad), f),
            "node {n}: Dad's access went"
        );
        assert!(s.may_read(world.who(mom), f));
    }
}

#[test]
fn of_two_splits_of_one_dir_at_the_same_time_one_wins_and_the_other_log_goes_on_in_it() {
    let mut world = World::default();
    let (laptop, phone, mom, dad) = (world.add(1), world.add(2), world.add(3), world.add(4));
    // Ming's identity, with the laptop and the phone as its nodes.
    let rotation = SecretKey::from_seed(&[50; 32]);
    let signing = SecretKey::from_seed(&[51; 32]);
    let state = fileos_id::State {
        rotation_keys: vec![fileos_id::did_key(rotation.public())],
        verification_methods: [(
            fileos_id::SIGNING_METHOD.to_string(),
            fileos_id::did_key(signing.public()),
        )]
        .into(),
        ..fileos_id::State::default()
    };
    let genesis = fileos_id::Op::genesis(state, &rotation).unwrap();
    let did = genesis.did();
    let ops = vec![fileos_core::Bytes(genesis.to_bytes())];
    for node in [laptop, phone] {
        let cert = fileos_id::NodeCert::sign(&did, &signing, world.key(node));
        world
            .set_identity(node, ops.clone(), fileos_core::Bytes(cert.to_bytes()))
            .unwrap();
    }
    let ming = Principal::Identity(genesis.hash());
    let home = world.create_owned(laptop, ming);
    let x = world.mkdir(laptop, home, "Photos").unwrap();
    world.put(laptop, home, "Photos/cat.jpg", b"cat").unwrap();
    world.connect(laptop, phone);
    world.follow(phone, home);
    assert!(
        world
            .log(phone, home)
            .unwrap()
            .acts_for_owner(world.who(phone))
    );
    world.disconnect(laptop, phone);

    // Both devices share Photos while offline: two new logs.
    let (a, _) = world.share(laptop, home, x, world.who(mom), &READ).unwrap();
    let (b, _) = world.share(phone, home, x, world.who(dad), &READ).unwrap();
    assert_ne!(a, b);
    world.connect(laptop, phone);

    // In the old log, the move with the lowest act ID won. The log that
    // lost goes on in the one that won, with its grant written again there.
    agree(&world, &[laptop, phone], home);
    let won = world.log(laptop, home).unwrap().moved(x).unwrap();
    let (lost, loser, given) = if won == a {
        (b, phone, dad)
    } else {
        (a, laptop, mom)
    };
    agree(&world, &[laptop, phone], won);
    let l = world.log(loser, lost).unwrap();
    assert!(l.matches_full_work_out());
    assert_eq!(l.moved_to(), Some(won));
    assert_eq!(l.files(), []);
    assert!(
        world
            .events(loser)
            .iter()
            .any(|e| matches!(e, Event::MoveLost { node, .. } if *node == x))
    );
    let w = world.log(laptop, won).unwrap();
    assert!(w.may_read(world.who(mom), x), "Mom may read Photos");
    assert!(w.may_read(world.who(dad), x), "Dad may read Photos");
    // Who was given the log that lost follows it to the one that won.
    world.connect(loser, given);
    world.follow(given, lost);
    assert_eq!(world.log(given, lost).unwrap().moved_to(), Some(won));
    for n in [mom, dad] {
        world.connect(laptop, n);
        world.follow(n, won);
        assert_eq!(world.read(n, won, "cat.jpg"), [b"cat".to_vec()], "node {n}");
    }
    agree(&world, &[laptop, phone, mom, dad], won);
}

/// Ming's home log with `Photos/cat.jpg`, and Eve, who may do `eve` on the
/// whole log and keeps it.
fn home_with_eve(eve: &[Permission]) -> (World, usize, usize, Hash, Id, Id) {
    let mut world = World::default();
    let (ming, eve_node) = (world.add(1), world.add(5));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let cat = world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    let mut given = vec![DataKeep, FilesRead];
    given.extend_from_slice(eve);
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, eve_node, &given, all).unwrap();
    world.connect(ming, eve_node);
    world.follow(eve_node, home);
    (world, ming, eve_node, home, x, cat)
}

#[test]
fn only_the_owner_splits_and_only_into_a_log_of_the_same_owner_that_takes_over_the_dir() {
    // Eve may do all but act for the owner.
    let (mut world, ming, eve, home, x, _) = home_with_eve(&MANAGE);
    let err = world.split(eve, home, x).unwrap_err();
    assert!(err.to_string().contains("only the owner"), "{err}");
    let (eve_key, eve_who) = person(5);
    // By hand: a split into a log of Ming that Eve made.
    let (_, genesis) = Log::create_split(world.who(ming), &eve_key, 1, 1, x);
    let moved = |genesis: fileos_dir::Entry| Act::Moved {
        node: x,
        to: genesis.hash(),
        genesis: Some(Box::new(genesis)),
    };
    world
        .write(eve, home, vec![moved(genesis.clone())])
        .unwrap_err();
    // Not even Ming may split into a log of another owner, of another dir,
    // or name a log that is not the one of the first entry.
    let ming_key = SecretKey::from_seed(&[1; 32]);
    let (_, other) = Log::create_split(eve_who, &ming_key, 1, 2, x);
    world.write(ming, home, vec![moved(other)]).unwrap_err();
    let cat_dir = world.mkdir(ming, home, "Other").unwrap();
    let (_, wrong) = Log::create_split(world.who(ming), &ming_key, 1, 3, cat_dir);
    world.write(ming, home, vec![moved(wrong)]).unwrap_err();
    let bad = Act::Moved {
        node: x,
        to: Hash::of(b"another"),
        genesis: Some(Box::new(genesis)),
    };
    world.write(ming, home, vec![bad]).unwrap_err();
    assert!(world.log(ming, home).unwrap().file(x).is_some());
}

#[test]
fn a_move_to_another_log_needs_read_and_change_on_what_moves_and_takes_every_place() {
    // Eve may only delete: as a delete, a move must not take what she
    // cannot change out of the log for good.
    let (mut world, ming, eve, home, x, cat) = home_with_eve(&[FilesDelete]);
    let elsewhere = Hash::of(b"Eve's log");
    let mv = |node| {
        vec![
            Act::Moved {
                node,
                to: elsewhere,
                genesis: None,
            },
            Act::Unlink {
                dir: x,
                child: node,
            },
        ]
    };
    let err = world.write(eve, home, mv(cat)).unwrap_err();
    assert!(err.to_string().contains("files.change"), "{err}");
    // With the rights, a move must take it out of every place.
    let alone = Act::Moved {
        node: cat,
        to: elsewhere,
        genesis: None,
    };
    world.write(ming, home, vec![alone]).unwrap_err();
    // A move of the top dir is only "this log goes on there", by the owner,
    // alone in its entry.
    let t = top(&world, ming, home);
    let all = Act::Moved {
        node: t,
        to: elsewhere,
        genesis: None,
    };
    world.write(eve, home, vec![all]).unwrap_err();
    assert!(world.log(ming, home).unwrap().file(cat).is_some());
}

/// The parts of an `Adopt` of one file `id` into the dir `dir` of `log`.
fn adopt_file(id: Id, dir: Id, grants: Vec<fileos_dir::AdoptedGrant>) -> Vec<Act> {
    let (author, _) = person(5);
    vec![
        Act::Adopt {
            from: Hash::of(b"a log"),
            moved: id,
            nodes: vec![fileos_dir::Adopted {
                id,
                kind: FileKind::File,
                heads: vec![fileos_dir::Head {
                    version: id,
                    name: "f".into(),
                    content: Content::of(b"f"),
                    author: author.public(),
                    time: 1,
                    key: None,
                }],
                dirs: Vec::new(),
                keys: Vec::new(),
            }],
            grants,
            groups: Vec::new(),
        },
        Act::Link {
            dir,
            child: id,
            log: None,
            place: true,
            key: None,
        },
    ]
}

#[test]
fn an_adopt_brings_only_new_ids_and_its_grants_only_what_its_author_can_give() {
    // Eve may make files in Ming's log, and nothing more.
    let (mut world, ming, eve, home, x, cat) = home_with_eve(&[FilesCreate]);
    let (_, eve_who) = person(5);
    // Not an ID that is here.
    world
        .write(eve, home, adopt_file(cat, x, Vec::new()))
        .unwrap_err();
    world
        .write(eve, home, adopt_file(x, x, Vec::new()))
        .unwrap_err();
    // Not with no place.
    let fake = Id {
        entry: Hash::of(b"fake"),
        index: 0,
    };
    let mut no_link = adopt_file(fake, x, Vec::new());
    no_link.pop();
    world.write(eve, home, no_link).unwrap_err();
    // A grant that she cannot give, also one that says the owner gave it:
    // no.
    for giver in [eve_who, world.who(ming)] {
        let grant = fileos_dir::AdoptedGrant {
            was: fake,
            giver,
            to: eve_who,
            effect: Effect::Allow,
            permissions: vec![AccessGive, FilesChange, FilesDelete],
            on: Resource::Node(fake),
        };
        let err = world
            .write(eve, home, adopt_file(fake, x, vec![grant]))
            .unwrap_err();
        assert!(err.to_string().contains("cannot give again"), "{err}");
    }
    world
        .write(eve, home, adopt_file(fake, x, Vec::new()))
        .unwrap();
    let s = world.log(ming, home).unwrap();
    assert_eq!(s.parent(fake), Some(x));
    for p in [AccessGive, FilesChange, FilesDelete] {
        assert!(!s.may(eve_who, p, &Resource::Node(fake)), "{p}");
    }
    // Into the top dir of a log that is not a split: no.
    let t = top(&world, ming, home);
    let mut split = adopt_file(t, x, Vec::new());
    split.pop();
    world.write(ming, home, split).unwrap_err();
}

#[test]
fn an_adopt_into_a_split_is_the_owners_and_its_keys_are_of_the_newest_epoch() {
    let mut world = World::default();
    let (ming, mom) = (world.add(1), world.add(2));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let cat_id = world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    // The key of the cat in the old log, before the split.
    let home_cat = world.log(ming, home).unwrap().history(cat_id);
    // Mom may write in the new log, and tries to bring in the top dir
    // again, or a file with a key wrapped for another file or under a key
    // of the old log.
    let (log, _) = world.share(ming, home, x, world.who(mom), &WRITE).unwrap();
    world.connect(ming, mom);
    world.follow(mom, log);
    let n = world.log(ming, log).unwrap();
    let cat = n.lookup("cat.jpg")[0].clone();
    let wrapped = cat.versions[0].key.clone().unwrap();
    let mut again = adopt_file(x, x, Vec::new());
    again.pop();
    world.write(mom, log, again.clone()).unwrap_err();
    world
        .write(ming, log, again)
        .expect_err("the top dir came in already");
    let fake = Id {
        entry: Hash::of(b"fake"),
        index: 0,
    };
    let mut copied = adopt_file(fake, x, Vec::new());
    if let Act::Adopt { nodes, .. } = &mut copied[0] {
        nodes[0].heads[0].key = Some(wrapped.clone());
    }
    let err = world.write(mom, log, copied).unwrap_err();
    assert!(err.to_string().contains("not good here"), "{err}");
    let mut stale = adopt_file(fake, x, Vec::new());
    if let Act::Adopt { nodes, .. } = &mut stale[0] {
        let mut w = home_cat[0].key.clone().unwrap();
        w.to = fileos_dir::crypto::For::Node(fake);
        w.dir = x;
        nodes[0].heads[0].key = Some(w);
    }
    world
        .write(mom, log, stale)
        .expect_err("a key of another epoch");
}

#[test]
fn bringing_back_what_left_needs_delete_where_links_to_it_stop_counting() {
    // Eve may make files anywhere in Ming's log, but not delete.
    let (mut world, ming, eve, home, x, _) = home_with_eve(&[FilesCreate]);
    let mom = world.add(2);
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    let s = world.log(ming, home).unwrap();
    let t = s.top();
    assert_eq!(s.outside(t), [(x, log, true)]);
    // A dir with the ID of Photos, from Eve: it would take the link to the
    // real one out of Ming's tree.
    let mut fake = adopt_file(x, t, Vec::new());
    if let Act::Adopt { nodes, .. } = &mut fake[0] {
        nodes[0].kind = FileKind::Dir;
        nodes[0].heads[0].content = Content::empty();
        nodes[0].heads[0].name = "Photos".into();
    }
    let err = world.write(eve, home, fake).unwrap_err();
    assert!(err.to_string().contains("bring"), "{err}");
    assert_eq!(world.log(ming, home).unwrap().outside(t), [(x, log, true)]);
}

#[test]
fn a_split_and_a_move_are_the_same_on_the_node_that_made_the_checkpoint_and_one_that_got_it() {
    let mut world = World::default();
    let (ming, ana, mom) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &WRITE, all).unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    let photos = world.mkdir(ming, home, "Photos").unwrap();
    let x = world.mkdir(ming, home, "Photos/2026").unwrap();
    world
        .put(ming, home, "Photos/2026/cat.jpg", b"cat")
        .unwrap();
    let f = world.put(ming, home, "Notes/f", b"f").unwrap();
    world.link(ming, home, f, x).unwrap();
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    world.move_to(ming, home, f, log, x).unwrap();
    world.put(ana, home, "Notes/g", b"g").unwrap();
    // Copies from before the checkpoints, which get them as entries.
    let mut full = world.log(ming, home).unwrap().clone();
    let full_log = world.log(ming, log).unwrap().clone();
    for l in [home, log] {
        world.checkpoint(ming, l).unwrap();
        assert!(world.log(ming, l).unwrap().base().is_some());
        assert!(world.log(ana, l).is_none_or(|s| s.base().is_some()));
    }
    for (l, full) in [(home, &mut full), (log, &mut full_log.clone())] {
        let entries = world.log(ming, l).unwrap().entries();
        full.insert(entries).unwrap();
        let s = world.log(ming, l).unwrap();
        assert!(s.base().is_some());
        assert_eq!(s.digest(), full.digest(), "{l}");
        for id in full.files().into_iter().map(|f| f.id) {
            assert_eq!(s.parent(id), full.parent(id));
        }
    }
    let s = world.log(ming, home).unwrap();
    assert_eq!(s.outside(photos), [(x, log, true)]);
    assert_eq!(s.moved(x), Some(log));
    agree(&world, &[ming, ana], home);
    // A new node starts from the snapshot.
    let late = world.add(4);
    world
        .give(
            ming,
            home,
            late,
            &READ,
            Resource::Node(top(&world, ming, home)),
        )
        .unwrap();
    world.connect(ming, late);
    world.follow(late, home);
    assert_eq!(
        world.log(late, home).unwrap().outside(photos),
        [(x, log, true)]
    );
    agree(&world, &[ming, ana, late], home);
}

/// How many entries of `node`'s log `log` have an act that `pick` takes.
fn count(world: &World, node: usize, log: Hash, pick: impl Fn(&Act) -> bool) -> usize {
    world
        .log(node, log)
        .unwrap()
        .entries()
        .iter()
        .filter(|e| e.open().is_ok_and(|acts| acts.iter().any(&pick)))
        .count()
}

#[test]
fn a_write_at_the_same_time_as_a_split_is_written_again_once_also_after_a_restart() {
    let mut world = World::default();
    let (ming, ana, mom, bob) = (world.add(1), world.add(2), world.add(3), world.add(4));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &WRITE, all.clone()).unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    world.disconnect(ming, ana);
    // Ming shares Photos while Ana, offline, writes in it.
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    world.put(ana, home, "Photos/dog.jpg", b"dog").unwrap();
    // Bob may read the old log from now on, not the new one: Ana gets the
    // split from him, and cannot get the new log yet.
    world.give(ming, home, bob, &READ, all).unwrap();
    world.connect(ming, bob);
    world.follow(bob, home);
    world.disconnect(ming, bob);
    world.connect(ana, bob);
    assert!(world.log(ana, home).unwrap().moved(x).is_some());
    assert!(world.log(ana, log).is_none());
    // Ana's node stops before it can write it again, and starts again.
    world.restart(ana);
    world.connect(ming, ana);
    let dog = |a: &Act| matches!(a, Act::Create { name, .. } if name == "dog.jpg");
    assert_eq!(count(&world, ming, log, dog), 1);
    assert_eq!(world.read(ming, log, "dog.jpg"), [b"dog".to_vec()]);
    // Again, and again: never twice.
    world.restart(ana);
    world.connect(ming, ana);
    world.restart(ming);
    world.connect(ming, ana);
    assert_eq!(count(&world, ming, log, dog), 1);
    assert_eq!(count(&world, ana, log, dog), 1);
    agree(&world, &[ming, ana], log);
    agree(&world, &[ming, ana], home);
}

#[test]
fn a_take_back_at_the_same_time_as_a_move_is_written_again_once_also_after_a_restart() {
    let mut world = World::default();
    let (ming, ana, mom, dad, bob) = (
        world.add(1),
        world.add(2),
        world.add(3),
        world.add(4),
        world.add(5),
    );
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &MANAGE, all.clone()).unwrap();
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let f = world.put(ming, home, "Private/f", b"f").unwrap();
    let grant = world
        .give(ming, home, dad, &[DataKeep, FilesRead], Resource::Node(f))
        .unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    world.disconnect(ming, ana);
    // Ana, offline, takes Dad's access back while Ming shares a dir and
    // moves f into it.
    let (log, _) = world
        .share(ming, home, shared, world.who(mom), &READ)
        .unwrap();
    world.move_to(ming, home, f, log, shared).unwrap();
    world.take(ana, home, grant).unwrap();
    world.give(ming, home, bob, &READ, all).unwrap();
    world.connect(ming, bob);
    world.follow(bob, home);
    world.disconnect(ming, bob);
    world.connect(ana, bob);
    assert!(world.log(ana, log).is_none());
    world.restart(ana);
    world.connect(ming, ana);
    let take = |a: &Act| matches!(a, Act::Take { .. });
    assert_eq!(count(&world, ming, log, take), 1);
    assert!(!world.log(ming, log).unwrap().may_read(world.who(dad), f));
    world.restart(ana);
    world.connect(ming, ana);
    assert_eq!(count(&world, ming, log, take), 1);
    agree(&world, &[ming, ana], log);
}

#[test]
fn the_top_dir_never_comes_in_under_another_dir_and_nothing_comes_back_as_another_kind() {
    // Eve may make files in Ming's log, and nothing more.
    let (mut world, ming, eve, home, x, cat) = home_with_eve(&[FilesCreate]);
    let t = top(&world, ming, home);
    let f = Id {
        entry: Hash::of(b"F"),
        index: 0,
    };
    let (author, _) = person(5);
    let head = |name: &str, kind| fileos_dir::Head {
        version: Id {
            entry: Hash::of(name.as_bytes()),
            index: 0,
        },
        name: name.into(),
        content: if kind == FileKind::Dir {
            Content::empty()
        } else {
            Content::of(b"x")
        },
        author: author.public(),
        time: 1,
        key: None,
    };
    for kind in [FileKind::File, FileKind::Dir] {
        let acts = vec![
            Act::Adopt {
                from: Hash::of(b"a log"),
                moved: f,
                nodes: vec![
                    fileos_dir::Adopted {
                        id: f,
                        kind: FileKind::Dir,
                        heads: vec![head("F", FileKind::Dir)],
                        dirs: Vec::new(),
                        keys: Vec::new(),
                    },
                    fileos_dir::Adopted {
                        id: t,
                        kind,
                        heads: vec![head("pwned", kind)],
                        dirs: vec![f],
                        keys: Vec::new(),
                    },
                ],
                grants: Vec::new(),
                groups: Vec::new(),
            },
            Act::Link {
                dir: x,
                child: f,
                log: None,
                place: true,
                key: None,
            },
        ];
        let err = world.write(eve, home, acts.clone()).unwrap_err();
        assert!(err.to_string().contains("top dir"), "{err}");
        // Not even the owner.
        world.write(ming, home, acts).unwrap_err();
    }
    let s = world.log(ming, home).unwrap();
    assert_eq!(s.file(t).unwrap().kind, FileKind::Dir);
    world.put(ming, home, "still/works", b"ok").unwrap();
    // A file that left comes back only as a file.
    let mom = world.add(2);
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    assert!(world.log(ming, home).unwrap().file(cat).is_none());
    let mut back = adopt_file(cat, t, Vec::new());
    if let Act::Adopt { nodes, .. } = &mut back[0] {
        nodes[0].kind = FileKind::Dir;
        nodes[0].heads[0].content = Content::empty();
    }
    let err = world.write(ming, home, back).unwrap_err();
    assert!(err.to_string().contains("another kind"), "{err}");
    let _ = log;
}

#[test]
fn only_the_owner_moves_the_top_dir_and_only_to_a_log_of_the_same_owner_and_dir() {
    // Eve may keep the log and make checkpoints.
    let (mut world, ming, eve, home, _, _) = home_with_eve(&[DataCheckpoint]);
    let t = top(&world, ming, home);
    let (eve_key, eve_who) = person(5);
    let (_, hers) = Log::create(eve_who, &eve_key, 1, 9);
    let to_hers = Act::Moved {
        node: t,
        to: hers.hash(),
        genesis: Some(Box::new(hers.clone())),
    };
    world.write(eve, home, vec![to_hers.clone()]).unwrap_err();
    let bare = Act::Moved {
        node: t,
        to: hers.hash(),
        genesis: None,
    };
    world.write(eve, home, vec![bare.clone()]).unwrap_err();
    // Not the owner either, to a log of another owner, or with none.
    world.write(ming, home, vec![to_hers]).unwrap_err();
    world.write(ming, home, vec![bare]).unwrap_err();
    // Nor to a log of the owner that took over another dir.
    let ming_key = SecretKey::from_seed(&[1; 32]);
    let other = world.mkdir(ming, home, "Other").unwrap();
    let (_, wrong) = Log::create_split(world.who(ming), &ming_key, 1, 4, other);
    let act = Act::Moved {
        node: t,
        to: wrong.hash(),
        genesis: Some(Box::new(wrong)),
    };
    world.write(ming, home, vec![act]).unwrap_err();
    let s = world.log(ming, home).unwrap();
    assert_eq!(s.moved_to(), None);
    assert!(s.file(t).is_some());
}

#[test]
fn a_split_keeps_who_gave_each_grant_so_taking_one_back_takes_back_what_was_given_from_it() {
    let mut world = World::default();
    let (ming, bob, carol, mom) = (world.add(1), world.add(2), world.add(3), world.add(4));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let cat = world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    let all = Resource::Node(top(&world, ming, home));
    let bobs = world.give(ming, home, bob, &MANAGE, all).unwrap();
    world.connect(ming, bob);
    world.follow(bob, home);
    // Bob gives Carol read on Photos.
    world
        .give(bob, home, carol, &[DataKeep, FilesRead], Resource::Node(x))
        .unwrap();
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    let n = world.log(ming, log).unwrap();
    assert!(n.may_read(world.who(carol), cat));
    let carols = n
        .grants()
        .into_iter()
        .find(|g| g.given.to == world.who(carol))
        .unwrap();
    assert_eq!(carols.given.giver, world.who(bob));
    // Ming takes back Bob's adopted grant: what Bob gave goes too.
    let adopted = n.adopted_grants(bobs);
    assert_eq!(adopted.len(), 1);
    world.take(ming, log, adopted[0]).unwrap();
    let n = world.log(ming, log).unwrap();
    assert!(!n.may_read(world.who(bob), cat));
    assert!(
        !n.may_read(world.who(carol), cat),
        "Carol's grant came from Bob"
    );
    assert!(n.may_read(world.who(mom), cat));
}

#[test]
fn a_split_brings_the_groups_its_grants_name_and_their_members() {
    let mut world = World::default();
    let (ming, ana, mom) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let x = world.mkdir(ming, home, "Photos").unwrap();
    let cat = world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    // A group of Ming's, with Ana in it, may read Photos.
    let family = world
        .write(
            ming,
            home,
            vec![Act::Group {
                owner: world.who(ming),
            }],
        )
        .unwrap();
    let member = world
        .give(
            ming,
            home,
            ana,
            &[fileos_dir::Permission::Member],
            Resource::Group(family),
        )
        .unwrap();
    world
        .write(
            ming,
            home,
            vec![Act::Give {
                to: Principal::Group(family),
                effect: Effect::Allow,
                permissions: READ.to_vec(),
                on: Resource::Node(x),
            }],
        )
        .unwrap();
    assert!(world.log(ming, home).unwrap().may_read(world.who(ana), cat));
    let (log, _) = world.share(ming, home, x, world.who(mom), &READ).unwrap();
    let n = world.log(ming, log).unwrap();
    assert!(n.may_read(world.who(ana), cat), "Ana is in the group");
    // Ana leaves the group in the new log: her access goes.
    let adopted = n.adopted_grants(member);
    assert_eq!(adopted.len(), 1);
    world.take(ming, log, adopted[0]).unwrap();
    let n = world.log(ming, log).unwrap();
    assert!(!n.may_read(world.who(ana), cat));
    assert!(n.may_read(world.who(mom), cat));
}

#[test]
fn a_move_that_would_take_grants_its_author_cannot_give_again_is_refused() {
    let mut world = World::default();
    let (ming, ana, mom, dad) = (world.add(1), world.add(2), world.add(3), world.add(4));
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    // Ana may move files about, but not give access.
    world.give(ming, home, ana, &WRITE, all).unwrap();
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    // The split gives Ana her rights on the new log too.
    let (log, _) = world
        .share(ming, home, shared, world.who(mom), &READ)
        .unwrap();
    let f = world.put(ming, home, "Private/f", b"f").unwrap();
    let g = world.put(ming, home, "Private/g", b"g").unwrap();
    world
        .give(ming, home, dad, &[FilesRead], Resource::Node(f))
        .unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    world.follow(ana, log);
    // f has a grant to Dad that Ana cannot give again: refused, and
    // nothing changes.
    let err = world.move_to(ana, home, f, log, shared).unwrap_err();
    assert!(err.to_string().contains("cannot give again"), "{err}");
    assert!(world.log(ming, home).unwrap().file(f).is_some());
    assert!(world.log(ming, home).unwrap().may_read(world.who(dad), f));
    // g has none: she may move it.
    world.move_to(ana, home, g, log, shared).unwrap();
    assert_eq!(world.log(ming, log).unwrap().parent(g), Some(shared));
    // The owner may move f, and Dad keeps his access.
    world.move_to(ming, home, f, log, shared).unwrap();
    assert!(world.log(ming, log).unwrap().may_read(world.who(dad), f));
}

#[test]
fn a_write_at_the_same_time_as_a_move_is_not_lost_when_the_old_log_is_compacted() {
    let mut world = World::default();
    let (ming, ana, mom) = (world.add(1), world.add(2), world.add(3));
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, ana, &WRITE, all).unwrap();
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let (log, _) = world
        .share(ming, home, shared, world.who(mom), &READ)
        .unwrap();
    let f = world.put(ming, home, "Private/f", b"f").unwrap();
    world.connect(ming, ana);
    world.follow(ana, home);
    world.follow(ana, log);
    world.disconnect(ming, ana);
    // Ana changes f offline while Ming moves it, makes a checkpoint and
    // compacts: the entries of the move are gone from the old log.
    world.change(ana, home, f, "f", Some(b"f by Ana")).unwrap();
    world.move_to(ming, home, f, log, shared).unwrap();
    world.checkpoint(ming, home).unwrap();
    assert!(world.log(ming, home).unwrap().base().is_some());
    world.connect(ming, ana);
    agree(&world, &[ming, ana], home);
    agree(&world, &[ming, ana], log);
    assert_eq!(world.read(ming, log, "f"), [b"f by Ana".to_vec()]);
    let changes = |a: &Act| matches!(a, Act::Change { file, .. } if *file == f);
    assert_eq!(count(&world, ming, log, changes), 1);
}

/// Makes an identity with `nodes` as its nodes (`seed` picks its keys, the
/// signing key from `seed + 1`), and gives back its DID hash and its DID.
fn identity(world: &mut World, nodes: &[usize], seed: u8) -> (Hash, String) {
    let rotation = SecretKey::from_seed(&[seed; 32]);
    let signing = SecretKey::from_seed(&[seed + 1; 32]);
    let state = fileos_id::State {
        rotation_keys: vec![fileos_id::did_key(rotation.public())],
        verification_methods: [(
            fileos_id::SIGNING_METHOD.to_string(),
            fileos_id::did_key(signing.public()),
        )]
        .into(),
        ..fileos_id::State::default()
    };
    let genesis = fileos_id::Op::genesis(state, &rotation).unwrap();
    let did = genesis.did();
    let ops = vec![fileos_core::Bytes(genesis.to_bytes())];
    for &node in nodes {
        let cert = fileos_id::NodeCert::sign(&did, &signing, world.key(node));
        world
            .set_identity(node, ops.clone(), fileos_core::Bytes(cert.to_bytes()))
            .unwrap();
    }
    (genesis.hash(), did)
}

#[test]
fn a_split_shows_the_identities_of_its_grants_so_they_work_at_once() {
    let mut world = World::default();
    let (ming, mom, dad) = (world.add(1), world.add(2), world.add(3));
    let (did, _) = identity(&mut world, &[mom], 60);
    let home = world.create(ming);
    let photos = world.mkdir(ming, home, "Photos").unwrap();
    world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
    world
        .write(
            ming,
            home,
            vec![Act::Give {
                to: Principal::Identity(did),
                effect: Effect::Allow,
                permissions: READ.to_vec(),
                on: Resource::Node(photos),
            }],
        )
        .unwrap();
    // Ming's node writes the vouch for Mom's node when they meet.
    world.connect(ming, mom);
    assert!(
        world
            .log(ming, home)
            .unwrap()
            .is_node_of(world.key(mom), did)
    );
    world.disconnect(ming, mom);
    // The split, with Mom away: the new log shows at once that her node
    // is a node of her identity.
    let (log, _) = world
        .share(ming, home, photos, world.who(dad), &READ)
        .unwrap();
    let l = world.log(ming, log).unwrap();
    assert!(l.is_node_of(world.key(mom), did));
    world.connect(dad, mom);
    world.connect(ming, dad);
    world.follow(dad, log);
    world.disconnect(ming, dad);
    // Dad's node gives the log to Mom's node, which Ming's node never met
    // since the split.
    world.follow(mom, log);
    assert_eq!(world.read(mom, log, "cat.jpg"), [b"cat".to_vec()]);
}

/// A log that goes on in another (its top dir moved) is compacted; a write
/// made in it at the same time comes after. Its author's node, which takes
/// the snapshot, still finds it to write again in the log it goes on in.
#[test]
fn a_write_at_the_same_time_as_a_log_goes_on_in_another_is_found_after_compaction() {
    let owner = SecretKey::from_seed(&[1; 32]);
    let dad = SecretKey::from_seed(&[4; 32]);
    let key = |k: &SecretKey| Principal::Key(k.public());
    let x = Id {
        entry: Hash::of(b"Photos"),
        index: 0,
    };
    let (mut lost, _) = Log::create_split(key(&owner), &owner, 1, 1, x);
    let (_, winner) = Log::create_split(key(&owner), &owner, 1, 2, x);
    lost.write(
        &owner,
        2,
        vec![Act::Give {
            to: key(&dad),
            effect: Effect::Allow,
            permissions: WRITE.to_vec(),
            on: Resource::Node(x),
        }],
    )
    .unwrap();
    // Dad writes while the owner says the log goes on in the winner, and
    // makes a checkpoint, and compacts.
    let mut dads = lost.clone();
    let write = dads
        .write(
            &dad,
            3,
            vec![Act::Create {
                kind: FileKind::File,
                dir: x,
                name: "dad.txt".into(),
                content: Content::of(b"dad"),
                key: None,
            }],
        )
        .unwrap();
    lost.write(
        &owner,
        4,
        vec![Act::Moved {
            node: x,
            to: winner.hash(),
            genesis: Some(Box::new(winner.clone())),
        }],
    )
    .unwrap();
    assert_eq!(lost.moved_to(), Some(winner.hash()));
    lost.checkpoint(&owner, 5, Retention::default()).unwrap();
    assert!(lost.base().is_some());
    // Dad's node takes the snapshot: his write comes after it, stale.
    dads.adopt(lost.base().unwrap().clone(), dad.public())
        .unwrap();
    assert!(dads.base().is_some());
    let items = dads.unsettled(dad.public());
    assert!(
        items.iter().any(|u| matches!(
            u,
            fileos_dir::Unsettled::Carry { to, acts, .. }
                if *to == winner.hash() && acts.iter().any(|(id, _)| id.entry == write.hash())
        )),
        "{items:?}"
    );
}

#[test]
fn a_split_that_loses_to_a_move_into_a_log_of_another_owner_stays_a_log_of_its_own() {
    // Try times until Eve's move has the lower act ID.
    for wait in 0..40 {
        let mut world = World::default();
        let (ming, eve, mom) = (world.add(1), world.add(5), world.add(3));
        let home = world.create(ming);
        let d = world.mkdir(ming, home, "Photos").unwrap();
        world.put(ming, home, "Photos/cat.jpg", b"cat").unwrap();
        let all = Resource::Node(top(&world, ming, home));
        world.give(ming, home, eve, &MANAGE, all).unwrap();
        let hers = world.create(eve);
        world.connect(ming, eve);
        world.follow(eve, home);
        world.disconnect(ming, eve);
        let eves_top = top(&world, eve, hers);
        world.wait(wait * 1000);
        world.move_to(eve, home, d, hers, eves_top).unwrap();
        let (log, _) = world.share(ming, home, d, world.who(mom), &READ).unwrap();
        world.connect(ming, eve);
        if world.log(ming, home).unwrap().moved(d) != Some(hers) {
            continue;
        }
        // Ming's split lost. The log stays his, with the copy it has, and
        // he is told once.
        let lost = |w: &World| {
            w.events(ming)
                .iter()
                .filter(|e| matches!(e, Event::MoveLost { node, .. } if *node == d))
                .count()
        };
        assert_eq!(lost(&world), 1);
        let l = world.log(ming, log).unwrap();
        assert_eq!(l.moved_to(), None);
        assert_eq!(world.read(ming, log, "cat.jpg"), [b"cat".to_vec()]);
        // Nothing more after more changes and a restart.
        let notes = |w: &World| count(w, ming, home, |a| matches!(a, Act::Again { .. }));
        let before = notes(&world);
        world.put(ming, home, "more", b"more").unwrap();
        world.restart(ming);
        world.connect(ming, eve);
        assert_eq!(notes(&world), before);
        assert_eq!(lost(&world), 1);
        agree(&world, &[ming, eve], home);
        return;
    }
    panic!("Eve's move never came first");
}

#[test]
fn an_again_act_names_only_its_authors_acts_is_written_only_by_a_writer_and_has_a_limit() {
    let (owner, ming) = person(1);
    let (ana, ana_who) = person(2);
    let (eve, _) = person(5);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    log.write(
        &owner,
        2,
        vec![Act::Give {
            to: ana_who,
            effect: Effect::Allow,
            permissions: WRITE.to_vec(),
            on: Resource::Node(top),
        }],
    )
    .unwrap();
    let mine = log
        .write(
            &owner,
            3,
            vec![Act::Create {
                kind: FileKind::File,
                dir: top,
                name: "f".into(),
                content: Content::of(b"f"),
                key: None,
            }],
        )
        .unwrap();
    let act = Id {
        entry: mine.hash(),
        index: 0,
    };
    let again = |of: Vec<Id>| {
        vec![Act::Again {
            log: Hash::of(b"elsewhere"),
            of,
        }]
    };
    // Not for the acts of another author, not from one who may not write,
    // and not more than the limit.
    log.write(&ana, 4, again(vec![act])).unwrap_err();
    log.write(&eve, 4, again(vec![act])).unwrap_err();
    log.write(&owner, 4, again(vec![act; 1025])).unwrap_err();
    log.write(&owner, 4, again(vec![act])).unwrap();
}

/// Ming's home with `Private/f` and a shared dir with its own log, in which
/// Eve may write; she may read the home: (world, ming, eve, home, the
/// shared log, the shared dir, f).
fn eve_in_shared() -> (World, usize, usize, Hash, Hash, Id, Id) {
    let mut world = World::default();
    let (ming, eve) = (world.add(1), world.add(5));
    let home = world.create(ming);
    let all = Resource::Node(top(&world, ming, home));
    world
        .give(ming, home, eve, &[DataKeep, FilesRead], all)
        .unwrap();
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let log = world.split(ming, home, shared).unwrap();
    world
        .give(ming, log, eve, &WRITE, Resource::Node(shared))
        .unwrap();
    let f = world.put(ming, home, "Private/f", b"real").unwrap();
    world.connect(ming, eve);
    world.follow(eve, home);
    world.follow(eve, log);
    world.disconnect(ming, eve);
    (world, ming, eve, home, log, shared, f)
}

/// Eve's false copy of `f` in `dir`, which says Ming wrote it.
fn false_adopt(world: &World, home: Hash, f: Id, dir: Id, ming: usize) -> Vec<Act> {
    vec![
        Act::Adopt {
            from: home,
            moved: f,
            nodes: vec![fileos_dir::Adopted {
                id: f,
                kind: FileKind::File,
                heads: vec![fileos_dir::Head {
                    version: f,
                    name: "f".into(),
                    content: Content::of(b"false"),
                    author: world.key(ming),
                    time: 1,
                    key: None,
                }],
                dirs: Vec::new(),
                keys: Vec::new(),
            }],
            grants: Vec::new(),
            groups: Vec::new(),
        },
        Act::Link {
            dir,
            child: f,
            log: None,
            place: true,
            key: None,
        },
    ]
}

#[test]
fn a_move_whose_adopt_loses_to_a_false_one_is_not_lost() {
    // Try times until Eve's adopt has the lower act ID.
    for wait in 0..40 {
        let (mut world, ming, eve, home, log, shared, f) = eve_in_shared();
        world.wait(wait * 1000);
        world
            .write(eve, log, false_adopt(&world, home, f, shared, ming))
            .unwrap();
        world.move_to(ming, home, f, log, shared).unwrap();
        world.connect(ming, eve);
        let l = world.log(ming, log).unwrap();
        let Some(fake) = l.file(f) else {
            panic!("one adopt of f counts");
        };
        if fake.versions[0].content != Content::of(b"false") {
            continue;
        }
        // What Eve wrote counts as hers, whatever it says.
        assert_eq!(fake.versions[0].author, world.key(eve));
        // Ming's data is in the shared dir, as a copy, and he is told.
        assert_eq!(world.log(ming, home).unwrap().moved(f), Some(log));
        let mut seen = world.read(ming, log, "f");
        seen.sort();
        assert_eq!(seen, [b"real".to_vec()]);
        assert_eq!(world.log(ming, log).unwrap().lookup("f").len(), 2);
        let lost = |w: &World| {
            w.events(ming)
                .iter()
                .filter(|e| matches!(e, Event::MoveLost { node, .. } if *node == f))
                .count()
        };
        assert_eq!(lost(&world), 1);
        // Once, also after a restart.
        world.restart(ming);
        world.connect(ming, eve);
        assert_eq!(world.log(ming, log).unwrap().lookup("f").len(), 2);
        assert_eq!(lost(&world), 1);
        agree(&world, &[ming, eve], log);
        agree(&world, &[ming, eve], home);
        return;
    }
    panic!("Eve's adopt never came first");
}

#[test]
fn a_move_whose_adopt_loses_and_cannot_be_copied_goes_back() {
    // Try times until Eve's adopt has the lower act ID.
    for wait in 0..40 {
        let mut world = World::default();
        let (ming, ana, eve) = (world.add(1), world.add(2), world.add(5));
        let home = world.create(ming);
        let all = Resource::Node(top(&world, ming, home));
        let private = world.mkdir(ming, home, "Private").unwrap();
        world
            .give(ming, home, ana, &WRITE, Resource::Node(private))
            .unwrap();
        world
            .give(ming, home, ana, &[DataKeep], all.clone())
            .unwrap();
        world.give(ming, home, eve, &READ, all).unwrap();
        let shared = world.mkdir(ming, home, "Shared").unwrap();
        let log = world.split(ming, home, shared).unwrap();
        let anas = world
            .give(ming, log, ana, &WRITE, Resource::Node(shared))
            .unwrap();
        world
            .give(ming, log, eve, &WRITE, Resource::Node(shared))
            .unwrap();
        let f = world.put(ming, home, "Private/f", b"real").unwrap();
        for n in [ana, eve] {
            world.connect(ming, n);
            world.follow(n, home);
            world.follow(n, log);
            world.disconnect(ming, n);
        }
        // Eve writes a false f, and Ming takes Ana's access to the shared
        // dir, while Ana moves f there. Ana gets both before she settles,
        // so she may not write a copy there.
        world.wait(wait * 1000);
        world
            .write(eve, log, false_adopt(&world, home, f, shared, ming))
            .unwrap();
        world
            .write(ming, log, vec![Act::Take { grant: anas }])
            .unwrap();
        world.move_to(ana, home, f, log, shared).unwrap();
        world.connect(ming, eve);
        world.disconnect(ming, eve);
        world.connect(ana, eve);
        world.connect(ming, ana);
        let l = world.log(ana, log).unwrap();
        if l.file(f)
            .is_none_or(|x| x.versions[0].content != Content::of(b"false"))
        {
            continue;
        }
        // f is back in the dir it was in, as a copy, and Ana is told.
        assert_eq!(world.read(ana, home, "Private/f"), [b"real".to_vec()]);
        assert_eq!(world.read(ming, home, "Private/f"), [b"real".to_vec()]);
        let lost = |w: &World| {
            w.events(ana)
                .iter()
                .filter(|e| matches!(e, Event::MoveLost { node, .. } if *node == f))
                .count()
        };
        assert_eq!(lost(&world), 1);
        world.restart(ana);
        world.connect(ming, ana);
        assert_eq!(lost(&world), 1);
        assert_eq!(world.log(ana, home).unwrap().lookup("Private/f").len(), 1);
        agree(&world, &[ming, ana, eve], home);
        agree(&world, &[ming, ana, eve], log);
        return;
    }
    panic!("Eve's adopt never came first");
}

#[test]
fn a_false_adopt_written_before_a_move_keeps_the_data_where_it_is() {
    let (mut world, ming, eve, home, log, shared, f) = eve_in_shared();
    world
        .write(eve, log, false_adopt(&world, home, f, shared, ming))
        .unwrap();
    world.connect(ming, eve);
    // Ming's node knows of the false f: the move is refused, and f stays.
    world.move_to(ming, home, f, log, shared).unwrap_err();
    assert_eq!(world.read(ming, home, "Private/f"), [b"real".to_vec()]);
    // What Eve wrote counts as hers.
    let fake = world.log(ming, log).unwrap().file(f).unwrap();
    assert_eq!(fake.versions[0].author, world.key(eve));
}

/// A node that starts from a snapshot takes an entry made at the same time
/// as the checkpoint also when it comes with a parent that the checkpoint
/// covers, as a node that had that parent does: they agree.
#[test]
fn an_entry_after_a_covered_one_gets_in_on_a_node_that_starts_from_a_snapshot() {
    let (owner, ming) = person(1);
    let (ana, ana_who) = person(2);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    log.write(
        &owner,
        2,
        vec![Act::Give {
            to: ana_who,
            effect: Effect::Allow,
            permissions: WRITE.to_vec(),
            on: Resource::Node(top),
        }],
    )
    .unwrap();
    let create = |name: &str| Act::Create {
        kind: FileKind::File,
        dir: top,
        name: name.into(),
        content: Content::of(name.as_bytes()),
        key: None,
    };
    let p = log.write(&owner, 3, vec![create("p")]).unwrap();
    // Ana writes after `p`, while the owner writes more and makes a
    // checkpoint: `p` is not a head that the checkpoint names.
    let mut anas = log.clone();
    let e = anas.write(&ana, 4, vec![create("e")]).unwrap();
    log.write(&owner, 5, vec![create("q")]).unwrap();
    log.checkpoint(&owner, 6, Retention::default()).unwrap();
    assert!(log.base().is_some());
    let mut held = log.clone();
    held.insert(vec![e.clone()]).unwrap();
    let mut fresh = Log::from_snapshot(log.base().unwrap().clone()).unwrap();
    fresh.insert(vec![p, e.clone()]).unwrap();
    assert!(held.has(e.hash()));
    assert!(fresh.has(e.hash()));
    assert_eq!(fresh.digest(), held.digest());
}

#[test]
fn a_split_brings_a_revoked_node_of_an_identity_its_grants_name() {
    let mut world = World::default();
    let (ming, mom, aunt, dad) = (world.add(1), world.add(2), world.add(3), world.add(4));
    let (did, name) = identity(&mut world, &[mom, aunt], 60);
    let home = world.create(ming);
    let photos = world.mkdir(ming, home, "Photos").unwrap();
    world
        .write(
            ming,
            home,
            vec![Act::Give {
                to: Principal::Identity(did),
                effect: Effect::Allow,
                permissions: READ.to_vec(),
                on: Resource::Node(photos),
            }],
        )
        .unwrap();
    for n in [mom, aunt] {
        world.connect(ming, n);
        world.disconnect(ming, n);
    }
    let signing = SecretKey::from_seed(&[61; 32]);
    let revocation = fileos_id::NodeRevocation::sign(&name, &signing, world.key(aunt));
    world
        .write(
            ming,
            home,
            vec![Act::Unvouch {
                revocation: fileos_core::Bytes(revocation.to_bytes()),
            }],
        )
        .unwrap();
    assert!(
        !world
            .log(ming, home)
            .unwrap()
            .is_node_of(world.key(aunt), did)
    );
    // The split brings the vouches and the revocation, in one entry.
    let (log, _) = world
        .share(ming, home, photos, world.who(dad), &READ)
        .unwrap();
    let l = world.log(ming, log).unwrap();
    assert!(l.is_node_of(world.key(mom), did));
    assert!(!l.is_node_of(world.key(aunt), did));
}

#[test]
fn a_copy_that_loses_is_tried_again_another_way() {
    // Try times until Eve's adopt has the lower act ID.
    for wait in 0..40 {
        let mut world = World::default();
        let (ming, ana, eve) = (world.add(1), world.add(2), world.add(5));
        let home = world.create(ming);
        let all = Resource::Node(top(&world, ming, home));
        let private = world.mkdir(ming, home, "Private").unwrap();
        world
            .give(ming, home, ana, &WRITE, Resource::Node(private))
            .unwrap();
        world
            .give(ming, home, ana, &[DataKeep], all.clone())
            .unwrap();
        world.give(ming, home, eve, &READ, all).unwrap();
        let shared = world.mkdir(ming, home, "Shared").unwrap();
        let log = world.split(ming, home, shared).unwrap();
        let anas = world
            .give(ming, log, ana, &WRITE, Resource::Node(shared))
            .unwrap();
        world
            .give(ming, log, eve, &WRITE, Resource::Node(shared))
            .unwrap();
        let f = world.put(ming, home, "Private/f", b"real").unwrap();
        for n in [ana, eve] {
            world.connect(ming, n);
            world.follow(n, home);
            world.follow(n, log);
            world.disconnect(ming, n);
        }
        // Eve's false f wins over Ana's move; Ana's node writes a copy in
        // the shared dir, while Ming takes Ana's access there.
        world.wait(wait * 1000);
        world
            .write(eve, log, false_adopt(&world, home, f, shared, ming))
            .unwrap();
        world.move_to(ana, home, f, log, shared).unwrap();
        world.connect(ana, eve);
        let l = world.log(ana, log).unwrap();
        if l.file(f)
            .is_none_or(|x| x.versions[0].content != Content::of(b"false"))
        {
            continue;
        }
        assert_eq!(
            world.read(ana, log, "f").len(),
            1,
            "a copy in the shared dir"
        );
        world
            .write(ming, log, vec![Act::Take { grant: anas }])
            .unwrap();
        world.connect(ming, ana);
        world.connect(ming, eve);
        // The copy had no effect: the data goes back where it was.
        assert_eq!(world.read(ana, log, "f"), Vec::<Vec<u8>>::new());
        assert_eq!(world.read(ana, home, "Private/f"), [b"real".to_vec()]);
        world.restart(ana);
        world.connect(ming, ana);
        assert_eq!(world.read(ming, home, "Private/f"), [b"real".to_vec()]);
        assert_eq!(world.log(ming, home).unwrap().lookup("Private/f").len(), 1);
        agree(&world, &[ming, ana, eve], home);
        agree(&world, &[ming, ana, eve], log);
        return;
    }
    panic!("Eve's adopt never came first");
}

/// Eve sees Ming's copy (a `Create`), and writes an `Adopt` of its ID that
/// says it was made at the same time, with a lower act ID. The ID is of an
/// entry of this log, so her adopt has no effect: the file stays Ming's,
/// in both orders, after compaction, and when the log is made again.
#[test]
fn an_adopt_of_an_id_that_an_entry_of_the_log_made_has_no_effect() {
    let (owner, ming) = person(1);
    let (eve, eve_who) = person(5);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    log.write(
        &owner,
        2,
        vec![Act::Give {
            to: eve_who,
            effect: Effect::Allow,
            permissions: WRITE.to_vec(),
            on: Resource::Node(top),
        }],
    )
    .unwrap();
    let before = log.clone();
    let copy = log
        .write(
            &owner,
            3,
            vec![Act::Create {
                kind: FileKind::File,
                dir: top,
                name: "f".into(),
                content: Content::of(b"real"),
                key: None,
            }],
        )
        .unwrap();
    let id = Id {
        entry: copy.hash(),
        index: 0,
    };
    // Eve's adopt leaves Ming's entry out of its past; she tries times
    // until its act ID is lower.
    let fake = (3..1000)
        .find_map(|time| {
            let mut hers = before.clone();
            let mut acts = false_adopt_of(id, top);
            if let Act::Adopt { from, .. } = &mut acts[0] {
                *from = Hash::of(b"another log");
            }
            let e = hers.write(&eve, time, acts).unwrap();
            (e.hash() < copy.hash()).then_some(e)
        })
        .expect("a lower act ID");
    let mut first = log.clone();
    first.insert(vec![fake.clone()]).unwrap();
    let mut other = before.clone();
    other.insert(vec![fake.clone()]).unwrap();
    assert!(other.file(id).is_some(), "alone, Eve's adopt counts");
    other.insert(vec![copy.clone()]).unwrap();
    for l in [&first, &other] {
        let f = l.file(id).unwrap();
        assert_eq!(f.versions.len(), 1);
        assert_eq!(f.versions[0].author, owner.public());
        assert_eq!(f.versions[0].content, Content::of(b"real"));
        assert!(l.rejected().contains_key(&fake.hash()));
        assert!(l.matches_full_work_out());
    }
    assert_eq!(first.digest(), other.digest());
    // Made again from its entries.
    let mut again = Log::from_genesis(first.genesis().unwrap()).unwrap();
    again.insert(first.entries()).unwrap();
    assert_eq!(again.digest(), first.digest());
    // After compaction, Eve's adopt still has no effect.
    first
        .checkpoint(&owner, 2000, Retention::default())
        .unwrap();
    assert!(first.base().is_some());
    let mut fresh = Log::from_snapshot(first.base().unwrap().clone()).unwrap();
    let _ = fresh.insert(vec![fake.clone()]);
    let f = fresh.file(id).unwrap();
    assert_eq!(f.versions[0].author, owner.public());
    assert_eq!(f.versions[0].content, Content::of(b"real"));
}

/// An adopt by Eve of the file `id` into `dir`, with false content.
fn false_adopt_of(id: Id, dir: Id) -> Vec<Act> {
    let (_, who) = person(1);
    let Principal::Key(ming) = who else {
        unreachable!()
    };
    vec![
        Act::Adopt {
            from: Hash::of(b"a log"),
            moved: id,
            nodes: vec![fileos_dir::Adopted {
                id,
                kind: FileKind::File,
                heads: vec![fileos_dir::Head {
                    version: id,
                    name: "f".into(),
                    content: Content::of(b"false"),
                    author: ming,
                    time: 1,
                    key: None,
                }],
                dirs: Vec::new(),
                keys: Vec::new(),
            }],
            grants: Vec::new(),
            groups: Vec::new(),
        },
        Act::Link {
            dir,
            child: id,
            log: None,
            place: true,
            key: None,
        },
    ]
}

#[test]
fn a_dir_whose_move_loses_to_a_false_adopt_is_copied_with_what_is_in_it() {
    for wait in 0..40 {
        let (mut world, ming, eve, home, log, shared, _) = eve_in_shared();
        let d = world.mkdir(ming, home, "Private/d").unwrap();
        world.put(ming, home, "Private/d/x", b"x").unwrap();
        world.put(ming, home, "Private/d/e/y", b"y").unwrap();
        world.connect(ming, eve);
        world.disconnect(ming, eve);
        world.wait(wait * 1000);
        let mut acts = false_adopt(&world, home, d, shared, ming);
        if let Act::Adopt { nodes, .. } = &mut acts[0] {
            nodes[0].kind = FileKind::Dir;
            nodes[0].heads[0].name = "d".into();
            nodes[0].heads[0].content = Content::empty();
        }
        world.write(eve, log, acts).unwrap();
        world.move_to(ming, home, d, log, shared).unwrap();
        world.connect(ming, eve);
        if world
            .log(ming, log)
            .unwrap()
            .file(d)
            .is_none_or(|f| f.versions[0].author != world.key(eve))
        {
            continue;
        }
        assert_eq!(world.read(ming, log, "d/x"), [b"x".to_vec()]);
        assert_eq!(world.read(ming, log, "d/e/y"), [b"y".to_vec()]);
        world.restart(ming);
        world.connect(ming, eve);
        assert_eq!(world.read(ming, log, "d/x"), [b"x".to_vec()]);
        agree(&world, &[ming, eve], log);
        return;
    }
    panic!("Eve's adopt never came first");
}

/// Makes a checkpoint on `log`, which compacts it at once, and keeps in
/// `all` every entry it had first.
fn checkpoint(
    log: &mut Log,
    owner: &SecretKey,
    time: u64,
    retention: Retention,
    all: &mut Vec<fileos_dir::Entry>,
) {
    let mut note = |log: &Log| {
        for e in log.entries() {
            if !all.contains(&e) {
                all.push(e);
            }
        }
    };
    note(log);
    log.checkpoint(owner, time, retention).unwrap();
    note(log);
}

/// The same entries on every kind of node: the one that wrote them and
/// compacted at each checkpoint as it made it, one that got them all in
/// one batch, one that got them one by one, one started from the newest
/// snapshot, and one started from the first snapshot that got them all.
/// `first` is the log just after the first checkpoint, `all` every entry.
fn every_kind_of_node(first: &Log, last: &Log, all: &[fileos_dir::Entry]) -> Vec<Log> {
    let genesis = last.genesis().unwrap();
    let rest: Vec<fileos_dir::Entry> = all.iter().filter(|e| *e != genesis).cloned().collect();
    let mut batch = Log::from_genesis(genesis).unwrap();
    batch.insert(rest.clone()).unwrap();
    let mut one_by_one = Log::from_genesis(genesis).unwrap();
    for e in &rest {
        one_by_one.insert(vec![e.clone()]).unwrap();
    }
    let mut snap = Log::from_snapshot(last.base().unwrap().clone()).unwrap();
    snap.insert(last.entries()).unwrap();
    let mut from_first = Log::from_snapshot(first.base().unwrap().clone()).unwrap();
    from_first.insert(rest).unwrap();
    let nodes = vec![last.clone(), batch, one_by_one, snap, from_first];
    for n in &nodes {
        assert_eq!(
            n.base().map(|b| b.checkpoint.hash()),
            last.base().map(|b| b.checkpoint.hash()),
            "each is at the newest checkpoint"
        );
    }
    nodes
}

/// Puts `entry` on each node, and checks that they agree on it, and on
/// where `id` is.
fn all_agree(nodes: &mut [Log], entry: &fileos_dir::Entry, id: Id) -> bool {
    for n in nodes.iter_mut() {
        let _ = n.insert(vec![entry.clone()]);
        assert!(n.matches_full_work_out());
    }
    let first = &nodes[0];
    for n in nodes.iter() {
        assert_eq!(n.digest(), first.digest());
        assert_eq!(n.linked_in(id), first.linked_in(id));
        assert_eq!(n.file(id).is_some(), first.file(id).is_some());
    }
    first.file(id).is_some()
}

/// A log of Ming, in which Eve may write: (Ming's key, Eve's key, the log).
fn ming_and_eve() -> (SecretKey, SecretKey, Log) {
    let (owner, ming) = person(1);
    let (eve, eve_who) = person(5);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    log.write(
        &owner,
        2,
        vec![Act::Give {
            to: eve_who,
            effect: Effect::Allow,
            permissions: WRITE.to_vec(),
            on: Resource::Node(top),
        }],
    )
    .unwrap();
    (owner, eve, log)
}

/// An adopt by `by` of the file `id` from another log into `dir`.
fn adopt_by(log: &Log, by: &SecretKey, time: u64, id: Id, dir: Id) -> fileos_dir::Entry {
    let mut acts = false_adopt_of(id, dir);
    if let Act::Adopt { from, moved, .. } = &mut acts[0] {
        *from = Hash::of(b"another log");
        *moved = Id {
            entry: Hash::of(b"a move"),
            index: time as u32,
        };
    }
    log.clone().write(by, time, acts).unwrap()
}

/// A file made, deleted and dropped at a checkpoint: an adopt of its ID
/// is taken alike on every node, however each was compacted.
#[test]
fn nodes_compacted_at_different_times_agree_on_an_adopt_of_an_old_id() {
    let (owner, eve, mut log) = ming_and_eve();
    let top = log.top();
    let made = log.write(&owner, 3, vec![create_in(top, "f")]).unwrap();
    let f = Id {
        entry: made.hash(),
        index: 0,
    };
    log.write(&owner, 4, vec![Act::Unlink { dir: top, child: f }])
        .unwrap();
    let drop = Retention {
        deleted_days: 0,
        ..Retention::default()
    };
    let mut all = Vec::new();
    checkpoint(&mut log, &owner, 5, drop, &mut all);
    let first = log.clone();
    log.write(&owner, 6, vec![create_in(top, "g")]).unwrap();
    checkpoint(&mut log, &owner, 7, drop, &mut all);
    let mut nodes = every_kind_of_node(&first, &log, &all);
    let fake = adopt_by(&nodes[1], &eve, 8, f, top);
    // Every node compacted at the checkpoint that dropped the file, so
    // nothing there names the old file now: every node takes it alike.
    assert!(all_agree(&mut nodes, &fake, f));
}

/// A file of another log came in by an adopt; a second file made in the
/// same entry there comes in later, on every node alike.
#[test]
fn a_second_file_of_one_entry_of_another_log_comes_in_on_every_node() {
    let (owner, _, mut log) = ming_and_eve();
    let top = log.top();
    let there = Hash::of(b"an entry of another log");
    let a = Id {
        entry: there,
        index: 0,
    };
    let b = Id {
        entry: there,
        index: 1,
    };
    let e = adopt_by(&log, &owner, 3, a, top);
    log.insert(vec![e]).unwrap();
    assert!(log.file(a).is_some());
    let mut all = Vec::new();
    checkpoint(&mut log, &owner, 4, Retention::default(), &mut all);
    let first = log.clone();
    log.write(&owner, 5, vec![create_in(top, "g")]).unwrap();
    checkpoint(&mut log, &owner, 6, Retention::default(), &mut all);
    let mut nodes = every_kind_of_node(&first, &log, &all);
    let mut acts = false_adopt_of(b, top);
    if let Act::Adopt { from, nodes: n, .. } = &mut acts[0] {
        *from = Hash::of(b"another log");
        n[0].heads[0].name = "b".into();
    }
    let second = log.clone().write(&owner, 7, acts).unwrap();
    assert!(all_agree(&mut nodes, &second, b), "it comes in");
}

/// Ming's copy (a `Create`) after the checkpoints, and Eve's adopt of its
/// ID that leaves it out of its past: every node keeps the copy Ming's.
#[test]
fn every_node_keeps_a_copy_its_makers_however_compacted() {
    let (owner, eve, mut log) = ming_and_eve();
    let top = log.top();
    let mut all = Vec::new();
    checkpoint(&mut log, &owner, 3, Retention::default(), &mut all);
    let first = log.clone();
    log.write(&owner, 4, vec![create_in(top, "g")]).unwrap();
    checkpoint(&mut log, &owner, 5, Retention::default(), &mut all);
    let before = log.clone();
    let copy = log.write(&owner, 6, vec![create_in(top, "f")]).unwrap();
    let id = Id {
        entry: copy.hash(),
        index: 0,
    };
    let fake = adopt_by(&before, &eve, 7, id, top);
    // On each kind of node, Eve's first, or Ming's first.
    let mut nodes = every_kind_of_node(&first, &before, &all);
    let kinds = nodes.len();
    for n in &mut nodes {
        let _ = n.insert(vec![fake.clone()]);
    }
    nodes.extend(every_kind_of_node(&first, &before, &all));
    assert!(all_agree(&mut nodes, &copy, id));
    for n in nodes.iter_mut().skip(kinds) {
        let _ = n.insert(vec![fake.clone()]);
    }
    assert!(all_agree(&mut nodes, &fake, id));
    for n in &nodes {
        assert_eq!(n.file(id).unwrap().versions[0].author, owner.public());
    }
}

fn create_in(dir: Id, name: &str) -> Act {
    Act::Create {
        kind: FileKind::File,
        dir,
        name: name.into(),
        content: Content::of(name.as_bytes()),
        key: None,
    }
}

/// A file made in a log goes out, the log forgets the move, and the file
/// comes back: every node takes it back alike.
#[test]
fn a_file_comes_back_to_the_log_it_was_made_in_after_the_move_is_forgotten() {
    let mut world = World::default();
    let (ming, mom) = (world.add(1), world.add(2));
    let home = world.create(ming);
    let shared = world.mkdir(ming, home, "Shared").unwrap();
    let all = Resource::Node(top(&world, ming, home));
    world.give(ming, home, mom, &READ, all).unwrap();
    let log = world.split(ming, home, shared).unwrap();
    world
        .give(ming, log, mom, &READ, Resource::Node(shared))
        .unwrap();
    let f = world.put(ming, log, "f", b"f").unwrap();
    world.connect(ming, mom);
    world.follow(mom, home);
    world.follow(mom, log);
    let home_top = top(&world, ming, home);
    world.move_to(ming, log, f, home, home_top).unwrap();
    // Long after, the log is compacted, and its checkpoint keeps no move.
    world.wait(40 * 24 * 3600 * 1000);
    world.checkpoint(ming, log).unwrap();
    let moves = &world.log(ming, log).unwrap().base().unwrap().summary.moves;
    assert_eq!(moves, &Vec::new());
    world.move_to(ming, home, f, log, shared).unwrap();
    assert_eq!(world.read(ming, log, "f"), [b"f".to_vec()]);
    assert_eq!(world.read(mom, log, "f"), [b"f".to_vec()]);
    agree(&world, &[ming, mom], log);
    agree(&world, &[ming, mom], home);
}

/// A copy of a dir is one entry: a take-back at the same time keeps none
/// of it, and the copy goes back whole. Once the old log is compacted, the
/// mark that it was done stays, so there is no second copy.
#[test]
fn a_copy_of_a_dir_is_all_or_nothing_and_is_made_once_also_after_compaction() {
    for wait in 0..40 {
        let mut world = World::default();
        let (ming, ana, eve) = (world.add(1), world.add(2), world.add(5));
        let home = world.create(ming);
        let all = Resource::Node(top(&world, ming, home));
        let private = world.mkdir(ming, home, "Private").unwrap();
        world
            .give(ming, home, ana, &WRITE, Resource::Node(private))
            .unwrap();
        world
            .give(ming, home, ana, &[DataKeep], all.clone())
            .unwrap();
        world.give(ming, home, eve, &READ, all).unwrap();
        let shared = world.mkdir(ming, home, "Shared").unwrap();
        let log = world.split(ming, home, shared).unwrap();
        let anas = world
            .give(ming, log, ana, &WRITE, Resource::Node(shared))
            .unwrap();
        world
            .give(ming, log, eve, &WRITE, Resource::Node(shared))
            .unwrap();
        // After the split, so it is not in the shared log: Ana may also
        // create files at the top of the home.
        let home_top = top(&world, ming, home);
        world
            .give(ming, home, ana, &[FilesCreate], Resource::Node(home_top))
            .unwrap();
        let d = world.mkdir(ming, home, "Private/d").unwrap();
        world.put(ming, home, "Private/d/x", b"x").unwrap();
        world.put(ming, home, "Private/d/e/y", b"y").unwrap();
        for n in [ana, eve] {
            world.connect(ming, n);
            world.follow(n, home);
            world.follow(n, log);
            world.disconnect(ming, n);
        }
        world.wait(wait * 1000);
        let mut acts = false_adopt(&world, home, d, shared, ming);
        if let Act::Adopt { nodes, .. } = &mut acts[0] {
            nodes[0].kind = FileKind::Dir;
            nodes[0].heads[0].name = "d".into();
            nodes[0].heads[0].content = Content::empty();
        }
        world.write(eve, log, acts).unwrap();
        world.move_to(ana, home, d, log, shared).unwrap();
        world.connect(ana, eve);
        if world
            .log(ana, log)
            .unwrap()
            .file(d)
            .is_none_or(|f| f.versions[0].author != world.key(eve))
        {
            continue;
        }
        assert_eq!(world.read(ana, log, "d/e/y"), [b"y".to_vec()], "a copy");
        world
            .write(ming, log, vec![Act::Take { grant: anas }])
            .unwrap();
        world.connect(ming, ana);
        world.connect(ming, eve);
        // None of the copy in the shared dir: all of it went back.
        for path in ["d/x", "d/e/y"] {
            assert_eq!(world.read(ming, log, path), Vec::<Vec<u8>>::new());
        }
        assert_eq!(world.read(ming, home, "Private/d/x"), [b"x".to_vec()]);
        assert_eq!(world.read(ming, home, "Private/d/e/y"), [b"y".to_vec()]);
        // The old log is compacted, and Ana's node starts again: no second
        // copy.
        world.checkpoint(ming, home).unwrap();
        for node in [ming, ana] {
            assert!(world.log(node, home).unwrap().base().is_some());
        }
        let lost = |w: &World| {
            w.events(ana)
                .iter()
                .filter(|e| matches!(e, Event::MoveLost { node, .. } if *node == d))
                .count()
        };
        let before = lost(&world);
        world.restart(ana);
        world.connect(ming, ana);
        assert_eq!(lost(&world), before, "it is done: nothing more to say");
        assert_eq!(world.log(ming, home).unwrap().lookup("Private/d").len(), 1);
        assert_eq!(world.log(ana, home).unwrap().lookup("Private/d").len(), 1);
        assert_eq!(world.log(ana, home).unwrap().lookup("d").len(), 0);
        agree(&world, &[ming, ana, eve], home);
        agree(&world, &[ming, ana, eve], log);
        return;
    }
    panic!("Eve's adopt never came first");
}

#[test]
fn a_create_may_name_a_dir_made_before_it_in_the_same_entry() {
    let (owner, ming) = person(1);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    let dir = |name: &str, d: Id| Act::Create {
        kind: FileKind::Dir,
        dir: d,
        name: name.into(),
        content: Content::empty(),
        key: None,
    };
    // A file in a dir that is a file, or that comes later: refused.
    log.write(
        &owner,
        2,
        vec![create_in(top, "a"), create_in(Id::this_entry(0), "b")],
    )
    .unwrap_err();
    log.write(
        &owner,
        2,
        vec![create_in(Id::this_entry(1), "b"), dir("d", top)],
    )
    .unwrap_err();
    let e = log
        .write(
            &owner,
            2,
            vec![
                dir("d", top),
                dir("e", Id::this_entry(0)),
                create_in(Id::this_entry(1), "x"),
            ],
        )
        .unwrap();
    let x = log.lookup("d/e/x");
    assert_eq!(x.len(), 1);
    assert_eq!(
        x[0].id,
        Id {
            entry: e.hash(),
            index: 2
        }
    );
    assert!(log.matches_full_work_out());
}

#[test]
fn an_act_of_its_own_entry_may_be_named_only_as_the_dir_of_a_create() {
    let (owner, ming) = person(1);
    let (mut log, _) = Log::create(ming, &owner, 1, 1);
    let top = log.top();
    let p = Id::this_entry(0);
    let mut adopt = false_adopt_of(Id::this_entry(1), top);
    if let Act::Adopt { nodes, from, .. } = &mut adopt[0] {
        *from = Hash::of(b"another log");
        nodes[0].kind = FileKind::Dir;
        nodes[0].heads[0].content = Content::empty();
    }
    // An adopt of a dir named as an act of its entry, and a file in it.
    let mut squat = adopt.clone();
    squat.push(create_in(Id::this_entry(1), "x"));
    for acts in [
        adopt,
        squat,
        vec![
            create_in(top, "a"),
            Act::Link {
                dir: top,
                child: p,
                log: None,
                place: false,
                key: None,
            },
        ],
        vec![create_in(top, "a"), Act::Unlink { dir: top, child: p }],
        vec![
            create_in(top, "a"),
            Act::Change {
                file: p,
                parents: vec![p],
                name: "b".into(),
                content: Content::of(b"b"),
                key: None,
            },
        ],
        vec![
            create_in(top, "a"),
            Act::Moved {
                node: p,
                to: Hash::of(b"another log"),
                genesis: None,
            },
        ],
        vec![
            Act::Group { owner: ming },
            Act::Give {
                to: Principal::Group(p),
                effect: Effect::Allow,
                permissions: READ.to_vec(),
                on: Resource::Node(top),
            },
        ],
        vec![
            create_in(top, "a"),
            Act::Give {
                to: ming,
                effect: Effect::Allow,
                permissions: READ.to_vec(),
                on: Resource::Node(p),
            },
        ],
        vec![Act::Group { owner: ming }, Act::Take { grant: p }],
        vec![Act::Group {
            owner: Principal::Group(p),
        }],
    ] {
        log.write(&owner, 2, acts.clone())
            .expect_err(&format!("{acts:?}"));
    }
    assert!(log.matches_full_work_out());
}
