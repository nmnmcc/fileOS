// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use fileos_core::{Hash, PublicKey, SecretKey};

use super::*;

fn key(n: u8) -> SecretKey {
    SecretKey::from_seed(&[n; 32])
}

fn who(k: &SecretKey) -> Principal {
    Principal::Key(k.public())
}

/// Makes a file named `name` in the dir `dir`.
fn create(dir: Id, name: &str, bytes: &[u8]) -> Act {
    Act::Create {
        kind: FileKind::File,
        dir,
        name: name.into(),
        content: Content::of(bytes),
        key: None,
    }
}

/// Makes a dir named `name` in the dir `dir`.
fn create_dir(dir: Id, name: &str) -> Act {
    Act::Create {
        kind: FileKind::Dir,
        dir,
        name: name.into(),
        content: Content::empty(),
        key: None,
    }
}

fn give(to: &SecretKey, permissions: &[Permission], on: Resource) -> Act {
    Act::Give {
        to: who(to),
        effect: Effect::Allow,
        permissions: permissions.to_vec(),
        on,
    }
}

fn node(id: Id) -> Resource {
    Resource::Node(id)
}

fn first(entry: &Entry) -> Id {
    Id {
        entry: entry.hash(),
        index: 0,
    }
}

/// Makes a dir in `dir` as `by`, and gives its ID.
fn mkdir(log: &mut Log, by: &SecretKey, dir: Id, name: &str) -> Id {
    first(&log.write(by, 0, vec![create_dir(dir, name)]).unwrap())
}

/// Makes a file in `dir` as `by`, and gives its ID.
fn put(log: &mut Log, by: &SecretKey, dir: Id, name: &str) -> Id {
    first(
        &log.write(by, 0, vec![create(dir, name, name.as_bytes())])
            .unwrap(),
    )
}

/// A move of `child` from `from` to `to`, in one entry.
fn mv(from: Id, child: Id, to: Id) -> Vec<Act> {
    vec![Act::Unlink { dir: from, child }, place(to, child)]
}

/// A place of `child` in `dir`.
fn place(dir: Id, child: Id) -> Act {
    Act::Link {
        dir,
        child,
        log: None,
        place: true,
        key: None,
    }
}

/// A reference to `child` in `dir`.
fn link(dir: Id, child: Id) -> Act {
    Act::Link {
        dir,
        child,
        log: None,
        place: false,
        key: None,
    }
}

const WRITE: [Permission; 4] = [
    Permission::FilesRead,
    Permission::FilesCreate,
    Permission::FilesChange,
    Permission::FilesDelete,
];

/// A copy of `log` made from its entries in reverse order.
fn copy_backwards(log: &Log) -> Log {
    let mut entries = log.entries();
    let genesis = entries.remove(0);
    let mut copy = Log::from_genesis(&genesis).unwrap();
    entries.reverse();
    for e in entries {
        copy.insert(vec![e]).unwrap();
    }
    copy
}

/// Says that two copies agree, also with a copy made backwards, and that
/// the state made step by step is the state worked out from all entries.
fn agree(a: &Log, b: &Log) {
    assert_eq!(a.digest(), b.digest());
    assert_eq!(copy_backwards(a).digest(), a.digest());
    assert!(a.matches_full_work_out());
    assert!(b.matches_full_work_out());
}

#[test]
fn the_id_of_a_log_and_a_file_is_the_hash_of_the_entry_that_made_it() {
    let ming = key(1);
    let (mut log, genesis) = Log::create(who(&ming), &ming, 0, 7);
    assert_eq!(log.id(), genesis.hash());
    assert_eq!(log.top().entry, genesis.hash());
    let top = log.top();
    let y2026 = mkdir(&mut log, &ming, top, "2026");
    let e = log
        .write(&ming, 0, vec![create(y2026, "cat.jpg", b"cat")])
        .unwrap();
    let files = log.lookup("2026/cat.jpg");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].id, first(&e));
    assert_eq!(log.paths(first(&e)), ["2026/cat.jpg"]);
    assert_eq!(log.parent(y2026), Some(log.top()));
    let names: Vec<String> = log
        .children(log.top())
        .iter()
        .map(|f| f.name().to_string())
        .collect();
    assert_eq!(names, ["2026"]);
    assert_eq!(log.lookup("")[0].id, log.top());
    assert_eq!(log.lookup("2026/dog.jpg").len(), 0);
}

#[test]
fn bad_entries_are_not_taken() {
    let ming = key(1);
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let mut e = log.write(&ming, 0, vec![create(top, "a", b"a")]).unwrap();
    let a = first(&e);
    e.header.seq = 9;
    let mut other = Log::from_genesis(&log.entries()[0]).unwrap();
    other.insert(vec![e]).unwrap_err();
    for name in ["", ".", "..", "a/b", "/a"] {
        log.write(&ming, 0, vec![create(top, name, b"a")])
            .unwrap_err();
    }
    // Not into a file, and a dir has no content.
    log.write(&ming, 0, vec![create(a, "b", b"b")]).unwrap_err();
    log.write(
        &ming,
        0,
        vec![Act::Create {
            kind: FileKind::Dir,
            dir: top,
            name: "d".into(),
            content: Content::of(b"x"),
            key: None,
        }],
    )
    .unwrap_err();
    // The top dir goes into no dir, and a link names a dir.
    log.write(&ming, 0, vec![place(top, top)]).unwrap_err();
    log.write(&ming, 0, vec![place(a, top)]).unwrap_err();
    // Not built yet: links to other logs, and logs that take over a dir.
    log.write(
        &ming,
        0,
        vec![Act::Link {
            dir: top,
            child: a,
            log: Some(Hash([1; 32])),
            place: false,
            key: None,
        }],
    )
    .unwrap_err();
}

#[test]
fn a_move_keeps_the_id_and_moves_out_of_a_grant_on_a_dir() {
    let (ming, mom, chat) = (key(1), key(2), key(3));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let y2026 = mkdir(&mut log, &ming, top, "2026");
    let best = mkdir(&mut log, &ming, top, "best");
    let cat = put(&mut log, &ming, y2026, "cat.jpg");
    log.write(
        &ming,
        0,
        vec![
            give(&mom, &[Permission::FilesRead], node(y2026)),
            give(&chat, &[Permission::FilesRead], node(cat)),
        ],
    )
    .unwrap();
    assert!(log.may_read(who(&mom), cat));
    assert!(log.may_read(who(&chat), cat));
    assert!(!log.may_read(who(&mom), best));

    log.write(&ming, 0, mv(y2026, cat, best)).unwrap();
    assert_eq!(log.paths(cat), ["best/cat.jpg"]);
    assert!(!log.may_read(who(&mom), cat), "the file left the dir");
    assert!(
        log.may_read(who(&chat), cat),
        "a grant on a file follows it"
    );

    // A rename in the same dir is only a change.
    log.write(
        &ming,
        0,
        vec![Act::Change {
            file: cat,
            parents: vec![cat],
            name: "kitty.jpg".into(),
            content: Content::of(b"cat.jpg"),
            key: None,
        }],
    )
    .unwrap();
    assert_eq!(log.paths(cat), ["best/kitty.jpg"]);
    assert!(log.matches_full_work_out());
}

#[test]
fn a_grant_on_a_dir_is_not_a_grant_on_a_dir_whose_name_starts_the_same() {
    let (ming, mom) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let y2026 = mkdir(&mut log, &ming, top, "2026");
    let y2026x = mkdir(&mut log, &ming, top, "2026x");
    let a = put(&mut log, &ming, y2026x, "a");
    log.write(
        &ming,
        0,
        vec![give(&mom, &[Permission::FilesRead], node(y2026))],
    )
    .unwrap();
    assert!(!log.may_read(who(&mom), a));
}

#[test]
fn a_reference_shows_a_file_and_gives_nothing() {
    let (owner, bob, eve) = (key(1), key(2), key(3));
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    let private = mkdir(&mut log, &owner, top, "Private");
    let mine = mkdir(&mut log, &owner, top, "Bob");
    let cat = put(&mut log, &owner, private, "cat.jpg");
    let secret = put(&mut log, &owner, private, "secret");
    let every: Vec<Permission> = WRITE
        .into_iter()
        .chain([Permission::AccessGive, Permission::FilesList])
        .collect();
    log.write(
        &owner,
        0,
        vec![
            give(&bob, &[Permission::FilesRead], node(cat)),
            give(&bob, &every, node(mine)),
        ],
    )
    .unwrap();
    // Bob may read the cat, so he may put a reference to it in his dir. It
    // shows there, and it is still in Private only.
    log.write(&bob, 0, vec![link(mine, cat)]).unwrap();
    assert_eq!(log.children(mine).len(), 1);
    assert_eq!(log.paths(cat), ["Private/cat.jpg"]);
    assert_eq!(log.parent(cat), Some(private));
    // It gives him no more than he had, and his grants on his dir give Eve
    // nothing on the cat.
    assert!(!log.may(who(&bob), Permission::FilesChange, &node(cat)));
    assert!(!log.may(who(&bob), Permission::AccessGive, &node(cat)));
    log.write(&bob, 0, vec![give(&eve, &every, node(mine))])
        .unwrap();
    assert!(!log.may_read(who(&eve), cat));
    // A reference to a file he may not read is not valid; a reference
    // needs no key and may not carry one.
    log.write(&bob, 0, vec![link(mine, secret)]).unwrap_err();
    // The owner puts the cat in the trash: Bob still gets nothing more,
    // and may not put it back into his dir.
    log.write(
        &owner,
        5,
        vec![Act::Unlink {
            dir: private,
            child: cat,
        }],
    )
    .unwrap();
    assert!(!log.in_tree(cat));
    assert!(!log.may(who(&bob), Permission::FilesChange, &node(cat)));
    log.write(&bob, 0, vec![place(mine, cat)]).unwrap_err();
    assert!(log.matches_full_work_out());
}

#[test]
fn a_move_split_over_two_entries_gives_nothing() {
    for link_first in [true, false] {
        let (owner, mallory) = (key(1), key(2));
        let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
        let top = log.top();
        let home = mkdir(&mut log, &owner, top, "Home");
        let hers = mkdir(&mut log, &owner, top, "Mallory");
        let cat = put(&mut log, &owner, home, "cat.jpg");
        log.write(
            &owner,
            0,
            vec![
                give(&mallory, &[Permission::FilesDelete], node(home)),
                give(&mallory, &[Permission::FilesRead], node(cat)),
                give(
                    &mallory,
                    &[
                        Permission::FilesRead,
                        Permission::FilesCreate,
                        Permission::FilesChange,
                        Permission::FilesDelete,
                        Permission::AccessGive,
                    ],
                    node(hers),
                ),
            ],
        )
        .unwrap();
        let unlink = Act::Unlink {
            dir: home,
            child: cat,
        };
        if link_first {
            log.write(&mallory, 0, vec![link(hers, cat)]).unwrap();
            log.write(&mallory, 0, vec![unlink]).unwrap();
        } else {
            log.write(&mallory, 0, vec![unlink]).unwrap();
            // In the trash: only grants on the cat itself count, and she
            // may only read it, so she may not put it back anywhere.
            log.write(&mallory, 0, vec![place(hers, cat)]).unwrap_err();
            log.write(&mallory, 0, vec![link(hers, cat)]).unwrap();
        }
        assert!(!log.in_tree(cat), "the cat is in the trash");
        assert!(!log.may(who(&mallory), Permission::FilesChange, &node(cat)));
        assert!(!log.may(who(&mallory), Permission::AccessGive, &node(cat)));
        assert!(log.matches_full_work_out());
    }
}

#[test]
fn a_move_needs_files_change_and_delete_is_not_change() {
    let (owner, mallory) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    let home = mkdir(&mut log, &owner, top, "Home");
    let hers = mkdir(&mut log, &owner, top, "Mallory");
    let cat = put(&mut log, &owner, home, "cat.jpg");
    let x = mkdir(&mut log, &owner, home, "x");
    log.write(
        &owner,
        0,
        vec![
            give(&mallory, &[Permission::FilesDelete], node(home)),
            give(&mallory, &[Permission::FilesRead], node(cat)),
            give(&mallory, &[Permission::FilesRead], node(x)),
            give(&mallory, &WRITE, node(hers)),
        ],
    )
    .unwrap();
    log.write(&mallory, 0, mv(home, cat, hers)).unwrap_err();
    log.write(&mallory, 0, mv(home, x, hers)).unwrap_err();
    log.write(
        &owner,
        0,
        vec![
            give(&mallory, &[Permission::FilesChange], node(cat)),
            give(&mallory, &[Permission::FilesChange], node(x)),
        ],
    )
    .unwrap();
    log.write(&mallory, 0, mv(home, cat, hers)).unwrap();
    log.write(&mallory, 0, mv(home, x, hers)).unwrap();
    assert_eq!(log.parent(cat), Some(hers));
    assert_eq!(log.parent(x), Some(hers));
    assert!(log.matches_full_work_out());
}

#[test]
fn one_entry_cannot_put_a_file_or_dir_in_two_places() {
    let owner = key(1);
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    let (a, b) = (
        mkdir(&mut log, &owner, top, "a"),
        mkdir(&mut log, &owner, top, "b"),
    );
    let x = mkdir(&mut log, &owner, top, "x");
    let f = put(&mut log, &owner, top, "f");
    for child in [x, f] {
        let mut acts = mv(top, child, a);
        acts.push(place(b, child));
        log.write(&owner, 0, acts).unwrap_err();
        assert_eq!(log.parent(child), Some(top));
        // A place needs the old one taken out in the same entry.
        log.write(&owner, 0, vec![place(a, child)]).unwrap_err();
    }
}

#[test]
fn the_place_of_a_file_and_its_rights_are_the_same_after_compaction() {
    let (ming, eve) = (key(1), key(2));
    let (mut full, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = full.top();
    let h = mkdir(&mut full, &ming, top, "H");
    let a = mkdir(&mut full, &ming, top, "A");
    let b = mkdir(&mut full, &ming, top, "B");
    let c = mkdir(&mut full, &ming, top, "C");
    let f = put(&mut full, &ming, h, "f");
    let x = mkdir(&mut full, &ming, h, "x");
    full.write(
        &ming,
        0,
        vec![
            give(&eve, &[Permission::FilesRead], node(a)),
            give(&eve, &WRITE, node(c)),
        ],
    )
    .unwrap();
    // Moves at the same time: H to A on one device, H to B on another.
    let mut other = copy_backwards(&full);
    for child in [f, x] {
        full.write(&ming, 1, mv(h, child, a)).unwrap();
        other.write(&ming, 2, mv(h, child, b)).unwrap();
    }
    full.insert(other.entries()).unwrap();
    // Then the owner moves A to C: out of every place each has.
    for child in [f, x] {
        let mut acts: Vec<Act> = full
            .linked_in(child)
            .into_iter()
            .map(|dir| Act::Unlink { dir, child })
            .collect();
        acts.push(place(c, child));
        full.write(&ming, 3, acts).unwrap();
    }
    // One node makes the checkpoint, the other gets it: both compact.
    let mut compacted = full.clone();
    let checkpoint = compacted
        .checkpoint(&ming, 4, Retention::default())
        .unwrap();
    full.insert(vec![checkpoint]).unwrap();
    assert!(!compacted.compact() && !full.compact());
    assert!(compacted.base().is_some() && full.base().is_some());
    for child in [f, x] {
        assert_eq!(compacted.parent(child), full.parent(child));
        assert_eq!(full.parent(child), Some(c));
        for p in [Permission::FilesRead, Permission::FilesChange] {
            assert_eq!(
                compacted.may(who(&eve), p, &node(child)),
                full.may(who(&eve), p, &node(child))
            );
            assert!(full.may(who(&eve), p, &node(child)));
        }
    }
    assert_eq!(compacted.digest(), full.digest());
}

#[test]
fn a_dir_in_the_trash_stays_while_a_file_has_a_place_in_it() {
    let ming = key(1);
    let (mut full, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = full.top();
    let o = mkdir(&mut full, &ming, top, "O");
    let a = mkdir(&mut full, &ming, top, "A");
    let d = mkdir(&mut full, &ming, top, "D");
    let x = put(&mut full, &ming, o, "x");
    // X moved O to A and O to D at the same time: one place wins, and the
    // other stays live with no effect.
    let mut other = copy_backwards(&full);
    full.write(&ming, 1, mv(o, x, a)).unwrap();
    other.write(&ming, 2, mv(o, x, d)).unwrap();
    full.insert(other.entries()).unwrap();
    let won = full.parent(x).unwrap();
    let lost = if won == a { d } else { a };
    // The dir that lost goes to the trash, and stays there past the time
    // that the trash is kept.
    full.write(
        &ming,
        3,
        vec![Act::Unlink {
            dir: top,
            child: lost,
        }],
    )
    .unwrap();
    let later = 3 + 31 * 24 * 60 * 60 * 1000;
    // One node makes the checkpoint, the other gets it: both compact.
    let mut compacted = full.clone();
    let checkpoint = compacted
        .checkpoint(&ming, later, Retention::default())
        .unwrap();
    full.insert(vec![checkpoint]).unwrap();
    assert!(!compacted.compact() && !full.compact());
    // The dir stays, as X still has a place in it.
    assert_eq!(full.linked_in(x), compacted.linked_in(x));
    assert_eq!(full.linked_in(x).len(), 2);
    assert_eq!(compacted.digest(), full.digest());
    // Taking X out of the place that won only is not allowed: the place
    // that lost would come back.
    for log in [&mut full, &mut compacted] {
        log.write(&ming, later + 1, vec![Act::Unlink { dir: won, child: x }])
            .unwrap_err();
    }
    let acts: Vec<Act> = compacted
        .linked_in(x)
        .into_iter()
        .map(|dir| Act::Unlink { dir, child: x })
        .collect();
    let entry = compacted.write(&ming, later + 1, acts).unwrap();
    full.insert(vec![entry]).unwrap();
    for log in [&full, &compacted] {
        assert_eq!(log.parent(x), None);
        assert!(!log.in_tree(x));
    }
    assert_eq!(compacted.digest(), full.digest());
}

#[test]
fn a_delete_takes_a_file_out_of_every_place_so_a_place_that_lost_does_not_come_back() {
    let ming = key(1);
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let s = mkdir(&mut log, &ming, top, "S");
    let b = mkdir(&mut log, &ming, top, "B");
    let p = mkdir(&mut log, &ming, top, "P");
    let x = put(&mut log, &ming, s, "x");
    let mut other = copy_backwards(&log);
    log.write(&ming, 1, mv(s, x, b)).unwrap();
    other.write(&ming, 2, mv(s, x, p)).unwrap();
    log.insert(other.entries()).unwrap();
    let won = log.parent(x).unwrap();
    log.write(&ming, 3, vec![Act::Unlink { dir: won, child: x }])
        .unwrap_err();
    let acts: Vec<Act> = log
        .linked_in(x)
        .into_iter()
        .map(|dir| Act::Unlink { dir, child: x })
        .collect();
    assert_eq!(acts.len(), 2);
    log.write(&ming, 3, acts).unwrap();
    assert_eq!(log.parent(x), None);
    assert!(!log.in_tree(x));
}

#[test]
fn one_entry_may_not_unlink_or_reference_the_same_pair_twice() {
    let ming = key(1);
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let d = mkdir(&mut log, &ming, top, "d");
    let x = put(&mut log, &ming, top, "x");
    log.write(&ming, 1, vec![link(d, x), link(d, x)])
        .unwrap_err();
    log.write(&ming, 1, vec![link(d, x)]).unwrap();
    let twice = vec![
        Act::Unlink { dir: d, child: x },
        Act::Unlink { dir: d, child: x },
    ];
    log.write(&ming, 2, twice).unwrap_err();
    log.write(&ming, 2, vec![Act::Unlink { dir: d, child: x }])
        .unwrap();
}

#[test]
fn a_dir_in_the_trash_takes_what_is_in_it_and_it_goes_at_a_checkpoint() {
    let ming = key(1);
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let old = mkdir(&mut log, &ming, top, "old");
    let inner = mkdir(&mut log, &ming, old, "inner");
    let a = put(&mut log, &ming, inner, "a");
    let keep = put(&mut log, &ming, top, "keep");
    log.write(
        &ming,
        1000,
        vec![Act::Unlink {
            dir: top,
            child: old,
        }],
    )
    .unwrap();
    assert!(!log.in_tree(old) && !log.in_tree(inner) && !log.in_tree(a));
    assert!(log.in_tree(keep));
    assert_eq!(log.trash().len(), 3);
    // Before the time to keep the trash is over, it stays.
    log.checkpoint(&ming, 2000, Retention::default()).unwrap();
    assert!(log.base().is_some() && !log.compact());
    assert_eq!(log.trash().len(), 3);
    let digest = log.digest();
    let later = 1000 + 31 * 24 * 60 * 60 * 1000;
    log.checkpoint(&ming, later, Retention::default()).unwrap();
    assert!(!log.compact());
    assert_eq!(log.trash().len(), 0);
    assert_eq!(log.file(a), None);
    assert_eq!(log.digest(), digest, "the tree is the same");
    assert!(log.matches_full_work_out());
}

#[test]
fn grants_are_given_on_only_smaller() {
    let (ming, mom, ann) = (key(1), key(2), key(3));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let y2026 = mkdir(&mut log, &ming, top, "2026");
    let may = mkdir(&mut log, &ming, y2026, "05");
    log.write(
        &ming,
        0,
        vec![give(
            &mom,
            &[Permission::FilesRead, Permission::AccessGive],
            node(y2026),
        )],
    )
    .unwrap();
    // Less: fine.
    log.write(
        &mom,
        0,
        vec![give(&ann, &[Permission::FilesRead], node(may))],
    )
    .unwrap();
    // A dir above, or a permission Mom does not have: not allowed.
    log.write(
        &mom,
        0,
        vec![give(&ann, &[Permission::FilesRead], node(top))],
    )
    .unwrap_err();
    log.write(
        &mom,
        0,
        vec![give(&ann, &[Permission::FilesChange], node(y2026))],
    )
    .unwrap_err();
    // Not on a file or dir that is not there.
    log.write(
        &ming,
        0,
        vec![give(
            &ann,
            &[Permission::FilesRead],
            node(Id {
                entry: Hash([3; 32]),
                index: 0,
            }),
        )],
    )
    .unwrap_err();
}

#[test]
fn listing_reading_and_writing_need_their_permissions() {
    let (ming, mom) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let a = mkdir(&mut log, &ming, top, "a");
    let b = mkdir(&mut log, &ming, top, "b");
    let f = put(&mut log, &ming, a, "f");
    log.write(
        &ming,
        0,
        vec![give(
            &mom,
            &[Permission::FilesList, Permission::FilesCreate],
            node(a),
        )],
    )
    .unwrap();
    assert!(log.may(who(&mom), Permission::FilesList, &node(a)));
    assert!(!log.may(who(&mom), Permission::FilesList, &node(top)));
    assert!(!log.may_read(who(&mom), f));
    // Create in a: fine. Delete from a, or create in b: no.
    put(&mut log, &mom, a, "g");
    log.write(&mom, 0, vec![Act::Unlink { dir: a, child: f }])
        .unwrap_err();
    log.write(&mom, 0, vec![create(b, "x", b"x")]).unwrap_err();
    // Linking a file needs a read of it.
    log.write(&mom, 0, vec![link(a, f)]).unwrap_err();
}

#[test]
fn taking_back_a_grant_takes_back_what_was_given_on_from_it() {
    let (ming, mom, ann) = (key(1), key(2), key(3));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let all = node(log.top());
    let g = log
        .write(
            &ming,
            0,
            vec![give(
                &mom,
                &[Permission::FilesRead, Permission::AccessGive],
                all.clone(),
            )],
        )
        .unwrap();
    log.write(
        &mom,
        0,
        vec![give(&ann, &[Permission::FilesRead], all.clone())],
    )
    .unwrap();
    assert!(log.may(who(&ann), Permission::FilesRead, &all));
    log.write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();
    assert!(!log.may(who(&mom), Permission::FilesRead, &all));
    assert!(!log.may(who(&ann), Permission::FilesRead, &all));
    let anns = log
        .grants()
        .into_iter()
        .find(|g| g.given.to == who(&ann))
        .unwrap();
    assert!(!anns.in_effect, "the access page shows it as not in effect");
}

#[test]
fn a_deny_wins() {
    let (ming, mom) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = log.top();
    let y2026 = mkdir(&mut log, &ming, top, "2026");
    let private = mkdir(&mut log, &ming, top, "private");
    log.write(
        &ming,
        0,
        vec![
            give(&mom, &WRITE, node(top)),
            Act::Give {
                to: who(&mom),
                effect: Effect::Deny,
                permissions: vec![Permission::FilesCreate],
                on: node(private),
            },
        ],
    )
    .unwrap();
    log.write(&mom, 0, vec![create(y2026, "a", b"a")]).unwrap();
    log.write(&mom, 0, vec![create(private, "a", b"a")])
        .unwrap_err();
}

#[test]
fn writes_at_the_same_time_are_kept_side_by_side_and_the_order_does_not_matter() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let e = a
        .write(&ming, 0, vec![create(top, "notes", b"v1")])
        .unwrap();
    let notes = first(&e);
    a.write(&ming, 0, vec![give(&mom, &WRITE, node(top))])
        .unwrap();
    let mut b = copy_backwards(&a);

    let change = |bytes: &[u8]| Act::Change {
        file: notes,
        parents: vec![notes],
        name: "notes".into(),
        content: Content::of(bytes),
        key: None,
    };
    let x = a.write(&ming, 0, vec![change(b"ming")]).unwrap();
    let y = b.write(&mom, 0, vec![change(b"mom")]).unwrap();
    a.insert(vec![y]).unwrap();
    b.insert(vec![x]).unwrap();

    agree(&a, &b);
    let file = a.file(notes).unwrap();
    assert_eq!(file.versions.len(), 2, "both versions are kept");

    // A change after both versions settles it.
    let parents = file.versions.iter().map(|v| v.id).collect();
    a.write(
        &ming,
        0,
        vec![Act::Change {
            file: notes,
            parents,
            name: "notes".into(),
            content: Content::of(b"both"),
            key: None,
        }],
    )
    .unwrap();
    assert_eq!(a.file(notes).unwrap().versions.len(), 1);
}

#[test]
fn moves_of_one_dir_to_two_places_at_the_same_time_keep_the_lowest_link() {
    let ming = key(1);
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let x = mkdir(&mut a, &ming, top, "x");
    let p = mkdir(&mut a, &ming, top, "p");
    let q = mkdir(&mut a, &ming, top, "q");
    let mut b = copy_backwards(&a);
    let one = a.write(&ming, 1, mv(top, x, p)).unwrap();
    let two = b.write(&ming, 2, mv(top, x, q)).unwrap();
    a.insert(vec![two.clone()]).unwrap();
    b.insert(vec![one.clone()]).unwrap();
    agree(&a, &b);
    let won = if one.hash() < two.hash() { p } else { q };
    assert_eq!(a.parent(x), Some(won));
    assert_eq!(b.parent(x), Some(won));
    assert_eq!(a.paths(x).len(), 1, "a dir has one path");
    // Taking it out of only the dir where it is is not a move: the link
    // that lost is live too.
    a.write(&ming, 3, mv(won, x, top)).unwrap_err();
    // A move after both takes it out of both dirs.
    let mut acts = vec![
        Act::Unlink { dir: p, child: x },
        Act::Unlink { dir: q, child: x },
    ];
    acts.push(place(top, x));
    a.write(&ming, 3, acts).unwrap();
    assert_eq!(a.parent(x), Some(top));
    assert!(a.matches_full_work_out());
}

#[test]
fn two_moves_that_make_a_cycle_put_the_lost_dir_in_the_top_dir() {
    let ming = key(1);
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let x = mkdir(&mut a, &ming, top, "x");
    let y = mkdir(&mut a, &ming, top, "y");
    let f = put(&mut a, &ming, y, "f");
    let mut b = copy_backwards(&a);
    let one = a.write(&ming, 1, mv(top, x, y)).unwrap();
    let two = b.write(&ming, 2, mv(top, y, x)).unwrap();
    // Each alone is fine; writers do not make a cycle.
    a.write(&ming, 3, mv(top, y, x)).unwrap_err();
    a.insert(vec![two.clone()]).unwrap();
    b.insert(vec![one.clone()]).unwrap();
    agree(&a, &b);
    // The link with the lower ID took effect, and the other dir has its
    // only live link with no effect: it is in the top dir.
    let (inner, outer) = if one.hash() < two.hash() {
        (x, y)
    } else {
        (y, x)
    };
    assert_eq!(a.parent(inner), Some(outer));
    assert_eq!(a.parent(outer), Some(top));
    assert!(a.in_tree(x) && a.in_tree(y) && a.in_tree(f));
    assert_eq!(a.files().len(), 4);
}

#[test]
fn a_link_at_the_same_time_as_an_unlink_stays() {
    let ming = key(1);
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let d = mkdir(&mut a, &ming, top, "d");
    let f = put(&mut a, &ming, d, "f");
    let mut b = copy_backwards(&a);
    // One device takes f out of d; the other puts it in d again.
    let x = a
        .write(&ming, 1, vec![Act::Unlink { dir: d, child: f }])
        .unwrap();
    assert!(!a.in_tree(f));
    let y = b.write(&ming, 2, mv(d, f, d)).unwrap();
    a.insert(vec![y]).unwrap();
    b.insert(vec![x]).unwrap();
    agree(&a, &b);
    assert!(a.in_tree(f), "add wins");
    assert_eq!(a.paths(f), ["d/f"]);
    // An unlink after both takes both links.
    a.write(&ming, 3, vec![Act::Unlink { dir: d, child: f }])
        .unwrap();
    assert!(!a.in_tree(f));
}

#[test]
fn a_write_into_a_dir_moved_out_of_a_shared_dir_at_the_same_time_stays() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let shared = mkdir(&mut a, &ming, top, "shared");
    let d = mkdir(&mut a, &ming, shared, "d");
    a.write(&ming, 0, vec![give(&mom, &WRITE, node(shared))])
        .unwrap();
    let mut b = copy_backwards(&a);
    // Mom writes into d while Ming moves d out of the shared dir.
    let w = b.write(&mom, 1, vec![create(d, "f", b"f")]).unwrap();
    let m = a.write(&ming, 2, mv(shared, d, top)).unwrap();
    a.insert(vec![w.clone()]).unwrap();
    b.insert(vec![m]).unwrap();
    agree(&a, &b);
    assert!(!a.rejected().contains_key(&w.hash()));
    assert_eq!(a.paths(first(&w)), ["d/f"]);
    // Now Mom may no longer write there.
    b.write(&mom, 3, vec![create(d, "g", b"g")]).unwrap_err();
}

#[test]
fn strong_removal_at_the_same_time_as_a_move_into_the_shared_dir() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let shared = mkdir(&mut a, &ming, top, "shared");
    let d = mkdir(&mut a, &ming, top, "d");
    let g = a
        .write(&ming, 0, vec![give(&mom, &WRITE, node(shared))])
        .unwrap();
    let mut b = copy_backwards(&a);
    // Ming takes Mom's access back while, at the same time, he moves d into
    // the shared dir and Mom writes into the shared dir.
    let t = a
        .write(&ming, 1, vec![Act::Take { grant: first(&g) }])
        .unwrap();
    let m = b.write(&ming, 2, mv(top, d, shared)).unwrap();
    let w = b.write(&mom, 3, vec![create(d, "f", b"f")]).unwrap();
    a.insert(vec![m, w.clone()]).unwrap();
    b.insert(vec![t]).unwrap();
    agree(&a, &b);
    assert!(a.rejected().contains_key(&w.hash()), "strong removal");
    assert_eq!(a.parent(d), Some(shared), "the move stays");
    assert!(!a.may(who(&mom), Permission::FilesRead, &node(d)));
}

#[test]
fn strong_removal_undoes_what_was_done_at_the_same_time() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let g = a
        .write(&ming, 0, vec![give(&mom, &WRITE, node(top))])
        .unwrap();
    let mut b = copy_backwards(&a);

    // Mom writes, offline, while Ming takes her access back.
    let w = b
        .write(&mom, 0, vec![create(top, "from-mom", b"hi")])
        .unwrap();
    assert_eq!(b.lookup("from-mom").len(), 1, "Mom reads her own write");
    let t = a
        .write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();

    a.insert(vec![w.clone()]).unwrap();
    b.insert(vec![t]).unwrap();
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.lookup("from-mom"), Vec::new());
    assert!(a.rejected().contains_key(&w.hash()));
}

#[test]
fn a_write_before_the_removal_stays() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let g = a
        .write(&ming, 0, vec![give(&mom, &WRITE, node(top))])
        .unwrap();
    let mut b = copy_backwards(&a);
    let w = b
        .write(&mom, 0, vec![create(top, "from-mom", b"hi")])
        .unwrap();
    a.insert(vec![w]).unwrap();
    a.write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();
    assert_eq!(a.lookup("from-mom").len(), 1);
}

#[test]
fn two_managers_who_take_each_other_at_the_same_time_both_lose_and_the_owner_stays() {
    let (ming, mom, dad) = (key(1), key(2), key(3));
    let manage = [
        Permission::AccessGive,
        Permission::AccessTake,
        Permission::FilesCreate,
    ];
    let (mut a, _) = Log::create(who(&ming), &ming, 0, 1);
    let top = a.top();
    let all = node(top);
    let e = a
        .write(
            &ming,
            0,
            vec![
                give(&mom, &manage, all.clone()),
                give(&dad, &manage, all.clone()),
            ],
        )
        .unwrap();
    let (to_mom, to_dad) = (
        first(&e),
        Id {
            entry: e.hash(),
            index: 1,
        },
    );
    let mut b = copy_backwards(&a);
    let x = a.write(&mom, 0, vec![Act::Take { grant: to_dad }]).unwrap();
    let y = b.write(&dad, 0, vec![Act::Take { grant: to_mom }]).unwrap();
    a.insert(vec![y]).unwrap();
    b.insert(vec![x]).unwrap();
    assert_eq!(a.digest(), b.digest());
    assert!(!a.may(who(&mom), Permission::FilesCreate, &all));
    assert!(!a.may(who(&dad), Permission::FilesCreate, &all));
    assert!(a.may(who(&ming), Permission::FilesCreate, &all));
    a.write(&ming, 0, vec![create(top, "still-here", b"")])
        .unwrap();
}

fn group(space: &mut Log, by: &SecretKey, owner: Principal) -> Id {
    first(&space.write(by, 0, vec![Act::Group { owner }]).unwrap())
}

fn add(space: &mut Log, by: &SecretKey, to: Principal, group: Id) -> Id {
    first(
        &space
            .write(
                by,
                0,
                vec![Act::Give {
                    to,
                    effect: Effect::Allow,
                    permissions: vec![Permission::Member],
                    on: Resource::Group(group),
                }],
            )
            .unwrap(),
    )
}

#[test]
fn a_grant_to_a_group_is_for_everyone_in_it() {
    let (ming, mom, dad) = (key(1), key(2), key(3));
    let (mut space, _) = Log::create(who(&ming), &ming, 0, 1);
    let family = group(&mut space, &ming, who(&ming));
    let to_mom = add(&mut space, &ming, who(&mom), family);
    space
        .write(
            &ming,
            0,
            vec![Act::Give {
                to: Principal::Group(family),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead],
                on: node(space.top()),
            }],
        )
        .unwrap();
    let photos = node(space.top());
    assert!(space.may(who(&mom), Permission::FilesRead, &photos));
    assert!(!space.may(who(&dad), Permission::FilesRead, &photos));
    add(&mut space, &ming, who(&dad), family);
    assert!(space.may(who(&dad), Permission::FilesRead, &photos));
    space
        .write(&ming, 0, vec![Act::Take { grant: to_mom }])
        .unwrap();
    assert!(!space.is_in(who(&mom), family));
    assert!(!space.may(who(&mom), Permission::FilesRead, &photos));
}

#[test]
fn a_group_owned_by_a_group_is_managed_by_its_members() {
    let (ming, mom, ann) = (key(1), key(2), key(3));
    let (mut space, _) = Log::create(who(&ming), &ming, 0, 1);
    let parents = group(&mut space, &ming, who(&ming));
    add(&mut space, &ming, who(&mom), parents);
    // Mom is in "parents", which owns "family": she manages "family".
    let family = group(&mut space, &mom, Principal::Group(parents));
    add(&mut space, &mom, who(&ann), family);
    assert!(space.is_in(who(&ann), family));
    // Ann is in "family" but does not manage it.
    space
        .write(
            &ann,
            0,
            vec![Act::Give {
                to: who(&key(4)),
                effect: Effect::Allow,
                permissions: vec![Permission::Member],
                on: Resource::Group(family),
            }],
        )
        .unwrap_err();
}

#[test]
fn groups_in_groups_and_cycles() {
    let (ming, ann, stranger) = (key(1), key(2), key(9));
    let (mut space, _) = Log::create(who(&ming), &ming, 0, 1);
    let a = group(&mut space, &ming, who(&ming));
    let b = group(&mut space, &ming, who(&ming));
    add(&mut space, &ming, Principal::Group(b), a);
    add(&mut space, &ming, Principal::Group(a), b);
    add(&mut space, &ming, who(&ann), b);
    assert!(space.is_in(who(&ann), a), "Ann is in b, which is in a");
    assert!(!space.is_in(who(&stranger), a), "the cycle gives nothing");
}

/// A person: a DID log with one rotation key and a signing key.
struct Person {
    rotation: SecretKey,
    ops: Vec<fileos_id::Op>,
    signing: SecretKey,
}

impl Person {
    fn new(n: u8) -> Self {
        let rotation = key(n);
        let signing = key(n + 100);
        let genesis = fileos_id::Op::genesis(Self::state(&rotation, &signing), &rotation).unwrap();
        Self {
            rotation,
            ops: vec![genesis],
            signing,
        }
    }

    fn state(rotation: &SecretKey, signing: &SecretKey) -> fileos_id::State {
        fileos_id::State {
            rotation_keys: vec![fileos_id::did_key(rotation.public())],
            verification_methods: [(
                fileos_id::SIGNING_METHOD.to_string(),
                fileos_id::did_key(signing.public()),
            )]
            .into(),
            ..fileos_id::State::default()
        }
    }

    fn did(&self) -> String {
        self.ops[0].did()
    }

    fn principal(&self) -> Principal {
        Principal::Identity(self.ops[0].hash())
    }

    /// A vouch that `node` is a node of this person.
    fn vouch(&self, node: &SecretKey) -> Act {
        let cert = fileos_id::NodeCert::sign(&self.did(), &self.signing, node.public());
        Act::Vouch {
            ops: self
                .ops
                .iter()
                .map(|o| fileos_core::Bytes(o.to_bytes()))
                .collect(),
            cert: fileos_core::Bytes(cert.to_bytes()),
        }
    }

    /// The revocation of `node`.
    fn unvouch(&self, node: &SecretKey) -> Act {
        let r = fileos_id::NodeRevocation::sign(&self.did(), &self.signing, node.public());
        Act::Unvouch {
            revocation: fileos_core::Bytes(r.to_bytes()),
        }
    }

    /// A new signing key, as after a phone was lost.
    fn new_signing_key(&mut self, n: u8) {
        self.signing = key(n);
        let prev = self.ops.last().unwrap().hash();
        let op = fileos_id::Op::sign(
            fileos_id::Change::Update(Self::state(&self.rotation, &self.signing)),
            Some(prev),
            &self.rotation,
        );
        self.ops.push(op);
    }
}

#[test]
fn a_grant_to_a_person_is_for_every_node_of_that_person() {
    let mom = key(1);
    let mut ming = Person::new(10);
    let (laptop, phone, stranger) = (key(20), key(21), key(22));
    let (mut space, _) = Log::create(who(&mom), &mom, 0, 1);
    space
        .write(
            &mom,
            0,
            vec![Act::Give {
                to: ming.principal(),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead, Permission::FilesCreate],
                on: node(space.top()),
            }],
        )
        .unwrap();
    let all = node(space.top());
    assert!(!space.may(who(&laptop), Permission::FilesRead, &all));

    // Anyone may write a vouch: it proves itself.
    space.write(&mom, 0, vec![ming.vouch(&laptop)]).unwrap();
    space.write(&laptop, 0, vec![ming.vouch(&phone)]).unwrap();
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    assert!(space.may(who(&phone), Permission::FilesRead, &all));
    assert!(!space.may(who(&stranger), Permission::FilesRead, &all));
    space
        .write(&phone, 0, vec![create(space.top(), "from-phone", b"hi")])
        .unwrap();

    // A certificate signed by someone else is not taken.
    let fake = fileos_id::NodeCert::sign(&ming.did(), &stranger, stranger.public());
    space
        .write(
            &stranger,
            0,
            vec![Act::Vouch {
                ops: ming
                    .ops
                    .iter()
                    .map(|o| fileos_core::Bytes(o.to_bytes()))
                    .collect(),
                cert: fileos_core::Bytes(fake.to_bytes()),
            }],
        )
        .unwrap_err();

    // A new signing key ends the old certificates: the phone was lost.
    ming.new_signing_key(30);
    space.write(&laptop, 0, vec![ming.vouch(&laptop)]).unwrap();
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    assert!(!space.may(who(&phone), Permission::FilesRead, &all));
    space
        .write(&phone, 0, vec![create(space.top(), "after", b"x")])
        .unwrap_err();

    // It all stays after compaction.
    space.checkpoint(&mom, 1, Retention::default()).unwrap();
    assert!(space.base().is_some());
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    assert!(!space.may(who(&phone), Permission::FilesRead, &all));
    let fresh = Log::from_snapshot(space.base().unwrap().clone()).unwrap();
    assert!(fresh.may(who(&laptop), Permission::FilesRead, &all));
    assert!(!fresh.may(who(&phone), Permission::FilesRead, &all));
    assert_eq!(fresh.digest(), space.digest());
}

#[test]
fn what_a_node_writes_at_the_same_time_as_its_unvouch_has_no_effect() {
    let mom = key(1);
    let ming = Person::new(10);
    let (laptop, vps) = (key(20), key(21));
    let (mut space, _) = Log::create(who(&mom), &mom, 0, 1);
    let top = space.top();
    space
        .write(
            &mom,
            0,
            vec![Act::Give {
                to: ming.principal(),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead, Permission::FilesCreate],
                on: node(top),
            }],
        )
        .unwrap();
    space
        .write(&mom, 0, vec![ming.vouch(&laptop), ming.vouch(&vps)])
        .unwrap();
    // The VPS writes while the laptop takes it out, at the same time.
    let mut other = copy_backwards(&space);
    let late = other
        .write(&vps, 1, vec![create(top, "after", b"x")])
        .unwrap();
    space.write(&laptop, 1, vec![ming.unvouch(&vps)]).unwrap();
    space.insert(vec![late.clone()]).unwrap();
    assert_eq!(space.lookup("after").len(), 0, "strong removal");
    assert!(space.rejected().contains_key(&late.hash()));
    // The same, in the other order.
    other.insert(space.entries()).unwrap();
    assert_eq!(other.lookup("after").len(), 0);
    assert_eq!(other.digest(), space.digest());
}

#[test]
fn missing_content_is_requested_again_when_a_peer_returns() {
    struct Empty;

    impl Contents for Empty {
        fn has(&self, _: Hash) -> bool {
            false
        }
        fn get(&self, _: Hash) -> Option<Vec<u8>> {
            None
        }
    }

    let owner = SecretKey::from_seed(&[7; 32]);
    let source = owner.public();
    let (mut space, genesis) = Log::create(Principal::Key(source), &owner, 1, 2);
    let item = space
        .write(&owner, 2, vec![create(space.top(), "file", b"bytes")])
        .unwrap();
    let hash = Hash::of(b"bytes");
    let id = space.id();
    let mut follower = Node::new(SecretKey::from_seed(&[8; 32]), 3);
    follower.connected(source);
    follower.follow(id);
    let step = follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![genesis, item],
        },
        &Empty,
    );
    assert!(step.out.contains(&(source, Msg::WantContent(hash))));

    follower.disconnected(source);
    follower.connected(source);
    let offer = Msg::Have(vec![(id, space.lengths())]);
    let step = follower.receive(source, offer, &Empty);
    assert!(step.out.contains(&(source, Msg::WantContent(hash))));
    follower.content_failed(source, hash);
    assert!(
        follower
            .retry_contents(&Empty)
            .out
            .contains(&(source, Msg::WantContent(hash)))
    );
}

#[test]
fn one_device_is_taken_back_and_the_others_keep_access() {
    let mom = key(1);
    let ming = Person::new(10);
    let (laptop, phone) = (key(20), key(21));
    let (mut space, _) = Log::create(who(&mom), &mom, 0, 1);
    space
        .write(
            &mom,
            0,
            vec![Act::Give {
                to: ming.principal(),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead],
                on: node(space.top()),
            }],
        )
        .unwrap();
    space
        .write(&mom, 0, vec![ming.vouch(&laptop), ming.vouch(&phone)])
        .unwrap();
    let all = node(space.top());
    assert!(space.may(who(&phone), Permission::FilesRead, &all));

    // A revocation signed by someone else is not taken.
    let fake = fileos_id::NodeRevocation::sign(&ming.did(), &mom, phone.public());
    space
        .write(
            &mom,
            0,
            vec![Act::Unvouch {
                revocation: fileos_core::Bytes(fake.to_bytes()),
            }],
        )
        .unwrap_err();

    space.write(&laptop, 0, vec![ming.unvouch(&phone)]).unwrap();
    assert!(!space.may(who(&phone), Permission::FilesRead, &all));
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    // The old certificate does not bring it back.
    space.write(&phone, 0, vec![ming.vouch(&phone)]).unwrap();
    assert!(!space.may(who(&phone), Permission::FilesRead, &all));

    space.checkpoint(&mom, 1, Retention::default()).unwrap();
    assert!(space.base().is_some());
    let fresh = Log::from_snapshot(space.base().unwrap().clone()).unwrap();
    let mut fresh2 = fresh.clone();
    fresh2.write(&mom, 2, vec![ming.vouch(&phone)]).unwrap();
    assert!(!fresh2.may(who(&phone), Permission::FilesRead, &all));
    assert!(fresh.may(who(&laptop), Permission::FilesRead, &all));
}

/// A content store with nothing in it.
struct NoContents;

impl Contents for NoContents {
    fn has(&self, _: Hash) -> bool {
        false
    }
    fn get(&self, _: Hash) -> Option<Vec<u8>> {
        None
    }
}

/// Says if `step` asks `peer` for the whole space `id`.
fn wants_whole(step: &Step, peer: PublicKey, id: Hash) -> bool {
    step.out.contains(&(peer, Msg::Want(id)))
}

/// The hashes that `step` asks `peer` for in the space `id`.
fn wanted_entries(step: &Step, peer: PublicKey, id: Hash) -> Vec<Hash> {
    step.out
        .iter()
        .filter_map(|(to, m)| match m {
            Msg::WantEntries { log, hashes } if *to == peer && *log == id => Some(hashes.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn an_entry_that_waits_for_ever_asks_for_its_parents_by_hash_once() {
    let owner = key(7);
    let source = owner.public();
    let (space, genesis) = Log::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let mut follower = Node::new(key(8), 3);
    follower.connected(source);
    follower.follow(id);
    follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![genesis],
        },
        &NoContents,
    );

    // Anyone can sign an entry that comes after an entry no one has.
    let nothing = Hash::of(b"nothing");
    let forged = Entry::sign(
        Some(id),
        0,
        None,
        vec![nothing],
        3,
        &[create(space.top(), "x", b"x")],
        &key(9),
    );
    let step = follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![forged.clone()],
        },
        &NoContents,
    );
    assert_eq!(wanted_entries(&step, source, id), vec![nothing]);
    assert!(!wants_whole(&step, source, id));

    // It is not asked for again, and never for the whole space.
    let step = follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![forged],
        },
        &NoContents,
    );
    assert_eq!(wanted_entries(&step, source, id), Vec::<Hash>::new());
    assert!(!wants_whole(&step, source, id));

    // Many of them: the node asks for no more than the limit.
    let many: Vec<Entry> = (0..200u32)
        .map(|n| {
            Entry::sign(
                Some(id),
                0,
                None,
                vec![Hash::of(&n.to_le_bytes())],
                3,
                &[create(space.top(), "x", b"x")],
                &key(10),
            )
        })
        .collect();
    let step = follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: many,
        },
        &NoContents,
    );
    assert!(wanted_entries(&step, source, id).len() <= sync::WANT_ENTRIES_MAX);
    assert!(follower.asked_entries() <= sync::WANT_ENTRIES_MAX);
    assert!(!wants_whole(&step, source, id));
}

#[test]
fn what_was_asked_by_hash_is_forgotten_when_it_comes() {
    let owner = key(7);
    let source = owner.public();
    let (mut space, genesis) = Log::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let one = space
        .write(&owner, 2, vec![create(space.top(), "a", b"a")])
        .unwrap();
    let two = space
        .write(&owner, 3, vec![create(space.top(), "b", b"b")])
        .unwrap();
    let mut follower = Node::new(key(8), 3);
    follower.connected(source);
    follower.follow(id);
    follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![genesis],
        },
        &NoContents,
    );

    // `two` comes first: the node asks for `one`, which it comes after.
    let step = follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![two],
        },
        &NoContents,
    );
    assert_eq!(wanted_entries(&step, source, id), vec![one.hash()]);
    assert_eq!(follower.asked_entries(), 1);

    // When `one` comes, nothing is lacking and nothing is kept.
    follower.receive(
        source,
        Msg::Entries {
            log: id,
            entries: vec![one],
        },
        &NoContents,
    );
    assert_eq!(follower.asked_entries(), 0);
    assert_eq!(follower.log(id).unwrap().lengths()[&source], 3);
}

#[test]
fn entries_asked_for_by_hash_go_only_to_a_node_that_may_keep_the_space() {
    let owner = key(7);
    let reader = key(8);
    let (mut space, _) = Log::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let item = space
        .write(&owner, 2, vec![create(space.top(), "a", b"a")])
        .unwrap();
    space
        .write(
            &owner,
            3,
            vec![give(&reader, &[Permission::FilesRead], node(space.top()))],
        )
        .unwrap();
    let mut node = Node::new(owner, 4);
    node.insert(space);
    let ask = Msg::WantEntries {
        log: id,
        hashes: vec![item.hash(), Hash::of(b"nothing")],
    };

    let step = node.receive(reader.public(), ask.clone(), &NoContents);
    assert_eq!(
        step.out,
        vec![(
            reader.public(),
            Msg::Entries {
                log: id,
                entries: vec![item],
            }
        )]
    );
    let step = node.receive(key(9).public(), ask, &NoContents);
    assert_eq!(step.out, Vec::new());
}

/// The hashes of the entries that a node with `space` sends to its owner
/// in answer to a Have with `logs`.
fn sent_for_have(space: &Log, logs: BTreeMap<PublicKey, u64>) -> Vec<Hash> {
    let Principal::Key(owner) = space.owner() else {
        unreachable!("the test spaces are owned by keys")
    };
    let mut node = Node::new(key(8), 4);
    node.insert(space.clone());
    node.connected(owner);
    node.receive(owner, Msg::Have(vec![(space.id(), logs)]), &NoContents)
        .out
        .into_iter()
        .filter_map(|(_, m)| match m {
            Msg::Entries { entries, .. } => Some(entries),
            _ => None,
        })
        .flatten()
        .map(|e| e.hash())
        .collect()
}

#[test]
fn heads_go_with_have_only_at_numbers_the_peer_has() {
    let owner = key(7);
    let (mut space, _) = Log::create(who(&owner), &owner, 1, 2);
    let one = space
        .write(&owner, 2, vec![create(space.top(), "a", b"a")])
        .unwrap();

    // A peer with every number gets the head again: it may have another
    // entry at that number.
    assert_eq!(sent_for_have(&space, space.lengths()), vec![one.hash()]);
    // A peer that lacks it by number gets it once.
    let mut logs = space.lengths();
    logs.insert(owner.public(), 1);
    assert_eq!(sent_for_have(&space, logs), vec![one.hash()]);

    // Many heads: no more than the limit go on top of the numbers.
    for n in 0..100u8 {
        let other = Entry::sign(
            Some(space.id()),
            0,
            None,
            vec![one.hash()],
            3,
            &[create(space.top(), "x", b"x")],
            &key(100 + n),
        );
        space.insert(vec![other]).unwrap();
    }
    assert!(space.heads().len() > sync::HEADS_MAX);
    assert!(sent_for_have(&space, space.lengths()).len() <= sync::HEADS_MAX);
}

/// Ana writes `s` offline while the owner makes a checkpoint, so `s` is
/// stale. She takes the checkpoint and writes its acts again (`r`). The
/// owner gets both and makes more checkpoints: each becomes the base, on
/// every node, and `s` is not kept.
#[test]
fn a_stale_entry_does_not_stop_later_compactions() {
    let (owner, ana) = (key(1), key(2));
    let (mut log, genesis) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    let mut every = vec![
        genesis.clone(),
        log.write(&owner, 1, vec![give(&ana, &WRITE, node(top))])
            .unwrap(),
    ];
    let mut anas = log.clone();
    let s = anas.write(&ana, 2, vec![create(top, "s", b"s")]).unwrap();
    every.push(s.clone());
    let c1 = log.checkpoint(&owner, 3, Retention::default()).unwrap();
    every.push(c1.clone());
    anas.insert(vec![c1]).unwrap();
    let stale = anas.take_stale(ana.public());
    assert_eq!(stale.len(), 1);
    let (time, acts) = stale.into_iter().next().unwrap();
    let r = anas.write(&ana, time, acts).unwrap();
    every.push(r.clone());
    // A node of the owner that gets `s` first makes a checkpoint (`s`,
    // stale, goes), and gets `r` only then: `r` comes in, made at the same
    // time as that checkpoint, so stale too. It stands for its number only
    // when asking: peers still send entries at that number.
    let mut other = log.clone();
    other.insert(vec![s.clone()]).unwrap();
    other.checkpoint(&owner, 4, Retention::default()).unwrap();
    assert!(!other.has(s.hash()));
    other.insert(vec![r.clone()]).unwrap();
    assert!(other.has(r.hash()));
    assert!(other.rejected().contains_key(&r.hash()));
    assert_eq!(other.lengths().get(&ana.public()), None);
    assert_eq!(
        other.lengths_with_waiting().get(&ana.public()),
        Some(&(r.header.seq + 1))
    );
    log.insert(vec![s.clone(), r.clone()]).unwrap();
    assert!(log.matches_full_work_out());
    // `s` sent back does not make Ana write its acts again.
    anas.insert(vec![s.clone()]).unwrap();
    assert_eq!(anas.take_stale(ana.public()), Vec::<(u64, Vec<Act>)>::new());
    let c2 = log.checkpoint(&owner, 4, Retention::default()).unwrap();
    every.push(c2.clone());
    assert_eq!(
        log.base().unwrap().checkpoint.hash(),
        c2.hash(),
        "c2 is the base"
    );
    assert!(!log.has(s.hash()), "s is not kept");
    let more = log.write(&owner, 5, vec![create(top, "t", b"t")]).unwrap();
    every.push(more);
    let c3 = log.checkpoint(&owner, 6, Retention::default()).unwrap();
    every.push(c3.clone());
    assert_eq!(
        log.base().unwrap().checkpoint.hash(),
        c3.hash(),
        "c3 is the base"
    );
    // Every kind of node: Ana's, one batch, one by one, from the snapshot.
    anas.insert(log.entries()).unwrap();
    let _ = anas.insert(every[4..].to_vec());
    let mut batch = Log::from_genesis(&genesis).unwrap();
    batch.insert(every[1..].to_vec()).unwrap();
    let mut one_by_one = Log::from_genesis(&genesis).unwrap();
    for e in &every[1..] {
        one_by_one.insert(vec![e.clone()]).unwrap();
    }
    let mut fresh = Log::from_snapshot(log.base().unwrap().clone()).unwrap();
    fresh.insert(every[1..].to_vec()).unwrap();
    for (name, n) in [
        ("ana", &anas),
        ("batch", &batch),
        ("one by one", &one_by_one),
        ("fresh", &fresh),
    ] {
        assert_eq!(
            n.base().map(|b| b.checkpoint.hash()),
            Some(c3.hash()),
            "{name}: c3 is the base"
        );
        assert_eq!(n.digest(), log.digest(), "{name}");
        assert_eq!(n.rejected(), &BTreeMap::new(), "{name}");
    }
}

/// An entry that waited for another comes in with it: the node sends both
/// on, and takes the time of both.
#[test]
fn entries_that_waited_are_sent_on_when_they_come_in() {
    let owner = key(7);
    let (mut space, _) = Log::create(who(&owner), &owner, 1, 2);
    let mut node = Node::new(key(8), 4);
    node.insert(space.clone());
    let one = space
        .write(&owner, 2, vec![create(space.top(), "a", b"a")])
        .unwrap();
    let two = space
        .write(&owner, 3_000, vec![create(space.top(), "b", b"b")])
        .unwrap();
    let from = key(9).public();
    node.connected(owner.public());
    node.connected(from);
    let entries = |log: Hash, entries: Vec<Entry>| Msg::Entries { log, entries };
    let step = node.receive(from, entries(space.id(), vec![two.clone()]), &NoContents);
    assert!(
        !step
            .out
            .iter()
            .any(|(_, m)| matches!(m, Msg::Entries { .. }))
    );
    let step = node.receive(from, entries(space.id(), vec![one.clone()]), &NoContents);
    let sent: Vec<Hash> = step
        .out
        .into_iter()
        .filter(|(to, _)| *to == owner.public())
        .filter_map(|(_, m)| match m {
            Msg::Entries { entries, .. } => Some(entries),
            _ => None,
        })
        .flatten()
        .map(|e| e.hash())
        .collect();
    assert!(
        sent.contains(&one.hash()) && sent.contains(&two.hash()),
        "{sent:?}"
    );
    assert!(node.last_time() >= 3_000);
}

/// Ana writes `s` offline while the owner makes a checkpoint `c1`, and
/// takes `c1`. Gives (owner, Ana, the owner's log with `s` stale in it,
/// Ana's log with `s` dropped and its acts put on top again as `r`, `s`,
/// `r`).
fn stale_s() -> (SecretKey, SecretKey, Log, Log, Entry, Entry) {
    let (owner, ana) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    log.write(&owner, 1, vec![give(&ana, &WRITE, node(top))])
        .unwrap();
    let mut anas = log.clone();
    let s = anas.write(&ana, 2, vec![create(top, "s", b"s")]).unwrap();
    let c1 = log.checkpoint(&owner, 3, Retention::default()).unwrap();
    anas.insert(vec![c1]).unwrap();
    let (time, acts) = anas.take_stale(ana.public()).remove(0);
    let r = anas.write(&ana, time, acts).unwrap();
    log.insert(vec![s.clone()]).unwrap();
    assert!(log.rejected().contains_key(&s.hash()), "s is stale");
    (owner, ana, log, anas, s, r)
}

/// An entry after a stale entry (which no honest node writes) has no
/// effect on any node: one that has the stale entry, one that dropped it,
/// and one that started from the snapshot and never had it.
#[test]
fn an_entry_after_a_stale_one_has_no_effect_on_any_node() {
    let (_, ana, log, anas, s, _) = stale_s();
    let top = log.top();
    let forged = Entry::sign(
        Some(log.id()),
        s.header.seq + 1,
        Some(s.hash()),
        vec![log.base().unwrap().checkpoint.hash()],
        5,
        &[create(top, "f", b"f")],
        &ana,
    );
    let mut fresh = Log::from_snapshot(log.base().unwrap().clone()).unwrap();
    let mut nodes = [log, anas, fresh.clone()];
    for n in &mut nodes {
        let _ = n.insert(vec![forged.clone()]);
        assert!(n.matches_full_work_out());
        assert!(
            n.files().iter().all(|f| f.versions[0].name != "f"),
            "f has no effect"
        );
        assert!(!n.has(forged.hash()) || n.rejected().contains_key(&forged.hash()));
    }
    let _ = fresh.insert(vec![forged]);
    assert_eq!(nodes[0].digest(), nodes[2].digest());
}

/// A stale entry does not stand for its number: a node that has `s`, and
/// gets nothing more from Ana, still gets `r`, which Ana wrote at the same
/// number on top.
#[test]
fn an_entry_at_the_number_of_a_stale_one_still_comes() {
    let (_, ana, mut log, anas, _, r) = stale_s();
    let missing = anas.missing(&log.lengths());
    assert!(missing.iter().any(|e| e.hash() == r.hash()), "r is sent");
    log.insert(missing).unwrap();
    assert!(log.has(r.hash()));
    assert!(!log.rejected().contains_key(&r.hash()));
    assert_eq!(log.digest(), anas.digest());
    let _ = ana;
}

/// Ana writes `s` and then `t` before she has the checkpoint. A node that
/// dropped `s` drops `t` too when it comes (it is stale as well), and then
/// asks for neither again: nodes do not send them back and forth.
#[test]
fn an_entry_after_a_dropped_stale_one_is_dropped_too() {
    let (owner, ana) = (key(1), key(2));
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    log.write(&owner, 1, vec![give(&ana, &WRITE, node(top))])
        .unwrap();
    let mut anas = log.clone();
    let s = anas.write(&ana, 2, vec![create(top, "s", b"s")]).unwrap();
    let t = anas.write(&ana, 3, vec![create(top, "t", b"t")]).unwrap();
    let mut other = log.clone();
    let c1 = log.checkpoint(&owner, 4, Retention::default()).unwrap();
    other.insert(vec![s.clone()]).unwrap();
    other.insert(vec![c1]).unwrap();
    assert!(!other.has(s.hash()), "s is dropped");
    let mut log = other;
    log.insert(vec![t.clone()]).unwrap();
    assert!(!log.has(t.hash()), "t is dropped");
    assert_eq!(log.lacking(), std::collections::BTreeSet::new());
    assert_eq!(
        log.lengths_with_waiting().get(&ana.public()),
        Some(&(t.header.seq + 1)),
        "had: no need to ask for it again"
    );
    assert!(log.local_state().stale.iter().any(|d| d.0 == t.hash()));
}

/// Ana writes `s` while the owner makes `c1`. Bob, without `c1`, writes
/// `w`; Ana gets `w` and writes `t` (after `s` and `w`) and then `u`. All
/// are stale. A node that has every entry, a node that dropped `s` before
/// the rest came (in both orders of `w` and `t`), and a node from the
/// snapshot agree, and none of them waits for an entry.
#[test]
fn entries_after_stale_ones_resolve_on_every_node_in_every_order() {
    let (owner, ana, bob) = (key(1), key(2), key(3));
    let (mut log, _) = Log::create(who(&owner), &owner, 0, 1);
    let top = log.top();
    log.write(
        &owner,
        1,
        vec![give(&ana, &WRITE, node(top)), give(&bob, &WRITE, node(top))],
    )
    .unwrap();
    let before = log.clone();
    let mut anas = before.clone();
    let s = anas.write(&ana, 2, vec![create(top, "s", b"s")]).unwrap();
    let mut bobs = before.clone();
    let w = bobs.write(&bob, 3, vec![create(top, "w", b"w")]).unwrap();
    let c1 = log.checkpoint(&owner, 4, Retention::default()).unwrap();
    anas.insert(vec![w.clone()]).unwrap();
    let t = anas.write(&ana, 5, vec![create(top, "t", b"t")]).unwrap();
    assert!(t.header.parents().any(|p| p == w.hash()), "t is after w");
    let u = anas.write(&ana, 6, vec![create(top, "u", b"u")]).unwrap();
    let rest = [
        vec![w.clone(), t.clone(), u.clone()],
        vec![t.clone(), w.clone(), u.clone()],
    ];
    let quiet = |l: &Log, what: &str| {
        assert!(l.matches_full_work_out(), "{what}");
        assert_eq!(l.lacking(), std::collections::BTreeSet::new(), "{what}");
        assert_eq!(l.waiting_entries().count(), 0, "{what}");
        for e in [&s, &w, &t, &u] {
            assert!(
                !l.has(e.hash()) || l.rejected().contains_key(&e.hash()),
                "{what}: no effect"
            );
        }
    };
    for rest in rest {
        // The owner had `c1` first; the rest comes after it, one by one.
        let mut owners = log.clone();
        for e in std::iter::once(s.clone()).chain(rest.clone()) {
            let _ = owners.insert(vec![e]);
        }
        quiet(&owners, "the owner");
        // A node with every entry before `c1`, which comes last.
        let mut full = before.clone();
        let _ = full.insert(vec![s.clone()]);
        let _ = full.insert(rest.clone());
        let _ = full.insert(vec![c1.clone()]);
        quiet(&full, "a full node");
        // F: `s`, then `c1` (`s` is dropped), then the rest one by one.
        let mut f = before.clone();
        f.insert(vec![s.clone()]).unwrap();
        f.insert(vec![c1.clone()]).unwrap();
        for e in rest.clone() {
            let _ = f.insert(vec![e]);
        }
        quiet(&f, "F");
        // A node from the snapshot, which gets what the owner has.
        let mut fresh = Log::from_snapshot(log.base().unwrap().clone()).unwrap();
        let _ = fresh.insert(owners.entries());
        quiet(&fresh, "a node from the snapshot");
        for other in [&full, &f, &fresh] {
            assert_eq!(other.digest(), owners.digest());
        }
    }
}
