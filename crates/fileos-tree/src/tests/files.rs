// SPDX-License-Identifier: AGPL-3.0-only

//! Files, dirs, names, the trash, conflicts and quotas.

use super::*;
use crate::entry::{DeleteStale, NameTaken, StaleWrite, WriteToTrashed};

fn write(file: Id, base: Option<Id>, bytes: &[u8]) -> Act {
    Act::Write {
        file,
        base,
        content: Content::of(bytes),
    }
}

fn names(j: &Journal, dir: Id) -> Vec<String> {
    j.state
        .children(&dir)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

#[test]
fn bad_changes_are_refused_with_a_reason() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let f = put(&mut j, &admin, top, "f");
    for name in ["", ".", "..", "a/b", "a\0b"] {
        assert_eq!(
            j.take(&admin, &[create(FileKind::File, top, name, None)]),
            Err(Refusal::BadName),
            "{name:?}"
        );
    }
    assert_eq!(
        j.take(&admin, &[create(FileKind::File, f, "x", None)]),
        Err(Refusal::NotADir)
    );
    assert!(matches!(
        j.take(
            &admin,
            &[create(FileKind::Dir, top, "d", Some(Content::of(b"x")))]
        ),
        Err(Refusal::BadForm(_))
    ));
    assert_eq!(
        j.take(&admin, &[create(FileKind::File, id(9, 9), "x", None)]),
        Err(Refusal::NotThere { id: id(9, 9) })
    );
    assert_eq!(
        j.take(&admin, &[write(top, None, b"x")]),
        Err(Refusal::IsADir)
    );
    assert_eq!(j.take(&admin, &[mv(f, top, f, "g")]), Err(Refusal::NotADir));
    assert_eq!(
        j.take(&admin, &[mv(id(9, 9), top, top, "g")]),
        Err(Refusal::NotThere { id: id(9, 9) })
    );
    assert!(matches!(j.take(&admin, &[]), Err(Refusal::BadForm(_))));
    // A key that is not a device and has no grant is not known.
    assert_eq!(
        j.take(&key(50), &[create(FileKind::File, top, "x", None)]),
        Err(Refusal::UnknownDevice)
    );
    // A change for a grant needs its permissions, and the reason says
    // which.
    let (_, ann) = j.person(2, "Ann");
    assert_eq!(
        j.take(&ann, &[create(FileKind::File, top, "x", None)]),
        Err(Refusal::Denied {
            permission: Permission::FilesCreate,
            on: top
        })
    );
    // Every refusal is a record: the numbers go on.
    let n = j.state.last_number(&ann.public());
    assert_eq!(n, 1);
}

#[test]
fn a_move_keeps_the_id_and_moves_out_of_a_grant_on_a_dir() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom, _) = j.person(2, "Mom");
    let (chat, _) = j.person(3, "Chat");
    let y2026 = mkdir(&mut j, &admin, top, "2026");
    let best = mkdir(&mut j, &admin, top, "best");
    let cat = put(&mut j, &admin, y2026, "cat.jpg");
    j.take(
        &admin,
        &[
            give(Principal::Account(mom), &[Permission::FilesRead], y2026),
            give(Principal::Account(chat), &[Permission::FilesRead], cat),
        ],
    )
    .unwrap();
    let (mom, chat) = (Principal::Account(mom), Principal::Account(chat));
    assert!(j.state.may_read(&mom, &cat));
    assert!(j.state.may_read(&chat, &cat));
    assert!(!j.state.may_read(&mom, &best));

    let effects = j.take(&admin, &[mv(cat, y2026, best, "cat.jpg")]).unwrap();
    assert_eq!(j.state.paths(&cat), [vec!["best", "cat.jpg"]]);
    assert!(!j.state.may_read(&mom, &cat), "the file left the dir");
    assert!(
        j.state.may_read(&chat, &cat),
        "a grant on a file follows it"
    );
    let touch = &effects.touched[0];
    assert_eq!(touch.node, cat);
    assert_eq!(touch.before, Some((y2026, "cat.jpg".into())));
    assert_eq!(touch.after, Some((best, "cat.jpg".into())));
    assert_eq!(touch.above_before, [y2026, top]);
    assert_eq!(touch.above_after, [best, top]);
    assert_eq!(j.state.changed(&y2026), Some(j.records.last().unwrap().pos));

    // A rename in the same dir is a move too.
    j.take(&admin, &[mv(cat, best, best, "kitty.jpg")]).unwrap();
    assert_eq!(j.state.paths(&cat), [vec!["best", "kitty.jpg"]]);
    assert_eq!(j.state.lookup(&best, "cat.jpg"), None);
    assert_eq!(j.state.file(&cat).unwrap().id, cat);
}

#[test]
fn a_grant_on_a_dir_is_not_a_grant_on_a_dir_whose_name_starts_the_same() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom, _) = j.person(2, "Mom");
    let y2026 = mkdir(&mut j, &admin, top, "2026");
    let y2026x = mkdir(&mut j, &admin, top, "2026x");
    let a = put(&mut j, &admin, y2026x, "a");
    j.take(
        &admin,
        &[give(
            Principal::Account(mom),
            &[Permission::FilesRead],
            y2026,
        )],
    )
    .unwrap();
    assert!(!j.state.may_read(&Principal::Account(mom), &a));
}

#[test]
fn a_reference_shows_a_file_and_gives_nothing() {
    let mut j = Journal::new();
    let (owner, top) = (key(1), j.top());
    let (bob_account, bob) = j.person(2, "Bob");
    let (eve_account, _) = j.person(3, "Eve");
    let private = mkdir(&mut j, &owner, top, "Private");
    let shared = mkdir(&mut j, &owner, top, "Shared");
    let cat = put(&mut j, &owner, private, "cat.jpg");
    let secret = put(&mut j, &owner, private, "secret");
    let every: Vec<Permission> = WRITE.into_iter().chain([Permission::AccessGive]).collect();
    j.take(
        &owner,
        &[
            give(
                Principal::Account(bob_account),
                &[Permission::FilesRead],
                cat,
            ),
            give(Principal::Account(bob_account), &every, shared),
        ],
    )
    .unwrap();
    // Bob may read the cat, so he may show it in his dir. It is still in
    // Private only.
    let effects = j
        .take(
            &bob,
            &[Act::Ref {
                dir: shared,
                child: cat,
                name: "cat.jpg".into(),
            }],
        )
        .unwrap();
    assert_eq!(effects.touched[0].node, shared, "the dir is touched");
    assert_eq!(j.state.children(&shared), [("cat.jpg".to_string(), cat)]);
    assert_eq!(
        j.state.paths(&cat),
        [vec!["Private", "cat.jpg"], vec!["Shared", "cat.jpg"]]
    );
    assert_eq!(j.state.parent(&cat), Some(private));
    assert_eq!(j.state.walk(&shared), [shared], "a walk takes places only");
    // It gives him no more than he had, and his grants on his dir give Eve
    // nothing on the cat.
    let bob_key = who(&bob);
    assert!(
        !j.state
            .may(&bob_key, Permission::FilesChange, &Resource::Node(cat))
    );
    assert!(
        !j.state
            .may(&bob_key, Permission::AccessGive, &Resource::Node(cat))
    );
    j.take(
        &bob,
        &[give(Principal::Account(eve_account), &every, shared)],
    )
    .unwrap();
    assert!(!j.state.may_read(&Principal::Account(eve_account), &cat));
    // A reference to a file he may not read is refused.
    assert_eq!(
        j.take(
            &bob,
            &[Act::Ref {
                dir: shared,
                child: secret,
                name: "secret".into(),
            }],
        ),
        Err(Refusal::Denied {
            permission: Permission::FilesRead,
            on: secret
        })
    );
    // The owner puts the cat in the trash: Bob still gets nothing more,
    // and may not move it or bring it back into his dir.
    j.take(
        &owner,
        &[Act::Delete {
            node: cat,
            from: private,
            base: Some(cat),
        }],
    )
    .unwrap();
    assert!(!j.state.in_tree(&cat));
    assert_eq!(
        j.take(&bob, &[mv(cat, private, shared, "cat.jpg")]),
        Err(Refusal::NotThere { id: cat })
    );
    assert_eq!(
        j.take(
            &bob,
            &[Act::Restore {
                node: cat,
                to: Some(shared)
            }]
        ),
        Err(Refusal::Denied {
            permission: Permission::FilesDelete,
            on: cat
        })
    );
    // Bob takes his reference away.
    j.take(
        &bob,
        &[Act::Unref {
            dir: shared,
            child: cat,
        }],
    )
    .unwrap();
    assert_eq!(j.state.children(&shared), []);
}

#[test]
fn a_move_needs_files_change_and_delete_is_not_change() {
    let mut j = Journal::new();
    let (owner, top) = (key(1), j.top());
    let (m, mallory) = j.person(2, "Mallory");
    let m = Principal::Account(m);
    let home = mkdir(&mut j, &owner, top, "Home");
    let hers = mkdir(&mut j, &owner, top, "Hers");
    let cat = put(&mut j, &owner, home, "cat.jpg");
    let x = mkdir(&mut j, &owner, home, "x");
    j.take(
        &owner,
        &[
            give(m, &[Permission::FilesDelete], home),
            give(m, &[Permission::FilesRead], cat),
            give(m, &[Permission::FilesRead], x),
            give(m, &WRITE, hers),
        ],
    )
    .unwrap();
    for node in [cat, x] {
        assert_eq!(
            j.take(&mallory, &[mv(node, home, hers, "n")]),
            Err(Refusal::Denied {
                permission: Permission::FilesChange,
                on: node
            })
        );
    }
    j.take(
        &owner,
        &[
            give(m, &[Permission::FilesChange], cat),
            give(m, &[Permission::FilesChange], x),
        ],
    )
    .unwrap();
    j.take(&mallory, &[mv(cat, home, hers, "cat.jpg")]).unwrap();
    j.take(&mallory, &[mv(x, home, hers, "x")]).unwrap();
    assert_eq!(j.state.parent(&cat), Some(hers));
    assert_eq!(j.state.parent(&x), Some(hers));
    // A move into a dir needs files.create there.
    assert_eq!(
        j.take(&mallory, &[mv(cat, hers, home, "cat.jpg")]),
        Err(Refusal::Denied {
            permission: Permission::FilesCreate,
            on: home
        })
    );
}

#[test]
fn a_move_needs_files_delete_on_the_old_dir() {
    let mut j = Journal::new();
    let (ann_account, ann) = j.person(2, "Ann");
    let (bob_account, bob) = j.person(3, "Bob");
    let (ann_home, bob_home) = (id(2, 1), id(3, 1));
    let ann_p = Principal::Account(ann_account);
    let bob_p = Principal::Account(bob_account);
    let f = put(&mut j, &ann, ann_home, "f");
    j.take(
        &ann,
        &[give(
            bob_p,
            &[Permission::FilesRead, Permission::FilesChange],
            f,
        )],
    )
    .unwrap();
    // Bob may change f, but he may not take it out of Ann's home.
    assert_eq!(
        j.take(&bob, &[mv(f, ann_home, bob_home, "f")]),
        Err(Refusal::Denied {
            permission: Permission::FilesDelete,
            on: ann_home
        })
    );
    // The `from` of the act does not matter: the dir f is in is checked.
    assert_eq!(
        j.take(&bob, &[mv(f, bob_home, bob_home, "f")]),
        Err(Refusal::Denied {
            permission: Permission::FilesDelete,
            on: ann_home
        })
    );
    assert_eq!(j.state.parent(&f), Some(ann_home));
    assert!(j.state.may_read(&ann_p, &f));
    assert!(
        j.state
            .may(&ann_p, Permission::FilesChange, &Resource::Node(f))
    );
    // A rename in the same dir is a change of f, and needs no more.
    j.take(&bob, &[mv(f, ann_home, ann_home, "g")]).unwrap();
    assert_eq!(j.state.lookup(&ann_home, "g"), Some(f));
    // With files.delete in Ann's home, Bob can move f to his home.
    j.take(&ann, &[give(bob_p, &[Permission::FilesDelete], ann_home)])
        .unwrap();
    j.take(&bob, &[mv(f, ann_home, bob_home, "f")]).unwrap();
    assert_eq!(j.state.parent(&f), Some(bob_home));
}

#[test]
fn one_change_cannot_put_a_file_or_dir_in_two_places() {
    let mut j = Journal::new();
    let (owner, top) = (key(1), j.top());
    let a = mkdir(&mut j, &owner, top, "a");
    let b = mkdir(&mut j, &owner, top, "b");
    let x = mkdir(&mut j, &owner, top, "x");
    let f = put(&mut j, &owner, top, "f");
    for child in [x, f] {
        let refused = j.take(&owner, &[mv(child, top, a, "c"), mv(child, top, b, "c")]);
        assert!(matches!(refused, Err(Refusal::BadForm(_))));
        assert_eq!(j.state.parent(&child), Some(top));
        let refused = j.take(
            &owner,
            &[
                mv(child, top, a, "c"),
                Act::Delete {
                    node: child,
                    from: a,
                    base: None,
                },
            ],
        );
        assert!(matches!(refused, Err(Refusal::BadForm(_))));
    }
    assert_eq!(j.state.children(&a), []);
    assert_eq!(j.state.children(&b), []);
}

#[test]
fn a_dir_in_the_trash_stays_while_a_file_has_a_place_in_it() {
    let mut j = Journal::new();
    let (owner, top) = (key(1), j.top());
    let o = mkdir(&mut j, &owner, top, "O");
    let x = put(&mut j, &owner, o, "x");
    let y = put(&mut j, &owner, o, "y");
    j.take(
        &owner,
        &[Act::Delete {
            node: o,
            from: top,
            base: None,
        }],
    )
    .unwrap();
    let time = j.records.last().unwrap().time;
    // Only the dir is listed in the trash; what is in it keeps its place.
    assert_eq!(j.state.trash(), [(o, time)]);
    assert_eq!(j.state.parent(&x), Some(o));
    assert!(j.state.in_trash(&x) && !j.state.in_tree(&x));
    assert_eq!(j.state.file(&x).unwrap().trashed, None);
    assert_eq!(j.state.paths(&x), Vec::<Vec<String>>::new());
    assert_eq!(j.state.lookup(&top, "O"), None, "the name is free");
    // A file comes out of the dir in the trash to a dir in the tree, and
    // stays when the dir is deleted for good.
    j.take(
        &owner,
        &[Act::Restore {
            node: x,
            to: Some(top),
        }],
    )
    .unwrap();
    assert_eq!(j.state.paths(&x), [vec!["x"]]);
    assert!(j.state.in_tree(&x));
    j.take(&owner, &[Act::Purge { node: o }]).unwrap();
    assert_eq!(j.state.file(&o), None);
    assert_eq!(j.state.file(&y), None, "what was in it goes with it");
    assert_eq!(j.state.trash(), []);
    assert!(j.state.in_tree(&x));
    // A file in the tree is not purged.
    assert_eq!(
        j.take(&owner, &[Act::Purge { node: x }]),
        Err(Refusal::NotThere { id: x })
    );
    // A dir that comes back from the trash brings what is in it.
    let d = mkdir(&mut j, &owner, top, "D");
    let z = put(&mut j, &owner, d, "z");
    j.take(
        &owner,
        &[Act::Delete {
            node: d,
            from: top,
            base: None,
        }],
    )
    .unwrap();
    j.take(&owner, &[Act::Restore { node: d, to: None }])
        .unwrap();
    assert_eq!(j.state.paths(&z), [vec!["D", "z"]]);
}

#[test]
fn two_writes_from_one_base_keep_both_heads() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let f = put(&mut j, &admin, top, "notes");
    j.take(&admin, &[write(f, Some(f), b"one")]).unwrap();
    let one = made(&j, &admin, 0);
    // The second write was made from the first version too.
    let effects = j.take(&admin, &[write(f, Some(f), b"two")]).unwrap();
    let two = made(&j, &admin, 0);
    assert_eq!(effects.heads, [(f, vec![one, two])]);
    let heads: Vec<Id> = j
        .state
        .file(&f)
        .unwrap()
        .heads
        .iter()
        .map(|v| v.id)
        .collect();
    assert_eq!(heads, [one, two]);
    assert_eq!(j.state.history(&f).len(), 3);
    assert_eq!(j.state.history(&f)[2].content, Content::of(b"two"));
    // A write from one head of a conflict takes the place of that head.
    j.take(&admin, &[write(f, Some(one), b"three")]).unwrap();
    let three = made(&j, &admin, 0);
    let heads: Vec<Id> = j
        .state
        .file(&f)
        .unwrap()
        .heads
        .iter()
        .map(|v| v.id)
        .collect();
    assert_eq!(heads, [two, three]);
    // With the policy "refuse", a stale write is refused; with "last
    // wins", it is the one head.
    for (stale, result) in [(StaleWrite::Refuse, false), (StaleWrite::LastWins, true)] {
        j.take(
            &admin,
            &[Act::SetPolicy {
                dir: top,
                conflicts: Conflicts {
                    stale_write: stale,
                    ..Conflicts::default()
                },
            }],
        )
        .unwrap();
        let now = j
            .state
            .file(&f)
            .unwrap()
            .heads
            .iter()
            .map(|v| v.id)
            .collect();
        let out = j.take(&admin, &[write(f, Some(f), b"late")]);
        if result {
            out.unwrap();
            assert_eq!(j.state.file(&f).unwrap().heads.len(), 1);
        } else {
            assert_eq!(out, Err(Refusal::ChangedSinceSeen { file: f, now }));
        }
    }
}

#[test]
fn resolve_ends_a_conflict() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let f = put(&mut j, &admin, top, "notes");
    j.take(&admin, &[write(f, Some(f), b"one")]).unwrap();
    let one = made(&j, &admin, 0);
    j.take(&admin, &[write(f, Some(f), b"two")]).unwrap();
    assert_eq!(
        j.take(&admin, &[Act::Resolve { file: f, keep: f }]),
        Err(Refusal::NotThere { id: f }),
        "only a head is kept"
    );
    let effects = j
        .take(&admin, &[Act::Resolve { file: f, keep: one }])
        .unwrap();
    assert_eq!(effects.heads, [(f, vec![one])]);
    assert_eq!(j.state.file(&f).unwrap().heads[0].id, one);
    assert_eq!(j.state.history(&f).len(), 3, "the other version is kept");
}

#[test]
fn a_move_that_makes_a_cycle_is_refused() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let a = mkdir(&mut j, &admin, top, "a");
    let b = mkdir(&mut j, &admin, a, "b");
    let c = mkdir(&mut j, &admin, b, "c");
    assert_eq!(
        j.take(&admin, &[mv(a, top, c, "a")]),
        Err(Refusal::Cycle { dir: c, child: a })
    );
    assert_eq!(
        j.take(&admin, &[mv(a, top, a, "a")]),
        Err(Refusal::Cycle { dir: a, child: a })
    );
    // In one change, the second move sees the first.
    let d = mkdir(&mut j, &admin, top, "d");
    assert_eq!(
        j.take(&admin, &[mv(d, top, c, "d"), mv(a, top, d, "a")]),
        Err(Refusal::Cycle { dir: d, child: a })
    );
    assert_eq!(j.state.paths(&c), [vec!["a", "b", "c"]]);
    assert_eq!(j.state.paths(&d), [vec!["d"]]);
}

#[test]
fn the_last_move_of_a_dir_wins() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (ann_account, ann) = j.person(2, "Ann");
    j.take(
        &admin,
        &[give(Principal::Account(ann_account), &WRITE, top)],
    )
    .unwrap();
    let o = mkdir(&mut j, &admin, top, "O");
    let a = mkdir(&mut j, &admin, top, "A");
    let b = mkdir(&mut j, &admin, top, "B");
    let x = mkdir(&mut j, &admin, o, "X");
    // Both saw X in O. The second move comes last, and wins.
    j.take(&admin, &[mv(x, o, a, "X")]).unwrap();
    j.take(&ann, &[mv(x, o, b, "X")]).unwrap();
    assert_eq!(j.state.parent(&x), Some(b));
    assert_eq!(j.state.children(&a), []);
}

#[test]
fn names_that_differ_only_in_case_are_the_same_name() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let photo = put(&mut j, &admin, top, "Photo.JPG");
    assert_eq!(
        j.take(&admin, &[create(FileKind::File, top, "photo.jpg", None)]),
        Err(Refusal::NameTaken {
            dir: top,
            name: "photo.jpg".into()
        })
    );
    assert_eq!(j.state.lookup(&top, "PHOTO.jpg"), Some(photo));
    put(&mut j, &admin, top, "Straße");
    assert!(matches!(
        j.take(&admin, &[create(FileKind::Dir, top, "STRASSE", None)]),
        Err(Refusal::NameTaken { .. })
    ));
    // A file may change the case of its own name.
    j.take(&admin, &[mv(photo, top, top, "PHOTO.JPG")]).unwrap();
    assert!(names(&j, top).contains(&"PHOTO.JPG".to_string()));
    assert!(!names(&j, top).contains(&"Photo.JPG".to_string()));
}

#[test]
fn names_are_kept_in_nfc() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let cafe = put(&mut j, &admin, top, "cafe\u{301}");
    assert!(names(&j, top).contains(&"caf\u{e9}".to_string()));
    assert_eq!(j.state.lookup(&top, "caf\u{e9}"), Some(cafe));
    assert_eq!(j.state.lookup(&top, "CAFE\u{301}"), Some(cafe));
    assert!(matches!(
        j.take(&admin, &[create(FileKind::File, top, "caf\u{e9}", None)]),
        Err(Refusal::NameTaken { .. })
    ));
}

#[test]
fn if_exists_fail_wins_over_the_policy() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let d = mkdir(&mut j, &admin, top, "d");
    let a = put(&mut j, &admin, d, "a.txt");
    let with = |if_exists| Act::Create {
        kind: FileKind::File,
        dir: d,
        name: "A.txt".into(),
        content: Some(Content::of(b"new")),
        if_exists,
    };
    // The default policy refuses a rename.
    assert!(matches!(
        j.take(&admin, &[with(IfExists::Rename)]),
        Err(Refusal::NameTaken { .. })
    ));
    j.take(
        &admin,
        &[Act::SetPolicy {
            dir: d,
            conflicts: Conflicts {
                name_taken: NameTaken::Rename,
                ..Conflicts::default()
            },
        }],
    )
    .unwrap();
    assert!(matches!(
        j.take(&admin, &[with(IfExists::Fail)]),
        Err(Refusal::NameTaken { .. })
    ));
    j.take(&admin, &[with(IfExists::Rename)]).unwrap();
    // The children are in the order of the name keys.
    assert_eq!(names(&j, d), ["A (2).txt", "a.txt"]);
    // Replace puts the old one in the trash.
    j.take(&admin, &[with(IfExists::Replace)]).unwrap();
    let new = made(&j, &admin, 0);
    assert_eq!(j.state.lookup(&d, "a.txt"), Some(new));
    assert!(
        names(&j, d).contains(&"A.txt".to_string()),
        "with its own name"
    );
    assert_eq!(
        j.state.file(&a).unwrap().trashed,
        Some(j.records.last().unwrap().time)
    );
    // A file does not take the place of a dir, and a dir that is not empty
    // is not replaced.
    let sub = mkdir(&mut j, &admin, d, "sub");
    put(&mut j, &admin, sub, "in");
    let over = |kind| Act::Create {
        kind,
        dir: d,
        name: "sub".into(),
        content: None,
        if_exists: IfExists::Replace,
    };
    assert_eq!(
        j.take(&admin, &[over(FileKind::File)]),
        Err(Refusal::IsADir)
    );
    assert_eq!(
        j.take(&admin, &[over(FileKind::Dir)]),
        Err(Refusal::NotEmpty)
    );
}

#[test]
fn a_stale_delete_is_refused() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let f = put(&mut j, &admin, top, "f");
    j.take(&admin, &[write(f, Some(f), b"new")]).unwrap();
    let new = made(&j, &admin, 0);
    let delete = |base| Act::Delete {
        node: f,
        from: top,
        base,
    };
    assert_eq!(
        j.take(&admin, &[delete(Some(f))]),
        Err(Refusal::ChangedSinceSeen {
            file: f,
            now: vec![new]
        })
    );
    j.take(
        &admin,
        &[Act::SetPolicy {
            dir: top,
            conflicts: Conflicts {
                delete_stale: DeleteStale::DeleteAnyway,
                ..Conflicts::default()
            },
        }],
    )
    .unwrap();
    j.take(&admin, &[delete(Some(f))]).unwrap();
    assert!(j.state.in_trash(&f));
    assert_eq!(
        j.take(&admin, &[delete(Some(new))]),
        Err(Refusal::NotThere { id: f }),
        "it is in the trash already"
    );
}

#[test]
fn a_write_to_a_file_in_the_trash_restores_it() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let d = mkdir(&mut j, &admin, top, "d");
    let f = put(&mut j, &admin, d, "f");
    let delete = Act::Delete {
        node: f,
        from: d,
        base: Some(f),
    };
    j.take(&admin, std::slice::from_ref(&delete)).unwrap();
    let effects = j.take(&admin, &[write(f, Some(f), b"again")]).unwrap();
    assert!(j.state.in_tree(&f));
    assert_eq!(effects.touched[0].before, None);
    assert_eq!(effects.touched[0].after, Some((d, "f".into())));
    // With "keep in trash", the write is refused.
    j.take(
        &admin,
        &[Act::SetPolicy {
            dir: d,
            conflicts: Conflicts {
                write_to_trashed: WriteToTrashed::KeepInTrash,
                ..Conflicts::default()
            },
        }],
    )
    .unwrap();
    let head = j.state.file(&f).unwrap().heads[0].id;
    j.take(
        &admin,
        &[Act::Delete {
            node: f,
            from: d,
            base: Some(head),
        }],
    )
    .unwrap();
    assert_eq!(
        j.take(&admin, &[write(f, Some(head), b"x")]),
        Err(Refusal::NotThere { id: f })
    );
}

#[test]
fn a_write_does_not_bring_back_a_dir_from_the_trash() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (bob_account, bob) = j.person(3, "Bob");
    let bob_p = Principal::Account(bob_account);
    let d = mkdir(&mut j, &admin, top, "d");
    let f = put(&mut j, &admin, d, "f");
    j.take(
        &admin,
        &[give(
            bob_p,
            &[Permission::FilesRead, Permission::FilesChange],
            d,
        )],
    )
    .unwrap();
    j.take(
        &admin,
        &[Act::Delete {
            node: d,
            from: top,
            base: None,
        }],
    )
    .unwrap();
    assert_eq!(
        j.take(&bob, &[Act::Restore { node: d, to: None }]),
        Err(Refusal::Denied {
            permission: Permission::FilesDelete,
            on: d
        })
    );
    // A write to f does not bring d back, for Bob or for the admin: only a
    // Restore does.
    for by in [&bob, &admin] {
        assert_eq!(
            j.take(by, &[write(f, Some(f), b"again")]),
            Err(Refusal::NotThere { id: f })
        );
    }
    assert!(j.state.in_trash(&d));
    assert!(j.state.in_trash(&f));
    assert_eq!(j.state.file(&f).unwrap().heads.len(), 1);
    // When d is back, Bob writes to f.
    j.take(&admin, &[Act::Restore { node: d, to: None }])
        .unwrap();
    j.take(&bob, &[write(f, Some(f), b"again")]).unwrap();
    assert!(j.state.in_tree(&f));
}

#[test]
fn a_quota_holds_on_create_write_and_move_in() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let q = mkdir(&mut j, &admin, top, "q");
    let outside = put(&mut j, &admin, top, "five!");
    let (ann_account, ann) = j.person(2, "Ann");
    // Only an admin sets a quota.
    let quota = |on, bytes| Act::SetQuota {
        on,
        bytes: Some(bytes),
    };
    assert_eq!(
        j.take(&ann, &[quota(Resource::Node(q), 10)]),
        Err(Refusal::Denied {
            permission: Permission::RulesSet,
            on: q
        })
    );
    j.take(&admin, &[quota(Resource::Node(q), 10)]).unwrap();
    let effects = j
        .take(
            &admin,
            &[create(
                FileKind::File,
                q,
                "a",
                Some(Content::of(b"12345678")),
            )],
        )
        .unwrap();
    assert_eq!(effects.usage, [(q, 8)]);
    let a = made(&j, &admin, 0);
    let full = |used| {
        Err(Refusal::QuotaFull {
            on: Resource::Node(q),
            used,
            limit: 10,
        })
    };
    assert_eq!(j.take(&admin, &[write(a, Some(a), b"12345")]), full(8));
    assert_eq!(
        j.take(
            &admin,
            &[create(FileKind::File, q, "b", Some(Content::of(b"123")))]
        ),
        full(8)
    );
    assert_eq!(j.take(&admin, &[mv(outside, top, q, "five!")]), full(8));
    assert_eq!(j.state.used(&Resource::Node(q)), 8);
    // Every kept version counts.
    j.take(&admin, &[write(a, Some(a), b"12")]).unwrap();
    assert_eq!(j.state.used(&Resource::Node(q)), 10);
    assert_eq!(j.state.used(&Resource::Node(top)), 10 + 5);
    // A quota on an account counts the files it made.
    j.take(&admin, &[quota(Resource::Account(ann_account), 4)])
        .unwrap();
    let home = id(2, 1);
    assert_eq!(
        j.take(
            &ann,
            &[create(
                FileKind::File,
                home,
                "big",
                Some(Content::of(b"12345"))
            )]
        ),
        Err(Refusal::QuotaFull {
            on: Resource::Account(ann_account),
            used: 0,
            limit: 4
        })
    );
    j.take(
        &ann,
        &[create(
            FileKind::File,
            home,
            "ok",
            Some(Content::of(b"1234")),
        )],
    )
    .unwrap();
    assert_eq!(j.state.used(&Resource::Account(ann_account)), 4);
    // Deleting for good gives the bytes back.
    let ok = made(&j, &ann, 0);
    j.take(
        &ann,
        &[Act::Delete {
            node: ok,
            from: home,
            base: Some(ok),
        }],
    )
    .unwrap();
    assert_eq!(
        j.state.used(&Resource::Account(ann_account)),
        4,
        "the trash counts"
    );
    j.take(&ann, &[Act::Purge { node: ok }]).unwrap();
    assert_eq!(j.state.used(&Resource::Account(ann_account)), 0);
}

#[test]
fn a_change_is_all_or_nothing() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let before = j.state.clone();
    let refused = j.take(
        &admin,
        &[
            create(FileKind::Dir, top, "a", None),
            create(FileKind::File, top, "b", None),
            create(FileKind::File, top, "A", None),
        ],
    );
    assert_eq!(
        refused,
        Err(Refusal::NameTaken {
            dir: top,
            name: "A".into()
        })
    );
    assert_eq!(j.state.lookup(&top, "a"), None);
    assert_eq!(j.state.lookup(&top, "b"), None);
    assert_eq!(j.state.walk(&top), before.walk(&top));
    // Only the number and the head moved on.
    let mut same = j.state.clone();
    same.numbers = before.numbers.clone();
    same.head = before.head;
    assert_eq!(same, before);
    // Later acts see what earlier ones did: a dir and a file in it.
    let effects = j
        .take(
            &admin,
            &[
                create(FileKind::Dir, top, "a", None),
                create(FileKind::File, made_here(&j, &admin, 0), "in", None),
            ],
        )
        .unwrap();
    let a = made(&j, &admin, 0);
    assert_eq!(effects.made, [a, made(&j, &admin, 1)]);
    assert_eq!(j.state.paths(&made(&j, &admin, 1)), [vec!["a", "in"]]);
}

/// The ID that act `index` of the next change of `by` makes.
fn made_here(j: &Journal, by: &SecretKey, index: u32) -> Id {
    Id {
        entry: Header::make_of(by.public(), j.state.last_number(&by.public()) + 1),
        index,
    }
}

#[test]
fn the_top_dir_does_not_move() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let a = mkdir(&mut j, &admin, top, "a");
    assert_eq!(
        j.take(&admin, &[mv(top, top, a, "top")]),
        Err(Refusal::TopDir)
    );
    assert_eq!(
        j.take(
            &admin,
            &[Act::Delete {
                node: top,
                from: top,
                base: None
            }]
        ),
        Err(Refusal::TopDir)
    );
}

#[test]
fn an_id_in_use_is_refused() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    // An account whose ID is the ID of a dir this change made.
    let number = j.state.last_number(&admin.public()) + 1;
    let make = Header::make_of(admin.public(), number);
    let refused = j.take(
        &admin,
        &[
            create(FileKind::Dir, top, "a", None),
            Act::Account(AccountAct::Add {
                account: Id {
                    entry: make,
                    index: 0,
                },
                name: "Bob".into(),
                home: Id {
                    entry: make,
                    index: 2,
                },
            }),
        ],
    );
    assert_eq!(refused, Err(Refusal::IdTaken));
    // A group that is not this act's ID and not there.
    assert_eq!(
        j.take(
            &admin,
            &[Act::Group {
                group: id(9, 9),
                members: Vec::new(),
                owner: Principal::Account(id(0, 1)),
            }]
        ),
        Err(Refusal::NotThere { id: id(9, 9) })
    );
}

/// A store of content in memory.
struct Mem(std::collections::BTreeMap<Hash, Vec<u8>>);

impl Contents for Mem {
    fn has(&self, hash: Hash) -> bool {
        self.0.contains_key(&hash)
    }
    fn get(&self, hash: Hash) -> Option<Vec<u8>> {
        self.0.get(&hash).cloned()
    }
}

/// The context of the next change, with `store`.
fn with<'a>(j: &Journal, store: &'a dyn Contents) -> Ctx<'a> {
    let next = j.ctx();
    Ctx {
        now: next.now,
        contents: store,
        mode: next.mode,
        pos: next.pos,
    }
}

#[test]
fn lacks_reports_a_gap_and_missing_content() {
    let j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let small = b"small".to_vec();
    // Bytes that are cut into more than one chunk.
    let mut x = 7_u64;
    let big: Vec<u8> = (0..700_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let (big_content, pieces) = fileos_content::content::split(&big);
    assert!(big_content.chunks && pieces.len() > 2);
    let acts = [
        create(FileKind::File, top, "small", Some(Content::of(&small))),
        create(FileKind::File, top, "big", Some(big_content)),
    ];
    let mut store = Mem(std::collections::BTreeMap::new());
    // A gap in the numbers comes first.
    let late = sign(&admin, j.tree(), 3, &acts);
    assert_eq!(
        lacks(&j.state, &late, &with(&j, &store)),
        Some(Lack::Gap { expected: 1 })
    );
    // Then the content: the small chunk and the list of the big one.
    let change = sign(&admin, j.tree(), 1, &acts);
    assert_eq!(
        lacks(&j.state, &change, &with(&j, &store)),
        Some(Lack::Content({
            let mut want = vec![Content::of(&small).hash, big_content.hash];
            want.sort();
            want
        }))
    );
    // With the list, the chunks it names.
    let (list_hash, list) = pieces
        .iter()
        .find(|(h, _)| *h == big_content.hash)
        .cloned()
        .unwrap();
    store.0.insert(list_hash, list);
    store.0.insert(Content::of(&small).hash, small.clone());
    let Some(Lack::Content(want)) = lacks(&j.state, &change, &with(&j, &store)) else {
        panic!("the chunks are missing");
    };
    assert_eq!(want.len(), pieces.len() - 1);
    for (hash, bytes) in pieces {
        store.0.insert(hash, bytes);
    }
    assert_eq!(lacks(&j.state, &change, &with(&j, &store)), None);
    take(&j.state, &change, &with(&j, &store)).unwrap();
    // A list of chunks that is not one is refused.
    let mut bad = Mem(std::collections::BTreeMap::new());
    bad.0.insert(big_content.hash, b"not a list".to_vec());
    assert!(matches!(
        take(&j.state, &change, &with(&j, &bad)),
        Err(Refusal::BadForm(_))
    ));
}

#[test]
fn what_a_key_that_is_not_a_device_makes_counts_for_the_owner_of_the_dir() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (ann_account, ann) = j.person(2, "Ann");
    let home = id(2, 1);
    j.take(
        &admin,
        &[Act::SetQuota {
            on: Resource::Account(ann_account),
            bytes: Some(10),
        }],
    )
    .unwrap();
    // Ann lets a key she made up create in her home, through a group.
    let k = key(50);
    let number = j.state.last_number(&ann.public()) + 1;
    let g = Id {
        entry: Header::make_of(ann.public(), number),
        index: 0,
    };
    j.take(
        &ann,
        &[
            Act::Group {
                group: g,
                members: vec![who(&k)],
                owner: Principal::Account(ann_account),
            },
            give(Principal::Group(g), &[Permission::FilesCreate], home),
        ],
    )
    .unwrap();
    // Its bytes count for Ann, so her quota holds.
    let file =
        |name: &str, bytes: &[u8]| create(FileKind::File, home, name, Some(Content::of(bytes)));
    assert_eq!(
        j.take(&k, &[file("big", &[7; 1000])]),
        Err(Refusal::QuotaFull {
            on: Resource::Account(ann_account),
            used: 0,
            limit: 10
        })
    );
    // A dir it makes is Ann's too, and so is what it puts in there.
    j.take(
        &k,
        &[create(FileKind::Dir, home, "in", None), file("a", b"12345")],
    )
    .unwrap();
    assert_eq!(j.state.used(&Resource::Account(ann_account)), 5);
    let (inner, a) = (made(&j, &k, 0), made(&j, &k, 1));
    assert_eq!(
        j.take(
            &k,
            &[create(
                FileKind::File,
                inner,
                "b",
                Some(Content::of(b"123456"))
            )]
        ),
        Err(Refusal::QuotaFull {
            on: Resource::Account(ann_account),
            used: 5,
            limit: 10
        })
    );
    // A write to the file counts for Ann as well.
    assert_eq!(
        j.take(&ann, &[write(a, Some(a), b"123456")]),
        Err(Refusal::QuotaFull {
            on: Resource::Account(ann_account),
            used: 5,
            limit: 10
        })
    );
    // In the top dir, which no account owns, only quotas on dirs hold.
    j.take(&admin, &[give(who(&k), &[Permission::FilesCreate], top)])
        .unwrap();
    j.take(
        &k,
        &[create(
            FileKind::File,
            top,
            "free",
            Some(Content::of(&[1; 100])),
        )],
    )
    .unwrap();
    assert_eq!(j.state.used(&Resource::Account(ann_account)), 5);
}
