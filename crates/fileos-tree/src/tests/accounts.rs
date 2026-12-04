// SPDX-License-Identifier: AGPL-3.0-only

//! Accounts, devices, and the `make` of a change.

use super::*;

/// The ID of act `index` of the next change of `by`.
fn next_id(j: &Journal, by: &SecretKey, index: u32) -> Id {
    Id {
        entry: Header::make_of(by.public(), j.state.last_number(&by.public()) + 1),
        index,
    }
}

/// A change of `by` with its next number and the `make` `make`.
fn sign_with(j: &Journal, by: &SecretKey, make: Hash, acts: &[Act]) -> Change {
    let number = j.state.last_number(&by.public()) + 1;
    Change::sign(by, j.tree(), number, make, Pos::default(), 5, acts)
}

#[test]
fn a_reused_make_of_another_account_is_refused() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (_, ann) = j.person(2, "Ann");
    put(&mut j, &admin, top, "a");
    let make = Header::make_of(admin.public(), 1);
    let home = id(2, 1);
    // Ann takes the make of the admin: refused, even for IDs not in use.
    let squat = sign_with(&j, &ann, make, &[create(FileKind::File, home, "b", None)]);
    assert_eq!(j.submit(&squat), Err(Refusal::IdTaken));
    // A make that no one used, and that is not hers, is refused too.
    let unknown = sign_with(
        &j,
        &ann,
        Header::make_of(key(77).public(), 3),
        &[create(FileKind::File, home, "b", None)],
    );
    assert_eq!(j.submit(&unknown), Err(Refusal::IdTaken));
    assert_eq!(j.state.lookup(&home, "b"), None);
    assert_eq!(j.state.make_user(&make), Some(Principal::Account(id(0, 1))));
}

#[test]
fn a_make_signed_again_by_the_same_account_keeps_its_ids() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    // A second device of the admin's account.
    j.system(
        AccountAct::AddDevice {
            account: id(0, 1),
            key: key(9).public(),
            label: "tablet".into(),
        },
        Ceremony::Pairing,
    );
    let acts = [create(FileKind::Dir, top, "a", None)];
    let first = sign(&admin, j.tree(), 1, &acts);
    j.submit(&first).unwrap();
    let a = first.header.id(0);
    assert_eq!(j.state.lookup(&top, "a"), Some(a));
    // The same change, signed again by the other device: its IDs are the
    // same, and in use, so the device learns that the first one was taken.
    let again = sign_with(&j, &key(9), first.header.make, &acts);
    assert_eq!(again.header.id(0), a);
    assert_eq!(j.submit(&again), Err(Refusal::IdTaken));
    // A change with the same make that makes new IDs of it is taken.
    let more = sign_with(
        &j,
        &key(9),
        first.header.make,
        &[
            mv(a, top, top, "A"),
            create(FileKind::File, a, "in", Some(Content::of(b"x"))),
        ],
    );
    let effects = j.submit(&more).unwrap();
    assert_eq!(effects.made, [first.header.id(1)]);
    assert_eq!(j.state.lookup(&a, "in"), Some(first.header.id(1)));
}

#[test]
fn only_an_admin_adds_accounts_and_the_last_admin_stays() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let admin_account = id(0, 1);
    let (ann_account, ann) = j.person(2, "Ann");
    let add = |j: &Journal, by: &SecretKey, name: &str| {
        Act::Account(AccountAct::Add {
            account: next_id(j, by, 0),
            name: name.into(),
            home: next_id(j, by, 1),
        })
    };
    let act = add(&j, &ann, "Bob");
    let on = next_id(&j, &ann, 0);
    assert_eq!(
        j.take(&ann, &[act]),
        Err(Refusal::Denied {
            permission: Permission::RulesSet,
            on
        })
    );
    // An account named as another one, by the name rule, is refused.
    let act = add(&j, &admin, "ANN");
    assert!(matches!(
        j.take(&admin, &[act]),
        Err(Refusal::NameTaken { .. })
    ));
    // IDs not from the change's make are refused.
    assert_eq!(
        j.take(
            &admin,
            &[Act::Account(AccountAct::Add {
                account: id(8, 0),
                name: "Bob".into(),
                home: id(8, 1),
            })]
        ),
        Err(Refusal::IdTaken)
    );
    let (bob, bob_home) = (next_id(&j, &admin, 0), next_id(&j, &admin, 1));
    let act = add(&j, &admin, "Bob");
    let effects = j.take(&admin, &[act]).unwrap();
    assert_eq!(effects.made, [bob, bob_home]);
    let home = j.state.account(&bob).unwrap().home;
    assert_eq!(j.state.paths(&home), [vec!["Bob"]]);
    // The last admin is not turned off, and keeps admin.
    let off = Act::Account(AccountAct::Off {
        account: admin_account,
    });
    let not_admin = Act::Account(AccountAct::Admin {
        account: admin_account,
        on: false,
    });
    let denied = Err(Refusal::Denied {
        permission: Permission::RulesSet,
        on: admin_account,
    });
    assert_eq!(j.take(&admin, std::slice::from_ref(&off)), denied);
    assert_eq!(j.take(&admin, std::slice::from_ref(&not_admin)), denied);
    assert_eq!(j.take(&ann, std::slice::from_ref(&off)), denied);
    // With a second admin, the first may stop being one.
    j.take(
        &admin,
        &[Act::Account(AccountAct::Admin {
            account: ann_account,
            on: true,
        })],
    )
    .unwrap();
    j.take(&ann, &[not_admin]).unwrap();
    assert!(!j.state.account(&admin_account).unwrap().admin);
    let act = add(&j, &admin, "Cid");
    assert!(matches!(
        j.take(&admin, &[act]),
        Err(Refusal::Denied { .. })
    ));
    // Now Ann is the last admin.
    assert!(matches!(
        j.take(
            &ann,
            &[Act::Account(AccountAct::Off {
                account: ann_account
            })]
        ),
        Err(Refusal::Denied { .. })
    ));
    j.take(&ann, &[off]).unwrap();
    assert_eq!(
        j.take(&admin, &[create(FileKind::File, top, "x", None)]),
        Err(Refusal::AccountOff)
    );
}

#[test]
fn a_device_adds_an_app_password_for_its_own_account_only() {
    let mut j = Journal::new();
    let admin_account = id(0, 1);
    let (ann_account, ann) = j.person(2, "Ann");
    let password = |j: &Journal, account: Id| {
        Act::Account(AccountAct::AddAppPassword {
            account,
            id: next_id(j, &ann, 0),
            hash: Hash::of(b"secret"),
            label: "WebDAV".into(),
            scopes: vec!["webdav".into()],
        })
    };
    let act = password(&j, ann_account);
    let mine = next_id(&j, &ann, 0);
    j.take(&ann, &[act]).unwrap();
    assert_eq!(j.state.app_passwords_of(ann_account).count(), 1);
    let act = password(&j, admin_account);
    assert_eq!(
        j.take(&ann, &[act]),
        Err(Refusal::Denied {
            permission: Permission::RulesSet,
            on: admin_account
        })
    );
    // An ID that is not of the change's make is refused.
    assert_eq!(
        j.take(
            &ann,
            &[Act::Account(AccountAct::AddAppPassword {
                account: ann_account,
                id: id(9, 0),
                hash: Hash::of(b"x"),
                label: "x".into(),
                scopes: Vec::new(),
            })]
        ),
        Err(Refusal::IdTaken)
    );
    // A device adds a device for its own account, and takes it back.
    j.take(
        &ann,
        &[Act::Account(AccountAct::AddDevice {
            account: ann_account,
            key: key(5).public(),
            label: "laptop".into(),
        })],
    )
    .unwrap();
    assert_eq!(j.state.account_of(&key(5).public()), Ok(ann_account));
    assert!(matches!(
        j.take(
            &ann,
            &[Act::Account(AccountAct::RemoveDevice {
                key: key(1).public()
            })]
        ),
        Err(Refusal::Denied { .. })
    ));
    j.take(
        &ann,
        &[Act::Account(AccountAct::RemoveDevice {
            key: key(5).public(),
        })],
    )
    .unwrap();
    assert_eq!(
        j.state.account_of(&key(5).public()),
        Err(Refusal::DeviceTakenBack)
    );
    // The admin takes away Ann's app password.
    j.take(
        &key(1),
        &[Act::Account(AccountAct::RemoveAppPassword { id: mine })],
    )
    .unwrap();
    assert_eq!(j.state.app_passwords_of(ann_account).count(), 0);
}

#[test]
fn a_grant_to_an_account_is_for_every_device_of_it() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (ann_account, phone) = j.person(2, "Ann");
    j.system(
        AccountAct::AddDevice {
            account: ann_account,
            key: key(5).public(),
            label: "laptop".into(),
        },
        Ceremony::Pairing,
    );
    let laptop = key(5);
    let all = Resource::Node(top);
    let read = |j: &Journal, k: &SecretKey| j.state.may(&who(k), Permission::FilesRead, &all);
    assert!(!read(&j, &phone));
    j.take(
        &admin,
        &[give(
            Principal::Account(ann_account),
            &[Permission::FilesRead, Permission::FilesCreate],
            top,
        )],
    )
    .unwrap();
    assert!(read(&j, &phone) && read(&j, &laptop));
    assert!(!read(&j, &key(22)), "a stranger");
    assert!(
        j.state
            .acts_as(&laptop.public(), &Principal::Account(ann_account))
    );
    put(&mut j, &laptop, top, "from-laptop");
    // An account that is off has no access from any device.
    j.take(
        &admin,
        &[Act::Account(AccountAct::Off {
            account: ann_account,
        })],
    )
    .unwrap();
    assert!(!read(&j, &phone) && !read(&j, &laptop));
    assert!(
        !j.state
            .acts_as(&laptop.public(), &Principal::Account(ann_account))
    );
    assert_eq!(
        j.take(&phone, &[create(FileKind::File, top, "x", None)]),
        Err(Refusal::AccountOff)
    );
}

#[test]
fn a_device_taken_back_is_refused_and_the_others_keep_access() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (ann_account, phone) = j.person(2, "Ann");
    j.system(
        AccountAct::AddDevice {
            account: ann_account,
            key: key(5).public(),
            label: "laptop".into(),
        },
        Ceremony::Pairing,
    );
    let laptop = key(5);
    j.take(
        &admin,
        &[give(Principal::Account(ann_account), &WRITE, top)],
    )
    .unwrap();
    j.take(
        &phone,
        &[Act::Account(AccountAct::RemoveDevice {
            key: laptop.public(),
        })],
    )
    .unwrap();
    assert_eq!(
        j.take(&laptop, &[create(FileKind::File, top, "x", None)]),
        Err(Refusal::DeviceTakenBack)
    );
    assert!(!j.state.may_read(&who(&laptop), &top));
    assert!(j.state.may_read(&who(&phone), &top));
    put(&mut j, &phone, top, "still");
}

#[test]
fn a_write_taken_before_the_take_back_stays() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (ann_account, phone) = j.person(2, "Ann");
    j.system(
        AccountAct::AddDevice {
            account: ann_account,
            key: key(5).public(),
            label: "laptop".into(),
        },
        Ceremony::Pairing,
    );
    let laptop = key(5);
    j.take(
        &admin,
        &[give(Principal::Account(ann_account), &WRITE, top)],
    )
    .unwrap();
    let f = put(&mut j, &laptop, top, "from-laptop");
    j.take(
        &phone,
        &[Act::Account(AccountAct::RemoveDevice {
            key: laptop.public(),
        })],
    )
    .unwrap();
    let file = j.state.file(&f).unwrap();
    assert_eq!(file.heads[0].author, laptop.public());
    assert!(j.state.in_tree(&f));
    // Its grants were given for the account, so they stay too.
    assert!(j.state.may_read(&who(&phone), &f));
}

#[test]
fn the_admin_never_loses_access() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let admin_account = Principal::Account(id(0, 1));
    let (ann_account, ann) = j.person(2, "Ann");
    let home = id(2, 1);
    let mine = put(&mut j, &ann, home, "mine");
    // The admin reads and changes everything, also in the homes of others.
    assert!(j.state.may_read(&who(&admin), &mine));
    j.take(
        &admin,
        &[Act::Give {
            to: admin_account,
            on: Resource::Node(top),
            permissions: WRITE.to_vec(),
            effect: Effect::Deny,
        }],
    )
    .unwrap();
    // A deny does not hold for an admin.
    assert!(j.state.may_read(&who(&admin), &mine));
    put(&mut j, &admin, home, "from-admin");
    // Ann reads her home and nothing else.
    assert!(j.state.may_read(&Principal::Account(ann_account), &mine));
    assert!(!j.state.may_read(&Principal::Account(ann_account), &top));
    assert!(j.state.may(
        &admin_account,
        Permission::RulesSet,
        &Resource::Account(ann_account)
    ));
}

#[test]
fn a_make_is_kept_only_when_it_made_ids_and_for_a_time() {
    use crate::state::MAKES_KEPT;
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    j.system(
        AccountAct::AddDevice {
            account: id(0, 1),
            key: key(9).public(),
            label: "tablet".into(),
        },
        Ceremony::Pairing,
    );
    let first = sign(
        &admin,
        j.tree(),
        1,
        &[create(FileKind::Dir, top, "a", None)],
    );
    let at = j.next().0.seq;
    j.submit(&first).unwrap();
    let a = first.header.id(0);
    assert_eq!(j.state.makes_kept(), 1);
    // A move makes no ID: its make is not kept.
    j.take(&admin, &[mv(a, top, top, "b")]).unwrap();
    assert_eq!(j.state.make_user(&Header::make_of(admin.public(), 2)), None);
    assert_eq!(j.state.makes_kept(), 1);
    // Records go by (any kind of record counts).
    let skip = |j: &mut Journal, to: u64| {
        let mut n = 0;
        while j.next().0.seq < to {
            n += 1;
            j.push(What::Refused {
                author: key(50).public(),
                number: n,
                change: Hash::of(&n.to_le_bytes()),
                reason: Refusal::IdTaken,
            });
        }
    };
    // The make of the first change is kept for `MAKES_KEPT` records: a
    // change at the last of them still uses it.
    skip(&mut j, at + MAKES_KEPT - 1);
    assert_eq!(
        j.state.make_user(&first.header.make),
        Some(Principal::Account(id(0, 1)))
    );
    let later = sign_with(
        &j,
        &key(9),
        first.header.make,
        &[
            mv(a, top, top, "c"),
            create(FileKind::File, a, "in", Some(Content::of(b"x"))),
        ],
    );
    assert_eq!(j.next().0.seq, at + MAKES_KEPT - 1);
    j.submit(&later).unwrap();
    assert_eq!(j.state.lookup(&a, "in"), Some(first.header.id(1)));
    // After that, the next taken change takes the old make out, and a
    // change signed again with it is refused: its device makes it again
    // with new IDs.
    assert_eq!(j.next().0.seq, at + MAKES_KEPT);
    put(&mut j, &admin, top, "d");
    assert_eq!(j.state.make_user(&first.header.make), None);
    assert_eq!(j.state.makes_kept(), 1);
    // Act 2 makes an ID of the make that is not in use: it is refused for
    // the make alone.
    let late = sign_with(
        &j,
        &key(9),
        first.header.make,
        &[
            mv(a, top, top, "e"),
            mv(first.header.id(1), a, a, "in2"),
            create(FileKind::File, a, "late", Some(Content::of(b"y"))),
        ],
    );
    assert!(!j.state.nodes.contains_key(&first.header.id(2)));
    assert_eq!(j.submit(&late), Err(Refusal::IdTaken));
    assert_eq!(j.state.lookup(&a, "late"), None);
    assert!(j.state.makes_kept() as u64 <= MAKES_KEPT);
}
