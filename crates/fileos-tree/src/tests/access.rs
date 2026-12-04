// SPDX-License-Identifier: AGPL-3.0-only

//! Grants and groups.

use super::*;

/// Makes a group owned by `owner` as `by`, with `members`, and gives its
/// ID.
fn group(j: &mut Journal, by: &SecretKey, owner: Principal, members: &[Principal]) -> Id {
    let number = j.state.last_number(&by.public()) + 1;
    let g = Id {
        entry: Header::make_of(by.public(), number),
        index: 0,
    };
    j.take(
        by,
        &[Act::Group {
            group: g,
            members: members.to_vec(),
            owner,
        }],
    )
    .unwrap_or_else(|r| panic!("group: {r:?}"));
    g
}

fn member(to: Principal, group: Id) -> Act {
    Act::Give {
        to,
        on: Resource::Group(group),
        permissions: vec![Permission::Member],
        effect: Effect::Allow,
    }
}

fn may(j: &Journal, who: Principal, p: Permission, on: Id) -> bool {
    j.state.may(&who, p, &Resource::Node(on))
}

#[test]
fn grants_are_given_on_only_smaller() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom_account, mom) = j.person(2, "Mom");
    let (ann, _) = j.person(3, "Ann");
    let ann = Principal::Account(ann);
    let y2026 = mkdir(&mut j, &admin, top, "2026");
    let may_dir = mkdir(&mut j, &admin, y2026, "05");
    j.take(
        &admin,
        &[give(
            Principal::Account(mom_account),
            &[Permission::FilesRead, Permission::AccessGive],
            y2026,
        )],
    )
    .unwrap();
    // Less: fine.
    j.take(&mom, &[give(ann, &[Permission::FilesRead], may_dir)])
        .unwrap();
    assert!(may(&j, ann, Permission::FilesRead, may_dir));
    // A dir above, or a permission Mom does not have: refused.
    assert_eq!(
        j.take(&mom, &[give(ann, &[Permission::FilesRead], top)]),
        Err(Refusal::Denied {
            permission: Permission::AccessGive,
            on: top
        })
    );
    assert_eq!(
        j.take(&mom, &[give(ann, &[Permission::FilesChange], y2026)]),
        Err(Refusal::Denied {
            permission: Permission::FilesChange,
            on: y2026
        })
    );
    // Not on a file or dir that is not there.
    assert_eq!(
        j.take(&admin, &[give(ann, &[Permission::FilesRead], id(9, 9))]),
        Err(Refusal::NotThere { id: id(9, 9) })
    );
    // Not to an account that is not there.
    assert_eq!(
        j.take(
            &admin,
            &[give(
                Principal::Account(id(9, 9)),
                &[Permission::FilesRead],
                top
            )]
        ),
        Err(Refusal::NotThere { id: id(9, 9) })
    );
}

#[test]
fn listing_reading_and_writing_need_their_permissions() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom_account, mom) = j.person(2, "Mom");
    let a = mkdir(&mut j, &admin, top, "a");
    let b = mkdir(&mut j, &admin, top, "b");
    let f = put(&mut j, &admin, a, "f");
    j.take(
        &admin,
        &[give(
            Principal::Account(mom_account),
            &[Permission::FilesList, Permission::FilesCreate],
            a,
        )],
    )
    .unwrap();
    let m = who(&mom);
    assert!(may(&j, m, Permission::FilesList, a));
    assert!(!may(&j, m, Permission::FilesList, top));
    assert!(!may(&j, m, Permission::FilesRead, f));
    assert!(j.state.may_read(&m, &f), "she may list it");
    assert!(!j.state.may_read(&m, &b));
    // Create in a: fine. Delete from a, or create in b: no.
    put(&mut j, &mom, a, "g");
    assert_eq!(
        j.take(
            &mom,
            &[Act::Delete {
                node: f,
                from: a,
                base: Some(f)
            }]
        ),
        Err(Refusal::Denied {
            permission: Permission::FilesDelete,
            on: f
        })
    );
    assert!(matches!(
        j.take(&mom, &[create(FileKind::File, b, "x", None)]),
        Err(Refusal::Denied { .. })
    ));
    // A reference to a file needs a read of it.
    assert!(matches!(
        j.take(
            &mom,
            &[Act::Ref {
                dir: a,
                child: f,
                name: "f2".into()
            }]
        ),
        Err(Refusal::Denied {
            permission: Permission::FilesRead,
            ..
        })
    ));
    // Policies need rules.set.
    assert_eq!(
        j.take(
            &mom,
            &[Act::SetPolicy {
                dir: a,
                conflicts: Conflicts::default()
            }]
        ),
        Err(Refusal::Denied {
            permission: Permission::RulesSet,
            on: a
        })
    );
}

#[test]
fn taking_back_a_grant_takes_back_what_was_given_on_from_it() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom_account, mom) = j.person(2, "Mom");
    let (ann_account, _) = j.person(3, "Ann");
    let (m, ann) = (
        Principal::Account(mom_account),
        Principal::Account(ann_account),
    );
    j.take(
        &admin,
        &[give(
            m,
            &[Permission::FilesRead, Permission::AccessGive],
            top,
        )],
    )
    .unwrap();
    let g = made(&j, &admin, 0);
    j.take(&mom, &[give(ann, &[Permission::FilesRead], top)])
        .unwrap();
    let anns = made(&j, &mom, 0);
    assert!(may(&j, ann, Permission::FilesRead, top));
    assert!(j.state.in_effect(&anns));
    let effects = j.take(&admin, &[Act::Take { grant: g }]).unwrap();
    assert_eq!(effects.access, [m]);
    assert!(!may(&j, m, Permission::FilesRead, top));
    assert!(!may(&j, ann, Permission::FilesRead, top));
    let grant = j.state.grants_to(&ann).pop().unwrap();
    assert_eq!(grant.id, anns);
    assert_eq!(grant.giver, m, "a device gives for its account");
    assert!(
        !j.state.in_effect(&anns),
        "the access page shows it as not in effect"
    );
}

#[test]
fn a_deny_wins() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom_account, mom) = j.person(2, "Mom");
    let m = Principal::Account(mom_account);
    let y2026 = mkdir(&mut j, &admin, top, "2026");
    let private = mkdir(&mut j, &admin, top, "private");
    j.take(
        &admin,
        &[
            give(m, &WRITE, top),
            Act::Give {
                to: m,
                on: Resource::Node(private),
                permissions: vec![Permission::FilesCreate],
                effect: Effect::Deny,
            },
        ],
    )
    .unwrap();
    put(&mut j, &mom, y2026, "a");
    assert_eq!(
        j.take(&mom, &[create(FileKind::File, private, "a", None)]),
        Err(Refusal::Denied {
            permission: Permission::FilesCreate,
            on: private
        })
    );
    // A deny wins in her home dir too.
    let home = id(2, 1);
    put(&mut j, &mom, home, "mine");
    j.take(
        &admin,
        &[Act::Give {
            to: m,
            on: Resource::Node(home),
            permissions: vec![Permission::FilesCreate],
            effect: Effect::Deny,
        }],
    )
    .unwrap();
    assert!(matches!(
        j.take(&mom, &[create(FileKind::File, home, "more", None)]),
        Err(Refusal::Denied { .. })
    ));
}

#[test]
fn a_grant_to_a_group_is_for_everyone_in_it() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let (mom, _) = j.person(2, "Mom");
    let (dad, _) = j.person(3, "Dad");
    let (mom, dad) = (Principal::Account(mom), Principal::Account(dad));
    let family = group(&mut j, &admin, Principal::Account(id(0, 1)), &[mom]);
    j.take(
        &admin,
        &[give(
            Principal::Group(family),
            &[Permission::FilesRead],
            top,
        )],
    )
    .unwrap();
    assert!(may(&j, mom, Permission::FilesRead, top));
    assert!(may(&j, who(&key(2)), Permission::FilesRead, top));
    assert!(!may(&j, dad, Permission::FilesRead, top));
    assert!(j.state.acts_as(&key(2).public(), &Principal::Group(family)));
    // A member by a grant of `member`.
    j.take(&admin, &[member(dad, family)]).unwrap();
    let to_dad = made(&j, &admin, 0);
    assert!(may(&j, dad, Permission::FilesRead, top));
    j.take(&admin, &[Act::Take { grant: to_dad }]).unwrap();
    assert!(!may(&j, dad, Permission::FilesRead, top));
    // A member by the list of the group.
    let effects = j
        .take(
            &admin,
            &[Act::Group {
                group: family,
                members: vec![dad],
                owner: Principal::Account(id(0, 1)),
            }],
        )
        .unwrap();
    assert!(effects.access.contains(&mom) && effects.access.contains(&dad));
    assert!(may(&j, dad, Permission::FilesRead, top));
    assert!(!may(&j, mom, Permission::FilesRead, top));
    assert_eq!(j.state.group(&family).unwrap().members, [dad]);
}

#[test]
fn a_group_owned_by_a_group_is_managed_by_its_members() {
    let mut j = Journal::new();
    let admin = key(1);
    let (mom_account, mom) = j.person(2, "Mom");
    let (ann_account, ann) = j.person(3, "Ann");
    let (m, a) = (
        Principal::Account(mom_account),
        Principal::Account(ann_account),
    );
    let parents = group(&mut j, &admin, Principal::Account(id(0, 1)), &[m]);
    // Mom is in "parents", which owns "family": she manages "family".
    let family = group(&mut j, &mom, Principal::Group(parents), &[]);
    j.take(&mom, &[member(a, family)]).unwrap();
    assert!(j.state.acts_as(&ann.public(), &Principal::Group(family)));
    // Ann is in "family" but does not manage it.
    assert!(matches!(
        j.take(&ann, &[member(Principal::Key(key(4).public()), family)]),
        Err(Refusal::Denied { .. })
    ));
    assert_eq!(
        j.take(
            &ann,
            &[Act::Group {
                group: family,
                members: vec![a],
                owner: a,
            }]
        ),
        Err(Refusal::Denied {
            permission: Permission::AccessGive,
            on: family
        })
    );
    // Ann cannot make a group owned by a group she is not in.
    let number = j.state.last_number(&ann.public()) + 1;
    let g = Id {
        entry: Header::make_of(ann.public(), number),
        index: 0,
    };
    assert!(matches!(
        j.take(
            &ann,
            &[Act::Group {
                group: g,
                members: Vec::new(),
                owner: Principal::Group(parents),
            }]
        ),
        Err(Refusal::Denied { .. })
    ));
    // Owners do not make a loop.
    assert!(matches!(
        j.take(
            &admin,
            &[Act::Group {
                group: parents,
                members: vec![m],
                owner: Principal::Group(family),
            }]
        ),
        Err(Refusal::BadForm(_))
    ));
}

#[test]
fn groups_in_groups_and_cycles() {
    let mut j = Journal::new();
    let admin = key(1);
    let (ann, _) = j.person(2, "Ann");
    let owner = Principal::Account(id(0, 1));
    let a = group(&mut j, &admin, owner, &[]);
    let b = group(&mut j, &admin, owner, &[Principal::Group(a)]);
    j.take(
        &admin,
        &[Act::Group {
            group: a,
            members: vec![Principal::Group(b)],
            owner,
        }],
    )
    .unwrap();
    j.take(&admin, &[member(Principal::Account(ann), b)])
        .unwrap();
    assert!(
        j.state.acts_as(&key(2).public(), &Principal::Group(a)),
        "Ann is in b, which is in a"
    );
    assert!(
        !j.state.acts_as(&key(9).public(), &Principal::Group(a)),
        "the cycle gives nothing"
    );
    // Groups nest at most twelve deep.
    let mut inner = Principal::Account(ann);
    let mut chain = Vec::new();
    for _ in 0..14 {
        let g = group(&mut j, &admin, owner, &[inner]);
        chain.push(g);
        inner = Principal::Group(g);
    }
    assert!(
        j.state
            .acts_as(&key(2).public(), &Principal::Group(chain[11]))
    );
    assert!(
        !j.state
            .acts_as(&key(2).public(), &Principal::Group(chain[12]))
    );
}

#[test]
fn a_key_that_is_not_a_device_acts_with_its_grants() {
    let mut j = Journal::new();
    let (admin, top) = (key(1), j.top());
    let app = key(40);
    let d = mkdir(&mut j, &admin, top, "app");
    // Unknown until it has a grant.
    assert_eq!(
        j.take(&app, &[create(FileKind::File, d, "x", None)]),
        Err(Refusal::UnknownDevice)
    );
    j.take(
        &admin,
        &[give(
            who(&app),
            &[
                Permission::FilesCreate,
                Permission::FilesRead,
                Permission::AccessGive,
            ],
            d,
        )],
    )
    .unwrap();
    put(&mut j, &app, d, "x");
    assert!(matches!(
        j.take(&app, &[create(FileKind::File, top, "y", None)]),
        Err(Refusal::Denied { .. })
    ));
    // A key that is not a device signs no acts on accounts.
    assert_eq!(
        j.take(&app, &[Act::Account(AccountAct::Off { account: id(0, 1) })]),
        Err(Refusal::UnknownDevice)
    );
    // Its grants are given by the key itself.
    j.take(
        &app,
        &[give(
            Principal::Key(key(41).public()),
            &[Permission::FilesRead],
            d,
        )],
    )
    .unwrap();
    assert_eq!(
        j.state.grants_to(&Principal::Key(key(41).public()))[0].giver,
        who(&app)
    );
    assert_eq!(
        j.state.make_user(&Header::make_of(app.public(), 2)),
        Some(who(&app))
    );
}

/// Makes `levels` levels of `width` groups owned by `by`'s account, in one
/// change. Each group has every group of the level below it as a member,
/// and the groups of the lowest level have `bottom`. Gives the levels, the
/// top one last.
fn group_dag(
    j: &mut Journal,
    by: &SecretKey,
    account: Id,
    levels: u32,
    width: u32,
    bottom: &[Principal],
) -> Vec<Vec<Id>> {
    let number = j.state.last_number(&by.public()) + 1;
    let make = Header::make_of(by.public(), number);
    let mut acts = Vec::new();
    let mut all: Vec<Vec<Id>> = Vec::new();
    for level in 0..levels {
        let members: Vec<Principal> = match all.last() {
            Some(below) => below.iter().map(|g| Principal::Group(*g)).collect(),
            None => bottom.to_vec(),
        };
        let mut here = Vec::new();
        for i in 0..width {
            let g = Id {
                entry: make,
                index: level * width + i,
            };
            acts.push(Act::Group {
                group: g,
                members: members.clone(),
                owner: Principal::Account(account),
            });
            here.push(g);
        }
        all.push(here);
    }
    j.take(by, &acts)
        .unwrap_or_else(|r| panic!("groups: {r:?}"));
    all
}

#[test]
fn a_wide_dag_of_groups_is_checked_fast() {
    let mut j = Journal::new();
    let (ann_account, ann) = j.person(2, "Ann");
    let (bob, _) = j.person(3, "Bob");
    let (carol, _) = j.person(4, "Carol");
    let (dave, _) = j.person(5, "Dave");
    let home = id(2, 1);
    // 12 levels of 8 groups: there are 8^11 ways from the top to the
    // bottom. Dave is in the groups of the lowest level; Bob and Carol are
    // in none.
    let levels = group_dag(
        &mut j,
        &ann,
        ann_account,
        12,
        8,
        &[Principal::Account(dave)],
    );
    let top = levels[11][0];
    // The grant to the top group comes first, so a check for Carol goes
    // through the whole DAG before it comes to her own grant. With no
    // kept answers it would use all its steps and give `false`.
    j.take(
        &ann,
        &[
            give(Principal::Group(top), &[Permission::FilesCreate], home),
            give(Principal::Account(carol), &[Permission::FilesCreate], home),
        ],
    )
    .unwrap();
    let start = std::time::Instant::now();
    assert!(!may(
        &j,
        Principal::Account(bob),
        Permission::FilesCreate,
        home
    ));
    assert!(may(
        &j,
        Principal::Account(carol),
        Permission::FilesCreate,
        home
    ));
    assert!(may(
        &j,
        Principal::Account(dave),
        Permission::FilesCreate,
        home
    ));
    assert!(j.state.acts_as(&key(5).public(), &Principal::Group(top)));
    assert!(!j.state.acts_as(&key(3).public(), &Principal::Group(top)));
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(2),
        "a wide DAG of groups took {took:?}"
    );
    // Bob is refused and Carol is taken, and the authority stays fast.
    let start = std::time::Instant::now();
    assert!(matches!(
        j.take(&key(3), &[create(FileKind::Dir, home, "x", None)]),
        Err(Refusal::Denied { .. })
    ));
    j.take(&key(4), &[create(FileKind::Dir, home, "x", None)])
        .unwrap();
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(2),
        "two takes took {took:?}"
    );
}

#[test]
fn a_wide_dag_of_groups_with_a_loop_is_checked_fast() {
    let mut j = Journal::new();
    let (ann_account, ann) = j.person(2, "Ann");
    let (bob, _) = j.person(3, "Bob");
    let home = id(2, 1);
    let levels = group_dag(&mut j, &ann, ann_account, 12, 8, &[]);
    let top = levels[11][0];
    // The lowest groups list the top group: every way from the top comes
    // back to it, so no answer in the way can be kept.
    let back: Vec<Act> = levels[0]
        .iter()
        .map(|g| Act::Group {
            group: *g,
            members: vec![Principal::Group(top)],
            owner: Principal::Account(ann_account),
        })
        .collect();
    j.take(&ann, &back).unwrap();
    j.take(
        &ann,
        &[
            give(Principal::Group(top), &[Permission::FilesCreate], home),
            Act::Give {
                to: Principal::Group(top),
                on: Resource::Node(home),
                permissions: vec![Permission::FilesRead],
                effect: Effect::Deny,
            },
        ],
    )
    .unwrap();
    let start = std::time::Instant::now();
    assert!(!may(
        &j,
        Principal::Account(bob),
        Permission::FilesCreate,
        home
    ));
    assert!(!may(
        &j,
        Principal::Account(bob),
        Permission::FilesRead,
        home
    ));
    // Ann's own home is hers: her checks stay fast too.
    assert!(may(
        &j,
        Principal::Account(ann_account),
        Permission::FilesCreate,
        home
    ));
    assert!(!j.state.acts_as(&key(3).public(), &Principal::Group(top)));
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(2),
        "a DAG of groups with a loop took {took:?}"
    );
}

#[test]
fn a_group_has_at_most_so_many_members() {
    let mut j = Journal::new();
    let admin = key(1);
    let owner = Principal::Account(id(0, 1));
    let number = j.state.last_number(&admin.public()) + 1;
    let g = Id {
        entry: Header::make_of(admin.public(), number),
        index: 0,
    };
    let members: Vec<Principal> = (0..=crate::state::MEMBERS_MAX)
        .map(|i| {
            let mut seed = [0; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Principal::Key(SecretKey::from_seed(&seed).public())
        })
        .collect();
    assert!(matches!(
        j.take(
            &admin,
            &[Act::Group {
                group: g,
                members: members.clone(),
                owner,
            }]
        ),
        Err(Refusal::BadForm(_))
    ));
    group(&mut j, &admin, owner, &members[..crate::state::MEMBERS_MAX]);
}

/// Makes, as Ann, a group `T` whose members are `width` groups of
/// [`MEMBERS_MAX`](crate::state::MEMBERS_MAX) keys each, owned by `T`, and
/// gives `T`'s owner to a key that no one uses. Each check of a member of
/// `T` looks at every key in it, and no answer in `T` is kept by itself,
/// as each comes back to `T`. Gives `T`.
fn wide_group(j: &mut Journal, ann: &SecretKey, ann_account: Id, width: u32) -> Id {
    let t = group(j, ann, Principal::Account(ann_account), &[]);
    let mut groups = Vec::new();
    let per_change = 16;
    for start in (0..width).step_by(per_change) {
        let number = j.state.last_number(&ann.public()) + 1;
        let make = Header::make_of(ann.public(), number);
        let acts: Vec<Act> = (start..width.min(start + per_change as u32))
            .map(|i| {
                let members = (0..crate::state::MEMBERS_MAX as u32)
                    .map(|m| {
                        let mut bytes = [0; 32];
                        bytes[..4].copy_from_slice(&i.to_le_bytes());
                        bytes[4..8].copy_from_slice(&m.to_le_bytes());
                        Principal::Key(fileos_core::PublicKey(bytes))
                    })
                    .collect();
                Act::Group {
                    group: Id {
                        entry: make,
                        index: i - start,
                    },
                    members,
                    owner: Principal::Group(t),
                }
            })
            .collect();
        for index in 0..acts.len() as u32 {
            groups.push(Principal::Group(Id { entry: make, index }));
        }
        j.take(ann, &acts)
            .unwrap_or_else(|r| panic!("groups: {r:?}"));
    }
    j.take(
        ann,
        &[Act::Group {
            group: t,
            members: groups,
            owner: Principal::Key(fileos_core::PublicKey([9; 32])),
        }],
    )
    .unwrap();
    t
}

#[test]
fn groups_one_account_makes_do_not_make_a_change_slow() {
    let mut j = Journal::new();
    let (ann_account, ann) = j.person(2, "Ann");
    let home = id(2, 1);
    // A check of Ann in her home goes through all of T: about 32 * 1024
    // steps.
    let t = wide_group(&mut j, &ann, ann_account, 32);
    j.take(
        &ann,
        &[Act::Give {
            to: Principal::Group(t),
            on: Resource::Node(home),
            permissions: vec![Permission::FilesCreate],
            effect: Effect::Deny,
        }],
    )
    .unwrap();
    // The answers are kept for the whole change, so 2000 acts pay for T
    // once.
    let acts: Vec<Act> = (0..2000)
        .map(|i| create(FileKind::Dir, home, &format!("d{i}"), None))
        .collect();
    let start = std::time::Instant::now();
    j.take(&ann, &acts).unwrap();
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(5),
        "2000 acts took {took:?}"
    );
    // An act that changes groups forgets the kept answers, so the next
    // check pays again. All the checks of a change have one budget of
    // steps: a change that needs more is refused, and fast.
    let tiny = group(&mut j, &ann, Principal::Account(ann_account), &[]);
    let pairs = crate::state::CHANGE_STEPS / (32 * 1024) + 1;
    let acts: Vec<Act> = (0..pairs)
        .flat_map(|i| {
            [
                create(FileKind::Dir, home, &format!("e{i}"), None),
                Act::Group {
                    group: tiny,
                    members: Vec::new(),
                    owner: Principal::Account(ann_account),
                },
            ]
        })
        .collect();
    let start = std::time::Instant::now();
    assert_eq!(j.take(&ann, &acts), Err(Refusal::TooLarge));
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(5),
        "a change over its steps took {took:?}"
    );
    // Fewer such acts fit.
    j.take(&ann, &acts[..acts.len() / 4]).unwrap();
}
