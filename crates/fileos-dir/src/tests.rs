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

fn create(name: &str, bytes: &[u8]) -> Act {
    Act::Create {
        name: name.into(),
        content: Content::of(bytes),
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

fn prefix(p: &str) -> Resource {
    Resource::Prefix(p.into())
}

fn first(entry: &Entry) -> Id {
    Id {
        entry: entry.hash(),
        index: 0,
    }
}

const WRITE: [Permission; 4] = [
    Permission::FilesRead,
    Permission::FilesCreate,
    Permission::FilesChange,
    Permission::FilesDelete,
];

/// A copy of `space` made from its entries in reverse order.
fn copy_backwards(space: &Space) -> Space {
    let mut entries = space.entries();
    let genesis = entries.remove(0);
    let mut copy = Space::from_genesis(&genesis).unwrap();
    entries.reverse();
    for e in entries {
        copy.insert(vec![e]).unwrap();
    }
    copy
}

#[test]
fn the_id_of_a_space_and_a_file_is_the_hash_of_the_entry_that_made_it() {
    let ming = key(1);
    let (mut space, genesis) = Space::create(who(&ming), &ming, 0, 7);
    assert_eq!(space.id(), genesis.hash());
    let e = space
        .write(&ming, 0, vec![create("2026/cat.jpg", b"cat")])
        .unwrap();
    let files = space.find("2026/cat.jpg");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].id, first(&e));
}

#[test]
fn bad_entries_are_not_taken() {
    let ming = key(1);
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
    let mut e = space.write(&ming, 0, vec![create("a", b"a")]).unwrap();
    e.header.seq = 9;
    let mut other = Space::from_genesis(&space.entries()[0]).unwrap();
    other.insert(vec![e]).unwrap_err();
    space.write(&ming, 0, vec![create("/a", b"a")]).unwrap_err();
    space
        .write(&ming, 0, vec![create("a/../b", b"a")])
        .unwrap_err();
}

#[test]
fn a_rename_keeps_the_id_and_moves_out_of_a_prefix_grant() {
    let (ming, mom, chat) = (key(1), key(2), key(3));
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
    let e = space
        .write(&ming, 0, vec![create("2026/cat.jpg", b"cat")])
        .unwrap();
    let cat = first(&e);
    space
        .write(
            &ming,
            0,
            vec![
                give(&mom, &[Permission::FilesRead], prefix("2026/")),
                give(&chat, &[Permission::FilesRead], Resource::File(cat)),
            ],
        )
        .unwrap();
    assert!(space.may_read(who(&mom), cat));
    assert!(space.may_read(who(&chat), cat));

    space
        .write(
            &ming,
            0,
            vec![Act::Change {
                file: cat,
                parents: vec![cat],
                name: "best/cat.jpg".into(),
                content: Some(Content::of(b"cat")),
                key: None,
            }],
        )
        .unwrap();
    assert_eq!(
        space
            .file(cat)
            .unwrap()
            .names()
            .into_iter()
            .collect::<Vec<_>>(),
        ["best/cat.jpg"]
    );
    assert!(!space.may_read(who(&mom), cat), "the file left the prefix");
    assert!(
        space.may_read(who(&chat), cat),
        "a grant on a file follows it"
    );
}

#[test]
fn grants_are_given_on_only_smaller() {
    let (ming, mom, ann) = (key(1), key(2), key(3));
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
    space
        .write(
            &ming,
            0,
            vec![give(
                &mom,
                &[Permission::FilesRead, Permission::AccessGive],
                prefix("2026/"),
            )],
        )
        .unwrap();
    // Less: fine.
    space
        .write(
            &mom,
            0,
            vec![give(&ann, &[Permission::FilesRead], prefix("2026/05/"))],
        )
        .unwrap();
    // A wider prefix, or a permission Mom does not have: not allowed.
    space
        .write(
            &mom,
            0,
            vec![give(&ann, &[Permission::FilesRead], prefix(""))],
        )
        .unwrap_err();
    space
        .write(
            &mom,
            0,
            vec![give(&ann, &[Permission::FilesChange], prefix("2026/"))],
        )
        .unwrap_err();
}

#[test]
fn taking_back_a_grant_takes_back_what_was_given_on_from_it() {
    let (ming, mom, ann) = (key(1), key(2), key(3));
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
    let g = space
        .write(
            &ming,
            0,
            vec![give(
                &mom,
                &[Permission::FilesRead, Permission::AccessGive],
                prefix(""),
            )],
        )
        .unwrap();
    space
        .write(
            &mom,
            0,
            vec![give(&ann, &[Permission::FilesRead], prefix(""))],
        )
        .unwrap();
    let all = prefix("");
    assert!(space.may(who(&ann), Permission::FilesRead, &all));
    space
        .write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();
    assert!(!space.may(who(&mom), Permission::FilesRead, &all));
    assert!(!space.may(who(&ann), Permission::FilesRead, &all));
    let anns = space
        .grants()
        .into_iter()
        .find(|g| g.given.to == who(&ann))
        .unwrap();
    assert!(!anns.in_effect, "the access page shows it as not in effect");
}

#[test]
fn a_deny_wins() {
    let (ming, mom) = (key(1), key(2));
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
    space
        .write(
            &ming,
            0,
            vec![
                give(&mom, &WRITE, prefix("")),
                Act::Give {
                    to: who(&mom),
                    effect: Effect::Deny,
                    permissions: vec![Permission::FilesCreate],
                    on: prefix("private/"),
                },
            ],
        )
        .unwrap();
    space.write(&mom, 0, vec![create("2026/a", b"a")]).unwrap();
    space
        .write(&mom, 0, vec![create("private/a", b"a")])
        .unwrap_err();
}

#[test]
fn writes_at_the_same_time_are_kept_side_by_side_and_the_order_does_not_matter() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Space::create(who(&ming), &ming, 0, 1);
    let e = a.write(&ming, 0, vec![create("notes", b"v1")]).unwrap();
    let notes = first(&e);
    a.write(&ming, 0, vec![give(&mom, &WRITE, prefix(""))])
        .unwrap();
    let mut b = copy_backwards(&a);

    let change = |bytes: &[u8]| Act::Change {
        file: notes,
        parents: vec![notes],
        name: "notes".into(),
        content: Some(Content::of(bytes)),
        key: None,
    };
    let x = a.write(&ming, 0, vec![change(b"ming")]).unwrap();
    let y = b.write(&mom, 0, vec![change(b"mom")]).unwrap();
    a.insert(vec![y]).unwrap();
    b.insert(vec![x]).unwrap();

    assert_eq!(a.digest(), b.digest());
    assert_eq!(copy_backwards(&a).digest(), a.digest());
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
            content: Some(Content::of(b"both")),
            key: None,
        }],
    )
    .unwrap();
    assert_eq!(a.file(notes).unwrap().versions.len(), 1);
}

#[test]
fn strong_removal_undoes_what_was_done_at_the_same_time() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Space::create(who(&ming), &ming, 0, 1);
    let g = a
        .write(&ming, 0, vec![give(&mom, &WRITE, prefix(""))])
        .unwrap();
    let mut b = copy_backwards(&a);

    // Mom writes, offline, while Ming takes her access back.
    let w = b.write(&mom, 0, vec![create("from-mom", b"hi")]).unwrap();
    assert_eq!(b.find("from-mom").len(), 1, "Mom reads her own write");
    let t = a
        .write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();

    a.insert(vec![w.clone()]).unwrap();
    b.insert(vec![t]).unwrap();
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.find("from-mom"), Vec::new());
    assert!(a.rejected().contains_key(&w.hash()));
}

#[test]
fn a_write_before_the_removal_stays() {
    let (ming, mom) = (key(1), key(2));
    let (mut a, _) = Space::create(who(&ming), &ming, 0, 1);
    let g = a
        .write(&ming, 0, vec![give(&mom, &WRITE, prefix(""))])
        .unwrap();
    let mut b = copy_backwards(&a);
    let w = b.write(&mom, 0, vec![create("from-mom", b"hi")]).unwrap();
    a.insert(vec![w]).unwrap();
    a.write(&ming, 0, vec![Act::Take { grant: first(&g) }])
        .unwrap();
    assert_eq!(a.find("from-mom").len(), 1);
}

#[test]
fn two_managers_who_take_each_other_at_the_same_time_both_lose_and_the_owner_stays() {
    let (ming, mom, dad) = (key(1), key(2), key(3));
    let manage = [
        Permission::AccessGive,
        Permission::AccessTake,
        Permission::FilesCreate,
    ];
    let (mut a, _) = Space::create(who(&ming), &ming, 0, 1);
    let e = a
        .write(
            &ming,
            0,
            vec![
                give(&mom, &manage, prefix("")),
                give(&dad, &manage, prefix("")),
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
    let all = prefix("");
    assert!(!a.may(who(&mom), Permission::FilesCreate, &all));
    assert!(!a.may(who(&dad), Permission::FilesCreate, &all));
    assert!(a.may(who(&ming), Permission::FilesCreate, &all));
    a.write(&ming, 0, vec![create("still-here", b"")]).unwrap();
}

fn group(space: &mut Space, by: &SecretKey, owner: Principal) -> Id {
    first(&space.write(by, 0, vec![Act::Group { owner }]).unwrap())
}

fn add(space: &mut Space, by: &SecretKey, to: Principal, group: Id) -> Id {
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
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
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
                on: prefix("photos/"),
            }],
        )
        .unwrap();
    let photos = prefix("photos/");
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
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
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
    let (mut space, _) = Space::create(who(&ming), &ming, 0, 1);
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
    let (mut space, _) = Space::create(who(&mom), &mom, 0, 1);
    space
        .write(
            &mom,
            0,
            vec![Act::Give {
                to: ming.principal(),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead, Permission::FilesCreate],
                on: prefix(""),
            }],
        )
        .unwrap();
    let all = prefix("");
    assert!(!space.may(who(&laptop), Permission::FilesRead, &all));

    // Anyone may write a vouch: it proves itself.
    space.write(&mom, 0, vec![ming.vouch(&laptop)]).unwrap();
    space.write(&laptop, 0, vec![ming.vouch(&phone)]).unwrap();
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    assert!(space.may(who(&phone), Permission::FilesRead, &all));
    assert!(!space.may(who(&stranger), Permission::FilesRead, &all));
    space
        .write(&phone, 0, vec![create("from-phone", b"hi")])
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
        .write(&phone, 0, vec![create("after", b"x")])
        .unwrap_err();

    // It all stays after compaction.
    space.checkpoint(&mom, 1, Retention::default()).unwrap();
    assert!(space.compact());
    assert!(space.may(who(&laptop), Permission::FilesRead, &all));
    assert!(!space.may(who(&phone), Permission::FilesRead, &all));
    let fresh = Space::from_snapshot(space.base().unwrap().clone()).unwrap();
    assert!(fresh.may(who(&laptop), Permission::FilesRead, &all));
    assert!(!fresh.may(who(&phone), Permission::FilesRead, &all));
    assert_eq!(fresh.digest(), space.digest());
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
    let (mut space, genesis) = Space::create(Principal::Key(source), &owner, 1, 2);
    let item = space
        .write(&owner, 2, vec![create("file", b"bytes")])
        .unwrap();
    let hash = Hash::of(b"bytes");
    let id = space.id();
    let mut follower = Node::new(SecretKey::from_seed(&[8; 32]), 3);
    follower.connected(source);
    follower.follow(id);
    let step = follower.receive(
        source,
        Msg::Entries {
            space: id,
            entries: vec![genesis, item],
        },
        &Empty,
    );
    assert!(step.out.contains(&(source, Msg::WantContent(hash))));

    follower.disconnected(source);
    follower.connected(source);
    let offer = Msg::Have(vec![(id, space.logs())]);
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
    let (mut space, _) = Space::create(who(&mom), &mom, 0, 1);
    space
        .write(
            &mom,
            0,
            vec![Act::Give {
                to: ming.principal(),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead],
                on: prefix(""),
            }],
        )
        .unwrap();
    space
        .write(&mom, 0, vec![ming.vouch(&laptop), ming.vouch(&phone)])
        .unwrap();
    let all = prefix("");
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
    assert!(space.compact());
    let fresh = Space::from_snapshot(space.base().unwrap().clone()).unwrap();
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
            Msg::WantEntries { space, hashes } if *to == peer && *space == id => {
                Some(hashes.clone())
            }
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn an_entry_that_waits_for_ever_asks_for_its_parents_by_hash_once() {
    let owner = key(7);
    let source = owner.public();
    let (space, genesis) = Space::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let mut follower = Node::new(key(8), 3);
    follower.connected(source);
    follower.follow(id);
    follower.receive(
        source,
        Msg::Entries {
            space: id,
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
        &[create("x", b"x")],
        &key(9),
    );
    let step = follower.receive(
        source,
        Msg::Entries {
            space: id,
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
            space: id,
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
                &[create("x", b"x")],
                &key(10),
            )
        })
        .collect();
    let step = follower.receive(
        source,
        Msg::Entries {
            space: id,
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
    let (mut space, genesis) = Space::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let one = space.write(&owner, 2, vec![create("a", b"a")]).unwrap();
    let two = space.write(&owner, 3, vec![create("b", b"b")]).unwrap();
    let mut follower = Node::new(key(8), 3);
    follower.connected(source);
    follower.follow(id);
    follower.receive(
        source,
        Msg::Entries {
            space: id,
            entries: vec![genesis],
        },
        &NoContents,
    );

    // `two` comes first: the node asks for `one`, which it comes after.
    let step = follower.receive(
        source,
        Msg::Entries {
            space: id,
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
            space: id,
            entries: vec![one],
        },
        &NoContents,
    );
    assert_eq!(follower.asked_entries(), 0);
    assert_eq!(follower.space(id).unwrap().logs()[&source], 3);
}

#[test]
fn entries_asked_for_by_hash_go_only_to_a_node_that_may_keep_the_space() {
    let owner = key(7);
    let reader = key(8);
    let (mut space, _) = Space::create(who(&owner), &owner, 1, 2);
    let id = space.id();
    let item = space.write(&owner, 2, vec![create("a", b"a")]).unwrap();
    space
        .write(
            &owner,
            3,
            vec![give(&reader, &[Permission::FilesRead], prefix(""))],
        )
        .unwrap();
    let mut node = Node::new(owner, 4);
    node.insert(space);
    let ask = Msg::WantEntries {
        space: id,
        hashes: vec![item.hash(), Hash::of(b"nothing")],
    };

    let step = node.receive(reader.public(), ask.clone(), &NoContents);
    assert_eq!(
        step.out,
        vec![(
            reader.public(),
            Msg::Entries {
                space: id,
                entries: vec![item],
            }
        )]
    );
    let step = node.receive(key(9).public(), ask, &NoContents);
    assert_eq!(step.out, Vec::new());
}

/// The hashes of the entries that a node with `space` sends to its owner
/// in answer to a Have with `logs`.
fn sent_for_have(space: &Space, logs: BTreeMap<PublicKey, u64>) -> Vec<Hash> {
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
    let (mut space, _) = Space::create(who(&owner), &owner, 1, 2);
    let one = space.write(&owner, 2, vec![create("a", b"a")]).unwrap();

    // A peer with every number gets the head again: it may have another
    // entry at that number.
    assert_eq!(sent_for_have(&space, space.logs()), vec![one.hash()]);
    // A peer that lacks it by number gets it once.
    let mut logs = space.logs();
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
            &[create("x", b"x")],
            &key(100 + n),
        );
        space.insert(vec![other]).unwrap();
    }
    assert!(space.heads().len() > sync::HEADS_MAX);
    assert!(sent_for_have(&space, space.logs()).len() <= sync::HEADS_MAX);
}
