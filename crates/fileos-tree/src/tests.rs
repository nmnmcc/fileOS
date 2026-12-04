// SPDX-License-Identifier: AGPL-3.0-only

mod access;
mod accounts;
mod files;
mod props;

use std::collections::BTreeSet;

use fileos_content::{Content, Contents};
use fileos_core::{Bytes, Hash, SecretKey, decode, encode};

use crate::entry::{
    AccountAct, Act, Change, Conflicts, Effect, FileKind, Header, Id, IfExists, Permission, Pos,
    Principal, Resource, Retention,
};
use crate::journal::{
    BatchHead, Ceremony, ChainError, Handover, Record, Snapshot, SystemAct, What, verify_chain,
};
use crate::keys::{unwrap, wrap};
use crate::msg::{FeedItem, Msg, Row};
use crate::outcome::{Effects, Extras, Lack, Outcome, Refusal};
use crate::roles::{Authority, AuthorityPolicy, Client};
use crate::rules::{Ctx, Mode, apply, lacks, replays, take};
use crate::state::State;

pub(crate) fn key(n: u8) -> SecretKey {
    SecretKey::from_seed(&[n; 32])
}

pub(crate) fn id(n: u8, index: u32) -> Id {
    Id {
        entry: Hash::of(&[n]),
        index,
    }
}

pub(crate) struct NoContents;

impl Contents for NoContents {
    fn has(&self, _: Hash) -> bool {
        false
    }
    fn get(&self, _: Hash) -> Option<Vec<u8>> {
        None
    }
}

/// A store of content that has every chunk, and no lists of chunks.
pub(crate) struct AllContents;

impl Contents for AllContents {
    fn has(&self, _: Hash) -> bool {
        true
    }
    fn get(&self, _: Hash) -> Option<Vec<u8>> {
        None
    }
}

pub(crate) fn ctx() -> Ctx<'static> {
    Ctx {
        now: 0,
        contents: &NoContents,
        mode: Mode::Judge,
        pos: Pos::default(),
    }
}

/// A journal with its records, and the state they make.
pub(crate) struct Journal {
    pub(crate) state: State,
    pub(crate) records: Vec<Record>,
}

impl Journal {
    /// The genesis record, with the admin's device `key(1)`.
    fn new() -> Self {
        let mut j = Self {
            state: State::new(),
            records: Vec::new(),
        };
        j.push(What::System {
            act: SystemAct::Genesis {
                top: id(0, 0),
                admin: id(0, 1),
                name: "admin".into(),
                home: id(0, 2),
                device: key(1).public(),
                label: "laptop".into(),
                authority: key(100).public(),
            },
            effects: Effects::default(),
        });
        j
    }

    /// The place and time of the next record.
    pub(crate) fn next(&self) -> (Pos, u64) {
        let pos = self.records.last().map_or(Pos::default(), |r| Pos {
            term: r.pos.term,
            seq: r.pos.seq + 1,
        });
        (pos, 1000 + pos.seq)
    }

    /// The context in which the authority judges the next change.
    pub(crate) fn ctx(&self) -> Ctx<'static> {
        let (pos, now) = self.next();
        Ctx {
            now,
            contents: &AllContents,
            mode: Mode::Judge,
            pos,
        }
    }

    pub(crate) fn push(&mut self, what: What) -> &Record {
        let (pos, now) = self.next();
        let prev = self.records.last().map_or(Hash::default(), Record::hash);
        let record = Record {
            pos,
            prev,
            time: now,
            what,
        };
        apply(&mut self.state, &record);
        self.records.push(record);
        self.records.last().expect("just pushed")
    }

    pub(crate) fn system(&mut self, act: AccountAct, ceremony: Ceremony) {
        self.push(What::System {
            act: SystemAct::Account { act, ceremony },
            effects: Effects::default(),
        });
    }

    pub(crate) fn tree(&self) -> Hash {
        self.state.tree().expect("genesis")
    }

    /// The top dir.
    pub(crate) fn top(&self) -> Id {
        self.state.top().expect("genesis")
    }

    /// Signs `acts` as `by` with its next number and `make`, and sends the
    /// change to the authority, as [`Journal::submit`] does.
    pub(crate) fn take(&mut self, by: &SecretKey, acts: &[Act]) -> Result<Effects, Refusal> {
        let number = self.state.last_number(&by.public()) + 1;
        let change = sign(by, self.tree(), number, acts);
        self.submit(&change)
    }

    /// What the authority does with `change`: it judges it and writes the
    /// record. Each taken change is checked: `apply` gives the state that
    /// `take` saw.
    pub(crate) fn submit(&mut self, change: &Change) -> Result<Effects, Refusal> {
        let ctx = self.ctx();
        assert_eq!(lacks(&self.state, change, &ctx), None);
        match take(&self.state, change, &ctx) {
            Ok((effects, extras)) => {
                assert_eq!(extras, Extras::default(), "take makes no keys");
                let what = What::Taken {
                    change: change.clone(),
                    effects: effects.clone(),
                    extras,
                };
                let before = self.state.clone();
                let record = self.push(what).clone();
                assert!(
                    replays(&before, &record, &AllContents),
                    "apply gives the state that take saw"
                );
                Ok(effects)
            }
            Err(reason) => {
                self.push(What::Refused {
                    author: change.header.author,
                    number: change.header.number,
                    change: change.hash(),
                    reason: reason.clone(),
                });
                Err(reason)
            }
        }
    }

    /// An account named `name`, with the device `key(n)`, as the authority
    /// writes it after an invite. Its ID is `id(n, 0)` and its home
    /// `id(n, 1)`.
    pub(crate) fn person(&mut self, n: u8, name: &str) -> (Id, SecretKey) {
        let account = id(n, 0);
        let invite = Ceremony::Invite {
            code: Hash::of(&[n]),
        };
        self.system(
            AccountAct::Add {
                account,
                name: name.into(),
                home: id(n, 1),
            },
            invite.clone(),
        );
        self.system(
            AccountAct::AddDevice {
                account,
                key: key(n).public(),
                label: "phone".into(),
                proof: None,
            },
            invite,
        );
        (account, key(n))
    }
}

/// The ID of what act `index` of the newest change of `by` made.
pub(crate) fn made(j: &Journal, by: &SecretKey, index: u32) -> Id {
    Id {
        entry: Header::make_of(by.public(), j.state.last_number(&by.public())),
        index,
    }
}

/// Makes a dir named `name` in `dir` as `by`, and gives its ID.
pub(crate) fn mkdir(j: &mut Journal, by: &SecretKey, dir: Id, name: &str) -> Id {
    j.take(by, &[create(FileKind::Dir, dir, name, None)])
        .unwrap_or_else(|r| panic!("mkdir {name}: {r:?}"));
    made(j, by, 0)
}

/// Makes a file named `name` in `dir` as `by`, with its name as content.
pub(crate) fn put(j: &mut Journal, by: &SecretKey, dir: Id, name: &str) -> Id {
    j.take(
        by,
        &[create(
            FileKind::File,
            dir,
            name,
            Some(Content::of(name.as_bytes())),
        )],
    )
    .unwrap_or_else(|r| panic!("put {name}: {r:?}"));
    made(j, by, 0)
}

pub(crate) fn create(kind: FileKind, dir: Id, name: &str, content: Option<Content>) -> Act {
    Act::Create {
        kind,
        dir,
        name: name.into(),
        content,
        if_exists: IfExists::Fail,
    }
}

pub(crate) fn give(to: Principal, permissions: &[Permission], on: Id) -> Act {
    Act::Give {
        to,
        on: Resource::Node(on),
        permissions: permissions.to_vec(),
        effect: Effect::Allow,
    }
}

/// A move of `node` from `from` to `to`, with the name `name`.
pub(crate) fn mv(node: Id, from: Id, to: Id, name: &str) -> Act {
    Act::Move {
        node,
        from,
        to,
        name: name.into(),
        if_exists: IfExists::Fail,
    }
}

pub(crate) fn who(k: &SecretKey) -> Principal {
    Principal::Key(k.public())
}

pub(crate) const WRITE: [Permission; 5] = [
    Permission::FilesList,
    Permission::FilesRead,
    Permission::FilesCreate,
    Permission::FilesChange,
    Permission::FilesDelete,
];

pub(crate) fn sign(key: &SecretKey, tree: Hash, number: u64, acts: &[Act]) -> Change {
    Change::sign(
        key,
        tree,
        number,
        Header::make_of(key.public(), number),
        Pos::default(),
        5,
        acts,
    )
}

fn every_act() -> Vec<Act> {
    let (a, b, c) = (id(1, 0), id(2, 0), id(3, 0));
    let content = Content::of(b"hello");
    let mut acts = vec![
        Act::Create {
            kind: FileKind::File,
            dir: a,
            name: "x".into(),
            content: Some(content),
            if_exists: IfExists::Rename,
        },
        Act::Write {
            file: b,
            base: Some(c),
            content,
        },
        Act::Move {
            node: b,
            from: a,
            to: c,
            name: "y".into(),
            if_exists: IfExists::Fail,
        },
        Act::Ref {
            dir: a,
            child: b,
            name: "z".into(),
        },
        Act::Unref { dir: a, child: b },
        Act::Delete {
            node: b,
            from: a,
            base: None,
        },
        Act::Restore { node: b, to: None },
        Act::Purge { node: b },
        Act::Resolve { file: b, keep: c },
        Act::Give {
            to: Principal::Account(a),
            on: Resource::Node(b),
            permissions: vec![Permission::FilesRead, Permission::FilesList],
            effect: Effect::Allow,
        },
        Act::Take { grant: c },
        Act::Group {
            group: c,
            members: vec![Principal::Key(key(1).public()), Principal::Group(a)],
            owner: Principal::Account(a),
        },
        Act::SetRetention {
            dir: a,
            retention: Retention::default(),
        },
        Act::SetQuota {
            on: Resource::Account(a),
            bytes: Some(1 << 30),
        },
        Act::SetPolicy {
            dir: a,
            conflicts: Conflicts::default(),
        },
    ];
    acts.extend(every_account_act().into_iter().map(Act::Account));
    acts
}

fn every_account_act() -> Vec<AccountAct> {
    let (a, b) = (id(1, 0), id(2, 0));
    vec![
        AccountAct::Add {
            account: a,
            name: "Ann".into(),
            home: b,
        },
        AccountAct::Off { account: a },
        AccountAct::On { account: a },
        AccountAct::Admin {
            account: a,
            on: true,
        },
        AccountAct::add_device(Hash::of(b"t"), a, &key(2), "phone"),
        AccountAct::AddDevice {
            account: a,
            key: key(3).public(),
            label: "tablet".into(),
            proof: None,
        },
        AccountAct::RemoveDevice {
            key: key(2).public(),
        },
        AccountAct::AddPasskey {
            account: a,
            credential: Bytes(vec![1, 2, 3]),
            public_key: Bytes(vec![4; 65]),
            alg: -7,
        },
        AccountAct::RemovePasskey {
            credential: Bytes(vec![1, 2, 3]),
        },
        AccountAct::AddAppPassword {
            account: a,
            id: b,
            hash: Hash::of(b"secret"),
            label: "WebDAV".into(),
            scopes: vec!["webdav".into()],
        },
        AccountAct::RemoveAppPassword { id: b },
    ]
}

#[test]
fn a_change_is_signed_and_opens() {
    let tree = Hash::of(b"tree");
    let acts = every_act();
    let change = sign(&key(1), tree, 1, &acts);
    assert_eq!(change.open().unwrap(), acts);
    assert_eq!(change.header.author, key(1).public());
    assert_eq!(change.header.tree, tree);
    let back: Change = decode(&encode(&change)).unwrap();
    assert_eq!(back, change);
    assert_eq!(back.hash(), change.hash());
}

#[test]
fn a_changed_body_does_not_open() {
    let acts = [Act::Purge { node: id(1, 0) }];
    let change = sign(&key(1), Hash::of(b"tree"), 1, &acts);

    let mut body = change.clone();
    body.body.0.push(0);
    assert!(matches!(body.open(), Err(Refusal::BadForm(_))));

    let mut header = change.clone();
    header.header.number = 2;
    assert_eq!(header.open(), Err(Refusal::BadSignature));

    let mut author = change.clone();
    author.header.author = key(2).public();
    assert_eq!(author.open(), Err(Refusal::BadSignature));

    let mut garbage = change.clone();
    garbage.body = Bytes(vec![0xff; 4]);
    garbage.header.body = Hash::of(&garbage.body.0);
    garbage.sig = key(1).sign(&encode(&("fileOS change", &garbage.header)));
    assert!(matches!(garbage.open(), Err(Refusal::BadForm(_))));

    let mut large = change;
    large.body = Bytes(vec![0; crate::entry::CHANGE_MAX + 1]);
    assert_eq!(large.open(), Err(Refusal::TooLarge));
}

#[test]
fn ids_stay_when_a_change_is_signed_again() {
    let tree = Hash::of(b"tree");
    let (old, new) = (key(1), key(2));
    let acts = [Act::Create {
        kind: FileKind::Dir,
        dir: id(0, 0),
        name: "photos".into(),
        content: None,
        if_exists: IfExists::Fail,
    }];
    let first = sign(&old, tree, 7, &acts);
    // A new device key signs it again, with its own number, and the same make.
    let again = Change::sign(&new, tree, 1, first.header.make, Pos::default(), 6, &acts);
    assert_eq!(again.open().unwrap(), acts);
    assert_ne!(again.hash(), first.hash());
    assert_eq!(again.header.id(0), first.header.id(0));
    assert_eq!(first.header.id(0).entry, Header::make_of(old.public(), 7));
    // Another number or author makes other IDs.
    assert_ne!(
        Header::make_of(old.public(), 8),
        Header::make_of(old.public(), 7)
    );
    assert_ne!(
        Header::make_of(new.public(), 7),
        Header::make_of(old.public(), 7)
    );
}

#[test]
fn an_id_has_one_text_form() {
    let a = Id {
        entry: Hash::of(b"a"),
        index: 42,
    };
    let text = a.to_string();
    assert_eq!(text, format!("{}-42", Hash::of(b"a")));
    assert_eq!(text.parse::<Id>().unwrap(), a);
    let zero = Id { index: 0, ..a };
    assert_eq!(zero.to_string().parse::<Id>().unwrap(), zero);
    assert!(!text.contains([':', '/', ' ']));
    let hex = Hash::of(b"a").to_string();
    for bad in [
        String::new(),
        hex.clone(),
        format!("{hex}:42"),
        format!("{hex}-"),
        format!("{hex}-042"),
        format!("{hex}-+42"),
        format!("{hex}--42"),
        format!("{hex}-4294967296"),
        format!("{}-42", hex.to_uppercase()),
        format!("{}-42", &hex[..62]),
        format!("+{}-42", &hex[1..]),
    ] {
        assert!(bad.parse::<Id>().is_err(), "{bad:?} is taken");
    }
}

#[test]
fn every_refusal_has_a_stable_code() {
    let n = id(1, 0);
    let all = [
        (Refusal::BadForm("x".into()), "bad-form"),
        (Refusal::BadSignature, "bad-signature"),
        (Refusal::WrongTree, "wrong-tree"),
        (Refusal::TooLarge, "too-large"),
        (Refusal::TooDeep, "too-deep"),
        (Refusal::UnknownDevice, "unknown-device"),
        (Refusal::DeviceTakenBack, "device-taken-back"),
        (Refusal::AccountOff, "account-off"),
        (
            Refusal::Denied {
                permission: Permission::FilesRead,
                on: n,
            },
            "denied",
        ),
        (Refusal::NotThere { id: n }, "not-there"),
        (
            Refusal::DependsOnRefused { number: 3 },
            "depends-on-refused",
        ),
        (Refusal::BadName, "bad-name"),
        (
            Refusal::NameTaken {
                dir: n,
                name: "a".into(),
            },
            "name-taken",
        ),
        (Refusal::Cycle { dir: n, child: n }, "cycle"),
        (Refusal::NotADir, "not-a-dir"),
        (Refusal::IsADir, "is-a-dir"),
        (Refusal::TopDir, "top-dir"),
        (Refusal::NotEmpty, "not-empty"),
        (
            Refusal::ChangedSinceSeen {
                file: n,
                now: vec![n],
            },
            "changed-since-seen",
        ),
        (
            Refusal::QuotaFull {
                on: Resource::Account(n),
                used: 1,
                limit: 1,
            },
            "quota-full",
        ),
        (Refusal::IdTaken, "id-taken"),
        (Refusal::AuthorityChanged { term: 2 }, "authority-changed"),
        (Refusal::Busy { retry_after_ms: 5 }, "busy"),
    ];
    let mut codes = BTreeSet::new();
    for (refusal, code) in &all {
        assert_eq!(refusal.code(), *code);
        assert!(codes.insert(*code), "{code} is used twice");
        assert!(refusal.error().to_string().contains(code));
        let back: Refusal = decode(&encode(refusal)).unwrap();
        assert_eq!(&back, refusal);
    }
    assert!(
        Refusal::Denied {
            permission: Permission::FilesRead,
            on: n
        }
        .error()
        .is_denied()
    );
    assert!(Refusal::NotThere { id: n }.error().is_not_found());
    assert!(Refusal::Busy { retry_after_ms: 1 }.error().is_unavailable());
    assert!(Refusal::BadName.error().is_invalid());
}

#[test]
fn records_make_a_chain_and_a_broken_link_is_found() {
    let mut j = Journal::new();
    let tree = j.tree();
    assert_eq!(
        tree,
        j.records[0].hash(),
        "the genesis record names the tree"
    );
    j.push(What::Refused {
        author: key(5).public(),
        number: 1,
        change: Hash::of(b"c"),
        reason: Refusal::UnknownDevice,
    });
    j.push(What::System {
        act: SystemAct::ReplicaAdded {
            key: key(6).public(),
            trusted: false,
        },
        effects: Effects::default(),
    });
    let last = j.records.last().unwrap().hash();
    assert_eq!(verify_chain(Hash::default(), &j.records), Ok(last));
    assert_eq!(verify_chain(last, &[]), Ok(last));
    assert_eq!(verify_chain(tree, &j.records[1..]), Ok(last));
    assert_eq!(j.state.head(), Some((j.records.last().unwrap().pos, last)));

    let mut changed = j.records.clone();
    changed[1].time += 1;
    assert_eq!(
        verify_chain(Hash::default(), &changed),
        Err(ChainError::Link { at: 2 })
    );
    assert_eq!(
        verify_chain(Hash::of(b"other"), &j.records),
        Err(ChainError::Link { at: 0 })
    );

    let mut gap = j.records.clone();
    gap[2].pos.seq += 1;
    assert_eq!(
        verify_chain(Hash::default(), &gap),
        Err(ChainError::Order { at: 2 })
    );

    // A new term goes on with the next number; an older term does not.
    let mut term = j.records.clone();
    term[2].pos.term = 1;
    verify_chain(Hash::default(), &term).unwrap();
    term[1].pos.term = 2;
    term[2].prev = term[1].hash();
    assert_eq!(
        verify_chain(Hash::default(), &term),
        Err(ChainError::Order { at: 2 })
    );
}

#[test]
fn cbor_round_trip_of_every_act_and_account_act() {
    for act in every_act() {
        let back: Act = decode(&encode(&act)).unwrap();
        assert_eq!(back, act);
    }
    for act in every_account_act() {
        let back: AccountAct = decode(&encode(&act)).unwrap();
        assert_eq!(back, act);
    }
    let permissions: Vec<Permission> = decode(&encode(&vec![Permission::FilesRead])).unwrap();
    assert_eq!(permissions, [Permission::FilesRead]);
    assert_eq!(
        encode(&Permission::FilesRead),
        encode(&"files.read"),
        "permissions are their names"
    );

    let change = sign(&key(1), Hash::of(b"t"), 1, &every_act());
    let head = BatchHead::sign(&key(100), Hash::of(b"t"), Pos::default(), Hash::of(b"r"));
    let record = Record {
        pos: Pos::default(),
        prev: Hash::default(),
        time: 1,
        what: What::Taken {
            change: change.clone(),
            effects: Effects::default(),
            extras: Extras::default(),
        },
    };
    let msgs = [
        Msg::Submit(vec![change]),
        Msg::Outcome {
            number: 1,
            outcome: Outcome::NotYet(Lack::Gap { expected: 1 }),
        },
        Msg::Outcome {
            number: 2,
            outcome: Outcome::Refused(Refusal::BadName),
        },
        Msg::Feed {
            dir: id(1, 0),
            items: vec![
                FeedItem::Record(Box::new(record.clone())),
                FeedItem::Appear {
                    node: id(2, 0),
                    under: id(1, 0),
                },
                FeedItem::Gone { node: id(2, 0) },
                FeedItem::AccessChanged,
            ],
            head: head.clone(),
        },
        Msg::Listing {
            dir: id(1, 0),
            rows: vec![Row {
                id: id(2, 0),
                kind: FileKind::File,
                name: "a".into(),
                heads: vec![(id(2, 0), Content::of(b"a"))],
            }],
            at: Pos::default(),
            more: false,
        },
        Msg::Journal {
            records: vec![record],
            head,
        },
        Msg::Content {
            hash: Hash::of(b"a"),
            bytes: Bytes(b"a".to_vec()),
        },
    ];
    for msg in msgs {
        assert_eq!(Msg::decode(&msg.encode()).unwrap(), msg);
    }
}

#[test]
fn a_new_invitee_device_is_registered_by_the_authority() {
    let mut j = Journal::new();
    let tree = j.tree();
    let (ann, phone) = (id(7, 0), key(2));

    // The admin's first device is known from the genesis record.
    let admin = j.state.account(&id(0, 1)).unwrap();
    assert!(admin.admin && !admin.off);
    assert_eq!(j.state.account_of(&key(1).public()), Ok(id(0, 1)));

    // A new device cannot sign its own credentials: the authority does not
    // know its key.
    let own = sign(
        &phone,
        tree,
        1,
        &[Act::Account(AccountAct::add_device(
            tree, ann, &phone, "phone",
        ))],
    );
    assert_eq!(take(&j.state, &own, &ctx()), Err(Refusal::UnknownDevice));

    // So after fileos-auth checks the invite, the authority writes them.
    let invite = Ceremony::Invite {
        code: Hash::of(b"code"),
    };
    j.system(
        AccountAct::Add {
            account: ann,
            name: "Ann".into(),
            home: id(7, 1),
        },
        invite.clone(),
    );
    j.system(
        AccountAct::AddPasskey {
            account: ann,
            credential: Bytes(vec![9, 9]),
            public_key: Bytes(vec![4; 65]),
            alg: -7,
        },
        invite.clone(),
    );
    j.system(
        AccountAct::AddDevice {
            account: ann,
            key: phone.public(),
            label: "phone".into(),
            proof: None,
        },
        invite,
    );
    assert_eq!(j.state.account_of(&phone.public()), Ok(ann));
    assert_eq!(j.state.passkey(&[9, 9]).unwrap().account, ann);
    assert_eq!(j.state.account_named("Ann").unwrap().home, id(7, 1));

    // A change for another tree is refused before anything else.
    let other = sign(&phone, Hash::of(b"other"), 1, &own.open().unwrap());
    assert_eq!(take(&j.state, &other, &ctx()), Err(Refusal::WrongTree));
    let empty = sign(&phone, tree, 1, &[]);
    assert!(matches!(
        take(&j.state, &empty, &ctx()),
        Err(Refusal::BadForm(_))
    ));
}

#[test]
fn the_account_view_follows_the_journal() {
    let mut j = Journal::new();
    let tree = j.tree();
    let admin = id(0, 1);
    let ann = id(7, 0);
    // A device that is known signs acts on accounts in a change.
    let change = sign(
        &key(1),
        tree,
        1,
        &[
            Act::Account(AccountAct::Add {
                account: ann,
                name: "Ann".into(),
                home: id(7, 1),
            }),
            Act::Account(AccountAct::add_device(tree, ann, &key(2), "phone")),
            Act::Account(AccountAct::AddAppPassword {
                account: ann,
                id: id(7, 2),
                hash: Hash::of(b"0123456789abcdef"),
                label: "WebDAV".into(),
                scopes: vec!["webdav".into()],
            }),
        ],
    );
    j.push(What::Taken {
        change,
        effects: Effects::default(),
        extras: Extras::default(),
    });
    assert_eq!(j.state.last_number(&key(1).public()), 1);
    assert_eq!(j.state.last_number(&key(2).public()), 0);
    assert_eq!(j.state.accounts().count(), 2);
    assert_eq!(j.state.devices_of(ann).count(), 1);
    assert_eq!(j.state.devices_of(admin).count(), 1);

    let password = j.state.app_password(ann, b"0123456789abcdef").unwrap();
    assert_eq!(password.id, id(7, 2));
    assert!(j.state.app_password(ann, b"wrong").is_none());
    assert!(j.state.app_password(admin, b"0123456789abcdef").is_none());

    j.system(AccountAct::Off { account: ann }, Ceremony::Pairing);
    assert_eq!(
        j.state.account_of(&key(2).public()),
        Err(Refusal::AccountOff)
    );
    j.system(AccountAct::On { account: ann }, Ceremony::Pairing);
    assert_eq!(j.state.account_of(&key(2).public()), Ok(ann));
    j.system(
        AccountAct::RemoveDevice {
            key: key(2).public(),
        },
        Ceremony::Pairing,
    );
    assert_eq!(
        j.state.account_of(&key(2).public()),
        Err(Refusal::DeviceTakenBack)
    );
    assert_eq!(
        j.state.account_of(&key(3).public()),
        Err(Refusal::UnknownDevice)
    );
    j.system(
        AccountAct::RemoveAppPassword { id: id(7, 2) },
        Ceremony::Pairing,
    );
    assert!(j.state.app_password(ann, b"0123456789abcdef").is_none());
    assert_eq!(j.state.app_passwords_of(ann).count(), 0);

    // A device taken back cannot sign acts on accounts either.
    let late = sign(
        &key(2),
        tree,
        1,
        &[Act::Account(AccountAct::Off { account: admin })],
    );
    assert_eq!(take(&j.state, &late, &ctx()), Err(Refusal::DeviceTakenBack));
}

#[test]
fn the_state_has_one_form_and_one_digest() {
    let mut j = Journal::new();
    let before = j.state.digest();
    let bytes = j.state.encode();
    let back = State::decode(&bytes).unwrap();
    assert_eq!(back, j.state);
    assert_eq!(back.digest(), before);

    // The same records give the same state on another node.
    let mut other = State::new();
    for record in &j.records {
        apply(&mut other, record);
    }
    assert_eq!(other.digest(), before);

    j.system(
        AccountAct::AddPasskey {
            account: id(0, 1),
            credential: Bytes(vec![1]),
            public_key: Bytes(vec![2]),
            alg: -8,
        },
        Ceremony::Passkey {
            credential: Bytes(vec![1]),
        },
    );
    assert_ne!(j.state.digest(), before);
    assert_eq!(State::decode(&j.state.encode()).unwrap(), j.state);
    State::decode(b"not a state").unwrap_err();
}

#[test]
fn a_key_opens_down_the_tree_and_not_up() {
    let mut j = Journal::new();
    let mut n = 0_u8;
    let mut fill = |out: &mut [u8]| {
        n += 1;
        out.fill(n);
    };
    let (top, docs, file) = (id(0, 0), id(8, 0), id(8, 1));
    let (top_key, docs_key, data_key) = ([1; 32], [2; 32], [3; 32]);
    let docs_wrap = wrap(&top_key, top, docs, &docs_key, &mut fill);
    let file_wrap = wrap(&docs_key, docs, file, &data_key, &mut fill);
    assert_ne!(docs_wrap.nonce, file_wrap.nonce);
    assert_eq!(unwrap(&top_key, &docs_wrap), Some(docs_key));
    assert_eq!(unwrap(&docs_key, &docs_wrap), None);
    let mut moved = file_wrap.clone();
    moved.dir = top;
    assert_eq!(
        unwrap(&docs_key, &moved),
        None,
        "the dir is bound to the wrap"
    );
    let mut copied = file_wrap.clone();
    copied.to = docs;
    assert_eq!(unwrap(&docs_key, &copied), None, "the node is bound too");
    let mut other = file_wrap.clone();
    other.commit = fileos_content::crypto::commit(&docs_key);
    assert_eq!(unwrap(&docs_key, &other), None, "the commitment is checked");

    // The authority puts the wraps it made in the record of the change.
    let change = sign(
        &key(1),
        j.tree(),
        1,
        &[Act::Account(AccountAct::Admin {
            account: id(0, 1),
            on: true,
        })],
    );
    j.push(What::Taken {
        change,
        effects: Effects::default(),
        extras: Extras {
            wraps: vec![docs_wrap.clone(), file_wrap.clone()],
            sealed: Vec::new(),
        },
    });
    assert_eq!(j.state.wrap(&file), Some(&file_wrap));
    assert_eq!(j.state.key_chain(&file), Some(vec![&docs_wrap, &file_wrap]));
    assert_eq!(j.state.key_chain(&top), Some(Vec::new()));
    assert_eq!(j.state.open_key(&top_key, &file), Some(data_key));
    assert_eq!(j.state.open_key(&top_key, &docs), Some(docs_key));
    assert_eq!(
        j.state.open_key(&docs_key, &file),
        None,
        "only from the top"
    );
    assert_eq!(j.state.open_key(&top_key, &id(9, 0)), None);
}

#[test]
fn batch_heads_snapshots_and_handovers_are_signed() {
    let (authority, admin) = (key(100), key(1));
    let tree = Hash::of(b"tree");
    let pos = Pos { term: 0, seq: 4 };
    let head = BatchHead::sign(&authority, tree, pos, Hash::of(b"r"));
    assert!(head.check(&authority.public()));
    assert!(!head.check(&admin.public()));
    let mut moved = head.clone();
    moved.pos.seq = 5;
    assert!(!moved.check(&authority.public()));

    let snap = Snapshot::sign(&authority, pos, Hash::of(b"r"), Content::of(b"state"));
    assert!(snap.check(&authority.public()));
    let mut other = snap.clone();
    other.state_root = Content::of(b"other");
    assert!(!other.check(&authority.public()));

    let handover = Handover::sign(
        &admin,
        tree,
        1,
        key(101).public(),
        (pos, Hash::of(b"r")),
        "the old box broke".into(),
    );
    assert!(handover.signature_is_good());
    assert_eq!(handover.admin, admin.public());
    let mut forged = handover.clone();
    forged.authority = key(102).public();
    assert!(!forged.signature_is_good());
    let back: Handover = decode(&encode(&handover)).unwrap();
    assert_eq!(back, handover);

    // A handover in the journal moves the authority.
    let mut j = Journal::new();
    j.push(What::System {
        act: SystemAct::Handover(handover),
        effects: Effects::default(),
    });
    assert_eq!(j.state.authority(), Some(key(101).public()));
}

#[test]
fn retention_keeps_fewer_versions_with_age() {
    let hour = 60 * 60 * 1000;
    let now = 400 * 24 * hour;
    let versions: Vec<(Id, u64)> = (0..2000_u32)
        .map(|i| {
            (
                Id {
                    entry: Hash::default(),
                    index: i,
                },
                now - u64::from(i) * hour / 4,
            )
        })
        .collect();
    let keep = Retention::default().keep(&versions, now);
    assert!(keep.contains(&versions[0].0), "the newest is kept");
    assert!(keep.len() < 24 + 30 + 52 + 1);
    assert!(Retention::default().keeps_deleted(now - hour, now));
    assert!(!Retention::default().keeps_deleted(now - 31 * 24 * hour, now));
}

#[test]
fn roles_hold_what_they_were_given() {
    let mut j = Journal::new();
    j.push(What::Refused {
        author: key(5).public(),
        number: 1,
        change: Hash::of(b"c"),
        reason: Refusal::UnknownDevice,
    });
    let authority = Authority::new(
        j.state.clone(),
        j.records.clone(),
        key(100),
        AuthorityPolicy::default(),
    );
    assert_eq!(authority.state(), &j.state);
    assert_eq!(authority.tail().len(), 2);
    assert_eq!(authority.public(), key(100).public());
    assert_eq!(authority.policy().outcomes_kept, 1024);

    let client = Client::new(key(1), j.tree(), None);
    assert!(client.pending().is_empty() && client.refused().is_empty());
    assert_eq!(client.save(), crate::roles::ClientSave::default());
    assert_eq!(client.public(), key(1).public());
}

#[test]
fn a_query_that_is_not_built_says_so() {
    // The queries of package D1 are built now: on an empty state they give
    // empty answers.
    let state = State::new();
    assert_eq!(state.file(&id(1, 0)), None);
    assert_eq!(state.parent(&id(1, 0)), None);
    assert_eq!(state.children(&id(1, 0)), []);
    assert_eq!(state.lookup(&id(1, 0), "a"), None);
    assert_eq!(state.paths(&id(1, 0)), Vec::<Vec<String>>::new());
    assert_eq!(state.walk(&id(1, 0)), []);
    assert_eq!(state.history(&id(1, 0)), []);
    assert_eq!(state.trash(), []);
    assert!(!state.may(
        &who(&key(1)),
        Permission::FilesRead,
        &Resource::Node(id(1, 0))
    ));
    assert!(!state.may_read(&who(&key(1)), &id(1, 0)));
    assert_eq!(state.grants(&Resource::Node(id(1, 0))), []);
    assert!(!state.acts_as(&key(1).public(), &Principal::Account(id(1, 0))));
    // After the genesis record, the top dir and the admin's home are there.
    let j = Journal::new();
    let top = j.top();
    assert_eq!(j.state.file(&top).unwrap().kind, FileKind::Dir);
    assert_eq!(j.state.walk(&top), [top, id(0, 2)]);
    assert_eq!(j.state.lookup(&top, "ADMIN"), Some(id(0, 2)));
    assert_eq!(j.state.paths(&id(0, 2)), [vec!["admin".to_string()]]);
}

#[test]
#[should_panic(expected = "not built yet: apply: expiry (D3)")]
fn expiry_is_not_built_yet() {
    let mut j = Journal::new();
    j.push(What::System {
        act: SystemAct::Expire {
            nodes: Vec::new(),
            versions: Vec::new(),
        },
        effects: Effects::default(),
    });
}

#[test]
fn take_says_what_is_not_built() {
    // `take` is built now: the number, the content and the acts are
    // judged.
    let mut j = Journal::new();
    let admin = id(0, 1);
    let off = [Act::Account(AccountAct::Off { account: admin })];
    // The last admin stays.
    assert_eq!(
        j.take(&key(1), &off),
        Err(Refusal::Denied {
            permission: Permission::RulesSet,
            on: admin
        })
    );
    // An old number is refused, and a gap waits.
    let old = sign(&key(1), j.tree(), 1, &off);
    assert!(matches!(
        take(&j.state, &old, &j.ctx()),
        Err(Refusal::BadForm(_))
    ));
    let late = sign(&key(1), j.tree(), 5, &off);
    assert_eq!(
        lacks(&j.state, &late, &j.ctx()),
        Some(Lack::Gap { expected: 2 })
    );
}

#[test]
fn the_name_rule_is_not_built_yet() {
    // The name rule is built now: NFC, then full case folding.
    use crate::entry::name_key;
    assert_eq!(name_key("A"), name_key("a"));
    assert_eq!(name_key("Straße"), name_key("STRASSE"));
    assert_eq!(name_key("e\u{301}"), name_key("\u{e9}"));
    assert_ne!(name_key("a"), name_key("b"));
}

#[test]
fn names_have_one_part() {
    use crate::entry::good_name;
    assert!(good_name("photo.jpg"));
    for bad in ["", ".", "..", "a/b", "a\0b", &"x".repeat(256)] {
        assert!(!good_name(bad), "{bad:?}");
    }
}
