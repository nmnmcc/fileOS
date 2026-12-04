// SPDX-License-Identifier: AGPL-3.0-only

//! Every record here is one whose `apply` is built today: the genesis,
//! acts on accounts by the authority and in taken changes, copies,
//! handovers and refusals. Each record changes the digest of the state.

use std::collections::BTreeMap;

use fileos_content::Contents;
use fileos_core::{Bytes, Hash, SecretKey, encode};

use super::{Pieces, SnapshotError, TailError, check_tail, make, open, replay};
use crate::cut::{CutFacts, CutPolicy, DefaultCut};
use crate::entry::{AccountAct, Act, Change, Header, Id, Pos};
use crate::journal::{
    BatchHead, Ceremony, ChainError, Handover, Record, SystemAct, What, verify_chain,
};
use crate::outcome::{Effects, Extras, Refusal};
use crate::rules::apply;
use crate::state::State;

fn key(n: u8) -> SecretKey {
    SecretKey::from_seed(&[n; 32])
}

fn id(n: u8, index: u32) -> Id {
    Id {
        entry: Hash::of(&[n]),
        index,
    }
}

/// The node key of the authority.
fn authority() -> SecretKey {
    key(100)
}

#[derive(Default)]
struct Mem(BTreeMap<Hash, Vec<u8>>);

impl Mem {
    fn of(pieces: Pieces) -> Self {
        Self(pieces.into_iter().collect())
    }
}

impl Contents for Mem {
    fn has(&self, hash: Hash) -> bool {
        self.0.contains_key(&hash)
    }
    fn get(&self, hash: Hash) -> Option<Vec<u8>> {
        self.0.get(&hash).cloned()
    }
}

/// Records, and the state after each number of them: `states[i]` is the
/// state after `records[..i]`.
#[derive(Clone)]
struct Chain {
    records: Vec<Record>,
    states: Vec<State>,
}

impl Chain {
    /// The genesis record, with the admin's device `key(1)`.
    fn new() -> Self {
        let mut chain = Self {
            records: Vec::new(),
            states: vec![State::new()],
        };
        chain.push(What::System {
            act: SystemAct::Genesis {
                top: id(0, 0),
                admin: id(0, 1),
                name: "admin".into(),
                home: id(0, 2),
                device: key(1).public(),
                label: "laptop".into(),
                authority: authority().public(),
            },
            effects: Effects::default(),
        });
        chain
    }

    /// Writes and applies the next record. The state must change.
    fn push(&mut self, what: What) {
        let (pos, prev) = match self.records.last() {
            Some(r) => (
                Pos {
                    term: r.pos.term,
                    seq: r.pos.seq + 1,
                },
                r.hash(),
            ),
            None => (Pos::default(), Hash::default()),
        };
        let record = Record {
            pos,
            prev,
            time: 1_000_000 + pos.seq * 60_000,
            what,
        };
        let mut state = self.state().clone();
        apply(&mut state, &record);
        let digest = state.digest();
        assert_ne!(digest, State::new().digest(), "the state is not empty");
        assert_ne!(
            digest,
            self.state().digest(),
            "the record changed the state"
        );
        self.records.push(record);
        self.states.push(state);
    }

    fn state(&self) -> &State {
        self.states.last().expect("the empty state is first")
    }

    fn tree(&self) -> Hash {
        self.state().tree().expect("genesis")
    }

    /// The next number of `key`.
    fn number(&self, key: &SecretKey) -> u64 {
        self.state().last_number(&key.public()) + 1
    }

    fn system(&mut self, act: AccountAct, ceremony: Ceremony) {
        self.push(What::System {
            act: SystemAct::Account { act, ceremony },
            effects: Effects::default(),
        });
    }

    /// A taken change of `key` that holds only acts on accounts.
    fn taken(&mut self, key: &SecretKey, acts: Vec<AccountAct>) {
        let number = self.number(key);
        let acts: Vec<Act> = acts.into_iter().map(Act::Account).collect();
        let change = Change::sign(
            key,
            self.tree(),
            number,
            Header::make_of(key.public(), number),
            self.records.last().expect("genesis").pos,
            5,
            &acts,
        );
        self.push(What::Taken {
            change,
            effects: Effects::default(),
            extras: Extras::default(),
        });
    }

    fn refused(&mut self, key: &SecretKey, reason: Refusal) {
        let number = self.number(key);
        self.push(What::Refused {
            author: key.public(),
            number,
            change: Hash::of_value(&("a change", key.public(), number)),
            reason,
        });
    }

    fn system_act(&mut self, act: SystemAct) {
        self.push(What::System {
            act,
            effects: Effects::default(),
        });
    }
}

/// A journal with every kind of record whose `apply` is built.
fn journal() -> Chain {
    let mut c = Chain::new();
    let (ann, phone) = (id(7, 0), key(2));
    let invite = Ceremony::Invite {
        code: Hash::of(b"code"),
    };
    c.system(
        AccountAct::Add {
            account: ann,
            name: "Ann".into(),
            home: id(7, 1),
        },
        invite.clone(),
    );
    // With its proof, so the snapshot carries a signature in it too.
    let add_phone = AccountAct::add_device(c.tree(), ann, &phone, "phone");
    c.system(add_phone, invite);
    c.system_act(SystemAct::ReplicaAdded {
        key: key(50).public(),
        trusted: true,
    });
    c.taken(
        &key(1),
        vec![
            AccountAct::Add {
                account: id(8, 0),
                name: "Bo".into(),
                home: id(8, 1),
            },
            AccountAct::AddPasskey {
                account: id(8, 0),
                credential: Bytes(vec![8; 16]),
                public_key: Bytes(vec![4; 65]),
                alg: -7,
            },
        ],
    );
    c.refused(&key(9), Refusal::UnknownDevice);
    c.taken(
        &phone,
        vec![AccountAct::AddAppPassword {
            account: ann,
            id: id(7, 2),
            hash: Hash::of(b"0123456789abcdef"),
            label: "WebDAV".into(),
            scopes: vec!["webdav".into()],
        }],
    );
    c.system(AccountAct::Off { account: id(8, 0) }, Ceremony::Pairing);
    c.refused(&phone, Refusal::BadName);
    let last = c.records.last().expect("records");
    let handover = Handover::sign(
        &key(1),
        c.tree(),
        1,
        key(101).public(),
        (last.pos, last.hash()),
        "a new box".into(),
    );
    c.system_act(SystemAct::Handover(handover));
    c.taken(&key(1), vec![AccountAct::On { account: id(8, 0) }]);
    c
}

/// A journal whose state is many chunks: a change that adds many accounts.
fn large_journal() -> Chain {
    let mut c = journal();
    let acts = (0..4000_u32)
        .map(|i| {
            let account = Id {
                entry: Hash::of(&i.to_be_bytes()),
                index: 0,
            };
            AccountAct::Add {
                account,
                name: format!("person {i} of the family"),
                home: Id {
                    index: 1,
                    ..account
                },
            }
        })
        .collect();
    c.taken(&key(1), acts);
    c
}

#[test]
fn a_chain_with_a_changed_record_does_not_check() {
    let c = journal();
    let n = c.records.len();
    let last = c.records[n - 1].hash();
    assert_eq!(verify_chain(Hash::default(), &c.records), Ok(last));
    assert_eq!(c.state().head(), Some((c.records[n - 1].pos, last)));

    for i in 0..n {
        let mut changed = c.records.clone();
        changed[i].time += 1;
        if i + 1 < n {
            assert_eq!(
                verify_chain(Hash::default(), &changed),
                Err(ChainError::Link { at: i + 1 }),
                "record {i}"
            );
            assert_eq!(
                replay(State::new(), &changed).map(|s| s.digest()),
                Err(ChainError::Link { at: i + 1 })
            );
        } else {
            // The last record names nothing after it: the hash at the end
            // is not the one a batch head names.
            assert_ne!(verify_chain(Hash::default(), &changed), Ok(last));
        }
    }

    // A change in what a taken record says breaks the link too.
    let taken = c
        .records
        .iter()
        .position(|r| matches!(r.what, What::Taken { .. }))
        .expect("a taken change");
    let mut changed = c.records.clone();
    if let What::Taken { change, .. } = &mut changed[taken].what {
        change.header.time += 1;
    }
    assert_eq!(
        verify_chain(Hash::default(), &changed),
        Err(ChainError::Link { at: taken + 1 })
    );
    // A record taken out is found.
    let mut lost = c.records.clone();
    lost.remove(3);
    assert_eq!(
        verify_chain(Hash::default(), &lost),
        Err(ChainError::Link { at: 3 })
    );
}

#[test]
fn a_snapshot_opens_to_the_same_digest() {
    let c = journal();
    let authority = authority();
    for (i, state) in c.states.iter().enumerate().skip(1) {
        let (snapshot, pieces) = make(state, &authority).unwrap();
        assert_eq!(snapshot.pos, c.records[i - 1].pos);
        assert_eq!(snapshot.record_hash, c.records[i - 1].hash());
        let store = Mem::of(pieces);
        let opened = open(&snapshot, &authority.public(), &store).unwrap();
        assert_eq!(opened.digest(), state.digest());
        assert_eq!(&opened, state);
    }
    let (snapshot, pieces) = make(c.state(), &authority).unwrap();
    assert_eq!(
        open(&snapshot, &key(101).public(), &Mem::of(pieces)),
        Err(SnapshotError::BadSignature)
    );
    assert_eq!(
        make(&State::new(), &authority).map(|_| ()),
        Err(SnapshotError::NoHead)
    );
}

#[test]
fn a_snapshot_with_a_changed_chunk_does_not_open() {
    let c = large_journal();
    let authority = authority();
    let (snapshot, pieces) = make(c.state(), &authority).unwrap();
    assert!(snapshot.state_root.chunks, "the state is many chunks");
    assert!(pieces.len() > 4, "{} pieces", pieces.len());
    let good = Mem::of(pieces);
    assert_eq!(
        open(&snapshot, &authority.public(), &good)
            .unwrap()
            .digest(),
        c.state().digest()
    );

    for (hash, bytes) in &good.0 {
        // One byte changed.
        let mut changed = Mem(good.0.clone());
        let mut bad = bytes.clone();
        bad[bytes.len() / 2] ^= 1;
        changed.0.insert(*hash, bad);
        assert_eq!(
            open(&snapshot, &authority.public(), &changed),
            Err(SnapshotError::Pieces)
        );
        // One piece missing.
        let mut missing = Mem(good.0.clone());
        missing.0.remove(hash);
        assert_eq!(
            open(&snapshot, &authority.public(), &missing),
            Err(SnapshotError::Pieces)
        );
    }

    // A good signature on pieces of another place is found.
    let other = c.records[c.records.len() - 2].clone();
    let moved =
        crate::journal::Snapshot::sign(&authority, other.pos, other.hash(), snapshot.state_root);
    assert_eq!(
        open(&moved, &authority.public(), &good),
        Err(SnapshotError::WrongHead)
    );
    // Pieces that are not a state.
    let (root, pieces) = fileos_content::content::split(b"not a state");
    let garbage =
        crate::journal::Snapshot::sign(&authority, snapshot.pos, snapshot.record_hash, root);
    assert!(matches!(
        open(&garbage, &authority.public(), &Mem::of(pieces)),
        Err(SnapshotError::NotAState(_))
    ));
}

#[test]
fn replay_from_a_snapshot_and_a_tail_gives_the_state_of_the_whole_journal() {
    let c = journal();
    let whole = c.state().digest();
    assert_eq!(replay(State::new(), &c.records).unwrap().digest(), whole);
    let authority = authority();
    for k in 1..=c.records.len() {
        let (snapshot, pieces) = make(&c.states[k], &authority).unwrap();
        let from = open(&snapshot, &authority.public(), &Mem::of(pieces)).unwrap();
        let state = replay(from, &c.records[k..]).unwrap();
        assert_eq!(state.digest(), whole, "from record {k}");
        assert_eq!(&state, c.state());
    }
}

#[test]
fn a_tail_that_does_not_follow_the_snapshot_is_refused() {
    let c = journal();
    let k = 4;
    let at = c.states[k].clone();

    // A record left out.
    assert_eq!(
        replay(at.clone(), &c.records[k + 1..]).map(|s| s.digest()),
        Err(ChainError::Order { at: 0 })
    );
    // A record that the snapshot has already.
    assert_eq!(
        replay(at.clone(), &c.records[k - 1..]).map(|s| s.digest()),
        Err(ChainError::Order { at: 0 })
    );
    // A record of another journal.
    let mut other = Chain::new();
    other.system_act(SystemAct::ReplicaAdded {
        key: key(51).public(),
        trusted: false,
    });
    for _ in 0..k {
        other.refused(&key(9), Refusal::UnknownDevice);
    }
    assert_eq!(other.records[k].pos, c.records[k].pos);
    assert_eq!(
        replay(at.clone(), &other.records[k..]).map(|s| s.digest()),
        Err(ChainError::Link { at: 0 })
    );
    // A record that names the head but skips a number.
    let mut skip = c.records[k].clone();
    skip.pos.seq += 1;
    assert_eq!(
        replay(at.clone(), &[skip]).map(|s| s.digest()),
        Err(ChainError::Order { at: 0 })
    );
    // A record of an older term.
    let mut tail = c.records[k..].to_vec();
    let mut term = at.clone();
    let (pos, hash) = term.head().unwrap();
    term.head = Some((Pos { term: 3, ..pos }, hash));
    assert_eq!(
        replay(term, &tail).map(|s| s.digest()),
        Err(ChainError::Order { at: 0 })
    );
    // A bad link later in the tail: nothing is applied.
    tail[2].time += 1;
    assert_eq!(
        replay(at, &tail).map(|s| s.digest()),
        Err(ChainError::Link { at: 3 })
    );
}

#[test]
fn a_fork_after_a_batch_head_is_found() {
    let c = journal();
    let authority = authority();
    let tree = c.tree();
    let k = 5;
    let head = BatchHead::sign(&authority, tree, c.records[k].pos, c.records[k].hash());
    let prev = c.records[2].hash();
    let tail = &c.records[3..];
    assert_eq!(
        check_tail(&head, &authority.public(), tree, prev, tail),
        Ok(c.records.last().unwrap().hash())
    );
    // Records that do not reach the head yet are fine.
    assert_eq!(
        check_tail(&head, &authority.public(), tree, prev, &c.records[3..5]),
        Ok(c.records[4].hash())
    );

    // The authority writes another record at the place of the head. Each
    // journal is a good chain by itself.
    let mut fork = Chain {
        records: c.records[..k].to_vec(),
        states: c.states[..=k].to_vec(),
    };
    fork.refused(&key(9), Refusal::TooLarge);
    fork.system_act(SystemAct::ReplicaAdded {
        key: key(52).public(),
        trusted: false,
    });
    assert_eq!(fork.records[k].pos, head.pos);
    assert_ne!(fork.records[k].hash(), head.hash);
    verify_chain(Hash::default(), &fork.records).unwrap();
    assert_ne!(fork.state().digest(), c.states[k + 2].digest());
    assert_eq!(
        check_tail(&head, &authority.public(), tree, prev, &fork.records[3..]),
        Err(TailError::Fork { at: k - 3 })
    );
    // The same record in another term is a fork too.
    let mut term = c.records[k..].to_vec();
    term[0].pos.term = 1;
    assert_eq!(
        check_tail(
            &head,
            &authority.public(),
            tree,
            c.records[k - 1].hash(),
            &term[..1]
        ),
        Err(TailError::Fork { at: 0 })
    );

    // A head that the authority did not sign, or of another tree.
    let forged = BatchHead::sign(&key(101), tree, head.pos, fork.records[k].hash());
    assert_eq!(
        check_tail(&forged, &authority.public(), tree, prev, &fork.records[3..]),
        Err(TailError::BadSignature)
    );
    let other = BatchHead::sign(&authority, Hash::of(b"other"), head.pos, head.hash);
    assert_eq!(
        check_tail(&other, &authority.public(), tree, prev, tail),
        Err(TailError::WrongTree)
    );
    assert_eq!(
        check_tail(&head, &authority.public(), tree, Hash::default(), tail),
        Err(TailError::Chain(ChainError::Link { at: 0 }))
    );
}

#[test]
fn the_cut_policy_keeps_records_until_a_snapshot_and_the_standby_have_them() {
    struct Never;
    impl CutPolicy for Never {
        fn may_cut(&self, _: Pos, _: &CutFacts) -> bool {
            false
        }
    }

    let c = journal();
    let policy = DefaultCut::default();
    let day = 24 * 60 * 60 * 1000;
    assert_eq!(policy.feed_age_ms, 30 * day);
    assert_eq!(policy.feed_bytes, 1 << 30);

    let sizes: Vec<u64> = c.records.iter().map(|r| encode(r).len() as u64).collect();
    let newest = c.records.last().unwrap().time;
    // The facts for a cut up to record `i`, at a time `late` after the
    // newest record.
    let facts = |i: usize, snapshot: Option<usize>, standby: Option<usize>, late: u64| CutFacts {
        snapshot: snapshot.map(|s| c.records[s].pos),
        standby: standby.map(|s| c.records[s].pos),
        age_ms: newest + late - c.records[i].time,
        bytes_after: sizes[i + 1..].iter().sum(),
    };
    let old = 31 * day;
    let n = c.records.len() - 1;
    let i = 4;
    let upto = c.records[i].pos;

    // Old enough, in a snapshot, and no standby: it may go.
    assert!(policy.may_cut(upto, &facts(i, Some(i), None, old)));
    assert!(policy.may_cut(upto, &facts(i, Some(n), Some(n), old)));
    // No snapshot, or only an older one.
    assert!(!policy.may_cut(upto, &facts(i, None, None, old)));
    assert!(!policy.may_cut(upto, &facts(i, Some(i - 1), None, old)));
    // The standby has not acked it.
    assert!(!policy.may_cut(upto, &facts(i, Some(n), Some(i - 1), old)));
    assert!(policy.may_cut(upto, &facts(i, Some(n), Some(i), old)));
    // Still in the feed window.
    assert!(!policy.may_cut(upto, &facts(i, Some(n), None, 0)));
    // A window of fewer bytes than the records after it.
    let small = DefaultCut {
        feed_bytes: sizes[i + 1..].iter().sum(),
        ..policy
    };
    assert!(small.may_cut(upto, &facts(i, Some(n), None, 0)));
    let small = DefaultCut {
        feed_bytes: sizes[i + 1..].iter().sum::<u64>() + 1,
        ..policy
    };
    assert!(!small.may_cut(upto, &facts(i, Some(n), None, 0)));

    // The policy can be replaced.
    let policies: [&dyn CutPolicy; 2] = [&policy, &Never];
    let answers: Vec<bool> = policies
        .iter()
        .map(|p| p.may_cut(upto, &facts(i, Some(n), None, old)))
        .collect();
    assert_eq!(answers, [true, false]);
}

#[test]
fn snapshots_of_close_states_share_most_chunks() {
    let mut c = large_journal();
    let authority = authority();
    let (first, pieces) = make(c.state(), &authority).unwrap();
    let mut store = Mem::of(pieces);
    let before = store.0.len();
    assert!(before > 6, "{before} pieces");

    // One account in the middle is switched off.
    let middle = Id {
        entry: Hash::of(&2000_u32.to_be_bytes()),
        index: 0,
    };
    c.system(AccountAct::Off { account: middle }, Ceremony::Pairing);
    let (second, pieces) = make(c.state(), &authority).unwrap();
    let new = pieces
        .iter()
        .filter(|(h, _)| !store.0.contains_key(h))
        .count();
    store.0.extend(pieces);
    // The chunk with the head, the chunk with the account, and the list;
    // a cut point may move, so one more.
    assert!(new <= 4, "{new} new pieces of {before}");
    assert_ne!(first.state_root, second.state_root);
    let opened = open(&second, &authority.public(), &store).unwrap();
    assert_eq!(opened.digest(), c.state().digest());
    assert!(opened.account(&middle).unwrap().off);
    assert_eq!(
        open(&first, &authority.public(), &store).unwrap().digest(),
        c.states[c.states.len() - 2].digest()
    );
}
