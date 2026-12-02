// SPDX-License-Identifier: AGPL-3.0-only

use fileos_id::rendezvous::{EARLY, Found, PERIOD, Refusal, name, period};

use super::*;

const DAY: u64 = PERIOD;
/// Noon of a day, far from the ends of periods.
const NOON: u64 = 20_000 * DAY + DAY / 2;

fn addr(text: &str) -> Target {
    Target::Addr(text.to_string())
}

fn nodes(found: &[Found]) -> Vec<(PublicKey, Vec<String>)> {
    found
        .iter()
        .map(|f| (f.address.node, f.address.addrs.clone()))
        .collect()
}

#[test]
fn anyone_who_knows_the_did_finds_every_node() {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let project = addr("/dns/rendezvous.fileos.app/tcp/4001");
    net.add(project.clone(), Limits::default());
    let ming = Person::new(1, 3);
    for i in 0..3 {
        let records = ming.records(i, &[&format!("/ip4/192.0.2.{i}/tcp/4001")], net.time);
        assert!(
            net.publish(std::slice::from_ref(&project), &records)
                .iter()
                .all(|a| *a == Some(Response::Ok))
        );
    }
    let mut look = Look::new(
        &ming.did,
        Vec::new(),
        vec![project.clone()],
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert!(look.done());
    let found = nodes(&look.found());
    assert_eq!(found.len(), 3);
    assert!(found.contains(&(ming.node(1), vec!["/ip4/192.0.2.1/tcp/4001".to_string()])));
    // The certificates are for the DID; with the DID log, a reader checks
    // them with the signing key.
    assert!(
        look.found()
            .iter()
            .all(|f| f.cert.verify(ming.signing.public()))
    );

    // Someone who does not know the DID finds nothing: names are new every
    // day, and the records do not show the DID.
    let other = Person::new(50, 1);
    let mut look = Look::new(
        &other.did,
        Vec::new(),
        vec![project.clone()],
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert!(look.done() && look.found().is_empty());
    let store = net.stores[&project].as_ref().unwrap();
    let records = store.find(name(&ming.did, period(net.time)), net.time);
    assert_eq!(records.len(), 3);
    let did_bytes = ming.did.as_bytes();
    for record in &records {
        let bytes = record.to_bytes();
        assert!(!bytes.windows(did_bytes.len()).any(|w| w == did_bytes));
    }
    assert_ne!(
        name(&ming.did, period(net.time)),
        name(&ming.did, period(net.time) + 1)
    );
}

#[test]
fn a_look_asks_hints_then_the_list_then_peers() {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let (hint, listed, friend) = (
        addr("/ip4/198.51.100.1/tcp/4001"),
        addr("/dns/rendezvous.fileos.app/tcp/4001"),
        Target::Node(SecretKey::from_seed(&[77; 32]).public()),
    );
    for t in [&hint, &listed, &friend] {
        net.add(t.clone(), Limits::default());
    }
    let ming = Person::new(1, 1);
    let records = ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time);
    net.publish(&[hint.clone(), listed.clone(), friend.clone()], &records);

    // The hint answers: no one else is asked.
    let mut look = Look::new(
        &ming.did,
        vec![hint.clone()],
        vec![listed.clone()],
        vec![friend.clone()],
        net.time,
    );
    net.asked.clear();
    net.look(&mut look);
    assert_eq!(look.found().len(), 1);
    assert!(net.asked.iter().all(|t| *t == hint));

    // The hint is down: the list is asked next, and the friend is not.
    net.down(&hint);
    let mut look = Look::new(
        &ming.did,
        vec![hint.clone()],
        vec![listed.clone()],
        vec![friend.clone()],
        net.time,
    );
    net.asked.clear();
    net.look(&mut look);
    assert_eq!(look.found().len(), 1);
    assert!(net.asked.contains(&listed) && !net.asked.contains(&friend));
    let first_listed = net.asked.iter().position(|t| *t == listed).unwrap();
    assert!(net.asked[..first_listed].iter().all(|t| *t == hint));

    // The list knows nothing (it restarted): the friend answers, because it
    // has the records.
    net.up(&listed, Limits::default());
    let mut look = Look::new(
        &ming.did,
        vec![hint.clone()],
        vec![listed.clone()],
        vec![friend.clone()],
        net.time,
    );
    net.asked.clear();
    net.look(&mut look);
    assert_eq!(look.found().len(), 1);
    assert_eq!(net.asked.last(), Some(&friend));

    // With no hints, no list and no friends that know, the nodes cannot be
    // found.
    let mut look = Look::new(&ming.did, Vec::new(), Vec::new(), Vec::new(), net.time);
    net.look(&mut look);
    assert!(look.done() && look.found().is_empty());
}

#[test]
fn records_go_over_the_end_of_a_period() {
    let mut net = Net::default();
    let rv = addr("/ip4/198.51.100.1/tcp/4001");
    net.add(rv.clone(), Limits::default());
    let ming = Person::new(1, 1);
    // An hour before the end of a day, the node sends its record for this
    // day and for the next.
    net.time = 20_001 * DAY - EARLY / 2;
    let records = ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time);
    assert_eq!(records.len(), 2);
    net.publish(std::slice::from_ref(&rv), &records);
    // Just after the new day starts, someone finds it under the new name.
    net.time = 20_001 * DAY + 1000;
    let mut look = Look::new(
        &ming.did,
        vec![rv.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert_eq!(look.found().len(), 1);

    // A node with a clock that is behind sent only for the day before: a
    // look tries that day too.
    let other = Person::new(30, 1);
    let late = other.records(0, &["/ip4/192.0.2.9/tcp/1"], 20_001 * DAY - 3 * EARLY);
    assert_eq!(late.len(), 1);
    net.publish(std::slice::from_ref(&rv), &late);
    let mut look = Look::new(
        &other.did,
        vec![rv.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert_eq!(look.found().len(), 1);

    // Records end, and the store drops them.
    net.time += 3 * DAY;
    let mut look = Look::new(
        &ming.did,
        vec![rv.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert_eq!(look.found().len(), 0);
    let store = net.stores.get_mut(&rv).unwrap().as_mut().unwrap();
    store.expire(net.time);
    assert_eq!(store.len(), 0);
}

#[test]
fn a_rendezvous_node_has_limits() {
    let now = NOON;
    let limits = Limits {
        records: 4,
        per_name: 2,
        per_minute: 3,
        per_source: 3,
    };
    let (ip1, ip2, ip3) = ([1; 16], [2; 16], [3; 16]);
    let mut store = Store::new(limits);
    let ming = Person::new(1, 3);
    let record = |i: usize, at: u64| ming.records(i, &["/ip4/192.0.2.1/tcp/1"], at).remove(0);

    // A place for each node under a name, and at most two places: when the
    // name is full, the oldest record goes.
    store.publish(record(0, now), ip1, now).unwrap();
    store.publish(record(1, now + 1), ip2, now + 1).unwrap();
    store.publish(record(2, now + 2), ip3, now + 2).unwrap();
    let under = |store: &Store| -> Vec<PublicKey> {
        store
            .find(record(0, now).name, now + 3)
            .iter()
            .map(|r| r.node)
            .collect()
    };
    assert_eq!(under(&store), [ming.node(1), ming.node(2)]);

    // Only a newer record of the same node takes its place.
    let newer = record(2, now + 10);
    store.publish(newer.clone(), ip3, now + 10).unwrap();
    assert_eq!(
        store.publish(record(2, now + 5), ip3, now + 20),
        Err(Refusal::Old)
    );
    assert_eq!(store.find(newer.name, now + 20).len(), 2);

    // No node can change the place of another: a changed record does not
    // check.
    let mut forged = record(1, now + 30);
    forged.node = ming.node(0);
    assert_eq!(store.publish(forged, ip1, now + 30), Err(Refusal::Bad));

    // A source may write only so often, with any node key.
    let mut s2 = Store::new(limits);
    for k in 0..3u8 {
        let p = Person::new(40 + k * 3, 1);
        let r = p.records(0, &["/ip4/192.0.2.2/tcp/1"], now).remove(0);
        s2.publish(r, ip1, now + u64::from(k)).unwrap();
    }
    let other = Person::new(60, 1);
    let r = other.records(0, &["/ip4/192.0.2.2/tcp/1"], now).remove(0);
    assert_eq!(s2.publish(r.clone(), ip1, now + 4), Err(Refusal::TooOften));
    // Another source may.
    s2.publish(r.clone(), ip2, now + 4).unwrap();
    // After a minute, the first may again, but it has as many records as a
    // source may have.
    let more = Person::new(70, 1);
    let r = more.records(0, &["/ip4/192.0.2.2/tcp/1"], now).remove(0);
    assert_eq!(s2.publish(r, ip1, now + 61_000), Err(Refusal::TooMany));

    // The store is full: no more records, until some end.
    let mut s3 = Store::new(limits);
    for seed in 0..4u8 {
        let p = Person::new(100 + seed * 3, 1);
        let source = [seed; 16];
        s3.publish(
            p.records(0, &["/ip4/192.0.2.3/tcp/1"], now).remove(0),
            source,
            now,
        )
        .unwrap();
    }
    let late = Person::new(200, 1);
    let r = late.records(0, &["/ip4/192.0.2.4/tcp/1"], now).remove(0);
    assert_eq!(s3.publish(r.clone(), [9; 16], now), Err(Refusal::Full));
    assert_eq!(s3.len(), 4);
    let later = now + 2 * DAY;
    let r = late.records(0, &["/ip4/192.0.2.4/tcp/1"], later).remove(0);
    s3.publish(r, [9; 16], later).unwrap();
    assert_eq!(s3.len(), 1);

    // A record that has ended, that is good for too long, or that is too
    // big, is not kept.
    assert_eq!(
        Store::new(limits).publish(record(0, now), ip1, now + 2 * DAY),
        Err(Refusal::Ended)
    );
    let mut long = record(0, now);
    long.expires = now + 2 * DAY;
    assert_eq!(
        Store::new(limits).publish(long, ip1, now),
        Err(Refusal::Bad)
    );
    let mut huge = record(0, now);
    huge.sealed = fileos_core::Bytes(vec![0; 17_000]);
    assert_eq!(
        Store::new(limits).publish(huge, ip1, now),
        Err(Refusal::TooBig)
    );

    // A policy that does not help the node: refused.
    assert_eq!(
        Store::new(limits).answer(Request::Publish(record(0, now)), false, ip1, now),
        Response::Refused(Refusal::NotHelped)
    );
}

#[test]
fn someone_who_fills_a_name_cannot_keep_the_nodes_out() {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let rv = addr("/ip4/198.51.100.1/tcp/4001");
    net.add(rv.clone(), Limits::default());
    let ming = Person::new(1, 1);
    // Mallory knows the DID, and fills its name from many addresses, with
    // new node keys and certificates it made itself.
    let p = period(net.time);
    for i in 0..20u8 {
        let mallory = Person::new(100 + i * 2, 1);
        let cert = fileos_id::NodeCert::sign(&ming.did, &mallory.signing, mallory.node(0));
        let address = fileos_id::address::AddressRecord::sign(
            &mallory.nodes[0],
            vec![format!("/ip4/10.0.0.{i}/tcp/22")],
            1,
            net.time + DAY,
        )
        .unwrap();
        let ops: Vec<fileos_core::Bytes> = ming
            .ops
            .iter()
            .map(|o| fileos_core::Bytes(o.to_bytes()))
            .collect();
        let junk = Record::seal(
            &ming.did,
            p,
            &mallory.nodes[0],
            &cert.to_bytes(),
            &address,
            &ops,
        )
        .unwrap();
        net.source = [i; 16];
        assert_eq!(net.send(&rv, Request::Publish(junk)), Some(Response::Ok));
    }
    // The name is full of junk. The node of the identity sends its record
    // (it does every hour): the oldest junk goes, and the record is kept.
    net.time += 1000;
    net.source = [200; 16];
    let records = ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time);
    assert!(
        net.publish(std::slice::from_ref(&rv), &records)
            .iter()
            .all(|a| *a == Some(Response::Ok))
    );
    // A reader opens every record, but only the one whose certificate the
    // signing key of the identity signed counts.
    let mut look = Look::new(
        &ming.did,
        vec![rv.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert_eq!(
        nodes(&look.found()),
        [(ming.node(0), vec!["/ip4/192.0.2.1/tcp/4001".to_string()])]
    );
}

#[test]
fn a_look_does_not_end_on_records_that_do_not_count() {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let (hint, list) = (
        addr("/ip4/198.51.100.1/tcp/4001"),
        addr("/ip4/198.51.100.2/tcp/4001"),
    );
    net.add(hint.clone(), Limits::default());
    net.add(list.clone(), Limits::default());
    let ming = Person::new(1, 1);
    let mallory = Person::new(90, 1);
    // The hint has only a record that Mallory made for Ming's DID.
    let cert = fileos_id::NodeCert::sign(&ming.did, &mallory.signing, mallory.node(0));
    let address = fileos_id::address::AddressRecord::sign(
        &mallory.nodes[0],
        vec!["/ip4/203.0.113.66/tcp/1".into()],
        1,
        net.time + DAY,
    )
    .unwrap();
    let ops: Vec<fileos_core::Bytes> = ming
        .ops
        .iter()
        .map(|o| fileos_core::Bytes(o.to_bytes()))
        .collect();
    let junk = Record::seal(
        &ming.did,
        period(net.time),
        &mallory.nodes[0],
        &cert.to_bytes(),
        &address,
        &ops,
    )
    .unwrap();
    net.send(&hint, Request::Publish(junk));
    // The list has the real one.
    let records = ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time);
    net.publish(std::slice::from_ref(&list), &records);
    let mut look = Look::new(
        &ming.did,
        vec![hint.clone()],
        vec![list.clone()],
        Vec::new(),
        net.time,
    );
    net.look(&mut look);
    assert!(look.done());
    assert_eq!(
        nodes(&look.found()),
        [(ming.node(0), vec!["/ip4/192.0.2.1/tcp/4001".to_string()])]
    );
    assert!(net.asked.contains(&list));

    // With no DID log at all in a record, nothing counts.
    let bare = Record::seal(
        &ming.did,
        period(net.time),
        &ming.nodes[0],
        &fileos_id::NodeCert::sign(&ming.did, &ming.signing, ming.node(0)).to_bytes(),
        &fileos_id::address::AddressRecord::sign(
            &ming.nodes[0],
            vec!["/ip4/192.0.2.1/tcp/4001".into()],
            1,
            net.time + DAY,
        )
        .unwrap(),
        &[],
    )
    .unwrap();
    let mut look = Look::new(
        &ming.did,
        vec![hint.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    for _ in look.requests() {}
    look.answer(Some(Response::Found(vec![bare.clone()])));
    look.answer(None);
    assert_eq!(look.found().len(), 0);
    // A reader that knows the log already can check it.
    let mut look = Look::new(&ming.did, vec![hint], Vec::new(), Vec::new(), net.time);
    look.know(ming.ops.clone());
    for _ in look.requests() {}
    look.answer(Some(Response::Found(vec![bare])));
    look.answer(None);
    assert_eq!(look.found().len(), 1);
}

#[test]
fn readers_throw_away_records_that_do_not_check() {
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let rv = addr("/ip4/198.51.100.1/tcp/4001");
    net.add(rv.clone(), Limits::default());
    let ming = Person::new(1, 1);
    net.publish(
        std::slice::from_ref(&rv),
        &ming.records(0, &["/ip4/192.0.2.1/tcp/4001"], net.time),
    );
    // Someone who knows the DID puts a record of no value under the name:
    // its own node, with a certificate it made itself, but encrypted with
    // another key.
    let mallory = Person::new(90, 1);
    let mut junk = mallory.records(0, &["/ip4/203.0.113.66/tcp/1"], net.time);
    for r in &mut junk {
        r.name = name(&ming.did, period(net.time));
    }
    // The name is in what the node signed, so the store refuses it...
    assert!(
        net.publish(std::slice::from_ref(&rv), &junk)
            .iter()
            .all(|a| *a == Some(Response::Refused(Refusal::Bad)))
    );
    // ...and if a rendezvous node gives it anyway, the reader throws it
    // away, and keeps the good one.
    let good = net.stores[&rv]
        .as_ref()
        .unwrap()
        .find(name(&ming.did, period(net.time)), net.time);
    let mut look = Look::new(
        &ming.did,
        vec![rv.clone()],
        Vec::new(),
        Vec::new(),
        net.time,
    );
    for _ in look.requests() {}
    let mut all = good.clone();
    all.extend(junk);
    look.answer(Some(Response::Found(all)));
    look.answer(Some(Response::Found(Vec::new())));
    assert_eq!(
        nodes(&look.found()),
        [(ming.node(0), vec!["/ip4/192.0.2.1/tcp/4001".to_string()])]
    );
}

#[test]
fn a_node_of_the_identity_answers_for_all_of_its_nodes() {
    // Each node of an identity is a rendezvous node for its own identity:
    // the others send their records to it. So when one of them answers, we
    // have all of them.
    let mut net = Net {
        time: NOON,
        ..Net::default()
    };
    let ming = Person::new(1, 3);
    let vps = Target::Node(ming.node(0));
    net.add(vps.clone(), Limits::default());
    for i in 0..3 {
        let records = ming.records(i, &[&format!("/ip4/192.0.2.{i}/tcp/4001")], net.time);
        net.publish(std::slice::from_ref(&vps), &records);
    }
    let mut look = Look::new(&ming.did, Vec::new(), Vec::new(), vec![vps], net.time);
    net.look(&mut look);
    assert_eq!(look.found().len(), 3);

    // After a restart it has nothing, until the nodes send again (they do
    // every hour, and when their addresses change).
    let vps = Target::Node(ming.node(0));
    net.up(&vps, Limits::default());
    let mut look = Look::new(
        &ming.did,
        Vec::new(),
        Vec::new(),
        vec![vps.clone()],
        net.time,
    );
    net.look(&mut look);
    assert_eq!(look.found().len(), 0);
    for i in 0..3 {
        let records = ming.records(i, &[&format!("/ip4/192.0.2.{i}/tcp/4001")], net.time + 1);
        net.publish(std::slice::from_ref(&vps), &records);
    }
    let mut look = Look::new(&ming.did, Vec::new(), Vec::new(), vec![vps], net.time);
    net.look(&mut look);
    assert_eq!(look.found().len(), 3);
}
