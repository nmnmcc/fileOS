// SPDX-License-Identifier: AGPL-3.0-only

//! Address records: the nodes of one identity send them to each other.

use fileos_core::Bytes;

use super::*;

/// Makes `nodes` nodes of one identity. Gives the signing key and the DID.
fn identity(world: &mut World, nodes: &[usize]) -> (SecretKey, String) {
    let rotation = SecretKey::from_seed(&[60; 32]);
    let signing = SecretKey::from_seed(&[61; 32]);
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
    let ops = vec![Bytes(genesis.to_bytes())];
    for node in nodes {
        let cert = fileos_id::NodeCert::sign(&did, &signing, world.key(*node));
        world
            .set_identity(*node, ops.clone(), Bytes(cert.to_bytes()))
            .unwrap();
    }
    (signing, did)
}

#[test]
fn the_nodes_of_an_identity_send_their_addresses_to_each_other() {
    let mut world = World::default();
    world.pass(1_000_000);
    let (home, vps, laptop) = (world.add(1), world.add(2), world.add(3));
    identity(&mut world, &[home, vps, laptop]);
    // Only a line: home - vps - laptop.
    world.connect(home, vps);
    world.connect(vps, laptop);

    world
        .set_addresses(home, &["/ip4/192.0.2.1/tcp/4001"], 1)
        .unwrap();
    // The VPS passes it on to the laptop, which is not connected to home,
    // and the laptop hears that it may dial it.
    assert_eq!(
        world.addresses(laptop).get(&world.key(home)),
        Some(&vec!["/ip4/192.0.2.1/tcp/4001".to_string()])
    );
    assert!(world.nodes[laptop].events.iter().any(|e| matches!(
        e,
        Event::Addresses { node, .. } if *node == world.key(home)
    )));

    // A newer record takes the place of the old one; an older one does not.
    world
        .set_addresses(home, &["/ip4/198.51.100.7/tcp/4001"], 5)
        .unwrap();
    world
        .set_addresses(home, &["/ip4/203.0.113.1/tcp/1"], 3)
        .unwrap();
    assert_eq!(
        world.addresses(laptop)[&world.key(home)],
        ["/ip4/198.51.100.7/tcp/4001"]
    );

    // A node that comes later gets every record when it connects.
    world.disconnect(vps, laptop);
    world
        .set_addresses(vps, &["/ip4/198.51.100.8/tcp/4001"], 1)
        .unwrap();
    world.connect(vps, laptop);
    assert_eq!(world.addresses(laptop).len(), 2);

    // Records end.
    world.pass(25 * 60 * 60 * 1000);
    assert_eq!(world.addresses(laptop).len(), 0);
}

#[test]
fn records_of_other_nodes_are_not_kept() {
    let mut world = World::default();
    world.pass(1_000_000);
    let (home, vps, stranger) = (world.add(1), world.add(2), world.add(9));
    let (signing, did) = identity(&mut world, &[home, vps]);
    world.connect(home, vps);
    world.connect(home, stranger);

    // A node that is not a node of the identity gets no records, and the
    // records it sends are not taken.
    world
        .set_addresses(home, &["/ip4/192.0.2.1/tcp/4001"], 1)
        .unwrap();
    assert_eq!(world.addresses(stranger).len(), 0);
    let record = fileos_id::address::AddressRecord::sign(
        &world.nodes[stranger].key,
        vec!["/ip4/203.0.113.66/tcp/1".into()],
        1,
        world.time + 1000,
    )
    .unwrap();
    let fake_cert =
        fileos_id::NodeCert::sign(&did, &world.nodes[stranger].key, world.key(stranger));
    world.queue.push_back((
        stranger,
        world.key(home),
        Msg::Addresses(vec![(
            Bytes(fake_cert.to_bytes()),
            Bytes(record.to_bytes()),
        )]),
    ));
    world.run();
    assert!(!world.addresses(home).contains_key(&world.key(stranger)));

    // A record that another node changed does not check.
    let mut forged = fileos_id::address::AddressRecord::sign(
        &world.nodes[vps].key,
        vec!["/ip4/192.0.2.2/tcp/1".into()],
        9,
        world.time + 1000,
    )
    .unwrap();
    forged.addrs = vec!["/ip4/203.0.113.66/tcp/1".into()];
    let cert = fileos_id::NodeCert::sign(&did, &signing, world.key(vps));
    let vps_key = world.key(vps);
    let step = world.nodes[home].node.receive(
        vps_key,
        Msg::Addresses(vec![(Bytes(cert.to_bytes()), Bytes(forged.to_bytes()))]),
        &MemContents::default(),
    );
    assert_eq!(step.out.len(), 0);
    assert!(!world.addresses(home).contains_key(&world.key(vps)));

    // A node taken away from the identity: its record goes, and no new one
    // is taken.
    world
        .set_addresses(vps, &["/ip4/192.0.2.2/tcp/4001"], 1)
        .unwrap();
    assert!(world.addresses(home).contains_key(&world.key(vps)));
    let revocation = fileos_id::NodeRevocation::sign(&did, &signing, world.key(vps));
    world.revoke(home, vec![Bytes(revocation.to_bytes())]);
    assert!(!world.addresses(home).contains_key(&world.key(vps)));
    world
        .set_addresses(vps, &["/ip4/192.0.2.2/tcp/4001"], 2)
        .unwrap();
    assert!(!world.addresses(home).contains_key(&world.key(vps)));
}

#[test]
fn a_revoked_node_gets_no_records_and_a_forged_revocation_does_nothing() {
    let mut world = World::default();
    world.pass(1_000_000);
    let (home, vps, phone) = (world.add(1), world.add(2), world.add(3));
    let (signing, did) = identity(&mut world, &[home, vps, phone]);
    world.connect(home, vps);
    world
        .set_addresses(vps, &["/ip4/192.0.2.2/tcp/4001"], 1)
        .unwrap();

    // A revocation that the identity did not sign removes nothing.
    let forged =
        fileos_id::NodeRevocation::sign(&did, &SecretKey::from_seed(&[7; 32]), world.key(vps));
    world.revoke(home, vec![Bytes(forged.to_bytes())]);
    assert!(world.addresses(home).contains_key(&world.key(vps)));

    // The phone is revoked before it connects: home does not take it as a
    // node of the identity, and sends it no records.
    let revocation = fileos_id::NodeRevocation::sign(&did, &signing, world.key(phone));
    world.revoke(home, vec![Bytes(revocation.to_bytes())]);
    world.connect(home, phone);
    assert_eq!(world.peer_identity(home, phone), None);
    assert_eq!(world.addresses(phone).len(), 0);
    world
        .set_addresses(home, &["/ip4/192.0.2.1/tcp/4001"], 1)
        .unwrap();
    assert_eq!(world.addresses(phone).len(), 0);
}
