// SPDX-License-Identifier: AGPL-3.0-only

//! Rendezvous over libp2p: a node of an identity sends its records to a
//! rendezvous node, and someone who has only the DID and a hint finds it.

use std::path::Path;
use std::time::Duration;

use fileos_node::{Help, NetConfig, Node, RendezvousConfig};

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..600 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

fn start(dir: &Path, help: Help) -> Node {
    Node::init(dir).unwrap();
    let node = Node::open(dir).unwrap();
    node.set_rendezvous(RendezvousConfig {
        help,
        ..RendezvousConfig::default()
    });
    node.start_net(NetConfig {
        listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
        peers: Vec::new(),
        mdns: false,
    })
    .unwrap();
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_with_the_did_and_a_hint_finds_the_nodes() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let rv = start(dirs[0].path(), Help::Everyone);
    let home = start(dirs[1].path(), Help::Owner);
    let friend = start(dirs[2].path(), Help::Owner);
    until("they listen", || {
        [&rv, &home, &friend]
            .iter()
            .all(|n| !n.status().listening.is_empty())
    })
    .await;
    let rv_addr = rv.status().listening[0].clone();

    let did = home.identity_new().unwrap();
    // The default list is the project's, which has no node yet.
    assert_eq!(home.rendezvous_list(), fileos_node::PROJECT_RENDEZVOUS);
    home.identity_add_rendezvous(&rv_addr, true).unwrap();
    assert_eq!(home.rendezvous_list(), std::slice::from_ref(&rv_addr));
    home.identity_remove_rendezvous("/ip4/192.0.2.1/tcp/1")
        .unwrap_err();
    assert!(
        home.identity()
            .unwrap()
            .to_string()
            .contains("meet     /ip4/")
    );

    // Home sends its records to the rendezvous node by itself.
    until("the rendezvous node keeps the records of home", || {
        rv.rendezvous_records() >= 1
    })
    .await;

    // The friend has the DID and only the rendezvous node as a hint. It
    // finds home, and connects to it.
    let link = format!("{did}?r={rv_addr}");
    let finding = tokio::task::spawn_blocking({
        let friend = friend.clone();
        move || friend.identity_find(&link)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(finding.did, did);
    assert_eq!(finding.nodes.len(), 1);
    assert_eq!(finding.nodes[0].node, home.key());
    assert!(finding.nodes[0].addrs.contains(&home.status().listening[0]));
    until("the friend connects to home", || {
        home.status().peers.contains(&friend.key())
    })
    .await;

    // A DID that no one knows: nothing is found, and the look ends.
    let other = "did:fileos:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let link = format!("{other}?r={rv_addr}");
    let finding = tokio::task::spawn_blocking(move || friend.identity_find(&link))
        .await
        .unwrap();
    // It may not be a DID at all; either way no node is found.
    assert!(finding.map_or(true, |f| f.nodes.is_empty()));

    // A node with the default policy keeps no records from strangers, only
    // its own: for this period, and in the last 2 hours of a period also
    // for the next one.
    let own = home.rendezvous_records();
    assert!((1..=2).contains(&own), "home keeps {own} records");
}
