// SPDX-License-Identifier: AGPL-3.0-only

//! Two nodes of a person that mount spaces at the same name at the same
//! moment: every node settles it the same way, and the person is told.

use std::path::Path;
use std::time::Duration;

use fileos_node::{NetConfig, Node};

fn start(dir: &Path) -> Node {
    let node = Node::open(dir).unwrap();
    node.start_net(NetConfig {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        peers: Vec::new(),
        mdns: false,
    })
    .unwrap();
    node
}

/// Waits until `ok` is true, for at most 30 seconds.
async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..600 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

/// Two connected nodes, with fresh data directories.
async fn two_nodes(dir_a: &Path, dir_b: &Path) -> (Node, Node) {
    Node::init(dir_a).unwrap();
    Node::init(dir_b).unwrap();
    let laptop = start(dir_a);
    let vps = start(dir_b);
    until("the laptop listens", || {
        !laptop.status().listening.is_empty()
    })
    .await;
    vps.dial(&laptop.status().listening[0]).unwrap();
    until("they connect", || {
        laptop.status().peers.contains(&vps.key())
    })
    .await;
    (laptop, vps)
}

/// Makes the VPS join the identity of the laptop, and waits until it uses
/// the home space of the identity. Gives back what the VPS logged.
async fn join(laptop: &Node, vps: &Node) -> Vec<String> {
    let space = laptop.identity_add_node(vps.key()).unwrap();
    vps.identity_join(space).unwrap();
    let mut logs = Vec::new();
    until("the VPS uses the home space of the identity", || {
        let status = vps.status();
        logs.extend(status.logs);
        status.home == laptop.status().home
    })
    .await;
    logs
}

/// The mounts of a node: (where, the space), sorted.
fn mounts(node: &Node) -> Vec<(String, fileos_core::Hash)> {
    let mut out: Vec<_> = node
        .status()
        .spaces
        .into_iter()
        .flat_map(|s| s.mounted_at.into_iter().map(move |at| (at, s.id)))
        .filter(|(at, _)| at.starts_with("/photos"))
        .collect();
    out.sort();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn two_mounts_at_one_name_get_two_names_on_every_node() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    let did = laptop.identity_new().unwrap();
    let person = fileos_node::parse_principal(&did).unwrap();
    let read = fileos_node::parse_permissions("read-write").unwrap();
    join(&laptop, &vps).await;

    // The two nodes are not in touch, and each mounts a new space at
    // /photos.
    let vps_key = vps.key();
    drop(vps);
    until("the laptop sees the VPS go", || {
        !laptop.status().peers.contains(&vps_key)
    })
    .await;
    // Each gives the person access, so the other node gets the space too.
    let a = laptop.create("/photos").unwrap();
    laptop.grant_to("/photos", person, &read).unwrap();
    let vps = start(dir_b.path());
    let b = vps.create("/photos").unwrap();
    vps.grant_to("/photos", person, &read).unwrap();
    vps.dial(&laptop.status().listening[0]).unwrap();

    // When they are in touch again, both nodes have the two mounts at the
    // same two names: the mount file with the lower ID keeps /photos.
    let mut logs = Vec::new();
    until("both nodes see the two mounts", || {
        let status = vps.status();
        logs.extend(status.logs);
        mounts(&laptop).len() == 2 && mounts(&vps) == mounts(&laptop)
    })
    .await;
    let both = mounts(&laptop);
    let first = both.iter().find(|(at, _)| at == "/photos").unwrap().1;
    let (second_at, second) = both.iter().find(|(at, _)| at != "/photos").unwrap().clone();
    assert!([a, b].contains(&first) && [a, b].contains(&second) && first != second);
    assert!(second_at.starts_with("/photos~") && second_at.len() == "/photos~".len() + 8);

    // The person is told.
    until("the VPS tells the person", || {
        logs.extend(vps.status().logs);
        logs.iter().any(|l| l.contains("at the same time"))
    })
    .await;

    // Files go to each space by its name, and the second mount can be taken
    // away on its own.
    laptop.put(&format!("{second_at}/x.txt"), b"x").unwrap();
    vps.delete(&second_at).unwrap();
    until("the second mount goes on both nodes", || {
        mounts(&laptop) == [("/photos".to_string(), first)] && mounts(&vps) == mounts(&laptop)
    })
    .await;
}
