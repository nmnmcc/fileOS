// SPDX-License-Identifier: AGPL-3.0-only

//! The nodes of a person handle the events of an app in a fixed order
//! (the order of their keys): the first online node handles a change, and
//! the next one takes over when the first one is offline. People do not set
//! these lists. Uses the photos and chat apps from `target/apps` (run
//! `apps` first).

use std::path::{Path, PathBuf};
use std::time::Duration;

use fileos_node::{NetConfig, Node};

fn apps() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(
        dir.join("Photos.app").exists(),
        "{} is missing: run `apps` first",
        dir.display()
    );
    dir
}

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

/// A PNG header of 7 × 9 pixels.
fn png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&7u32.to_be_bytes());
    png.extend_from_slice(&9u32.to_be_bytes());
    png
}

/// Says if the photos app indexed `path` on this node. Its index is a
/// cache on each node, so it shows which node handled the change.
fn indexed(node: &Node, path: &str) -> bool {
    node.cache_files("photos")
        .contains_key(&format!("sizes{path}"))
}

/// Two nodes that are connected.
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

/// Makes the two nodes the nodes of one person, with an app on both.
async fn one_person(laptop: &Node, vps: &Node, app: &Path) -> String {
    laptop.identity_new().unwrap();
    let id = laptop.install(app).unwrap().id;
    let space = laptop.identity_add_node(vps.key()).unwrap();
    vps.identity_join(space).unwrap();
    until("the VPS runs the app", || vps.http_app(&id).is_some()).await;
    until("the laptop sees the VPS as a node of the person", || {
        laptop
            .identity()
            .is_some_and(|i| i.nodes.contains(&vps.key()))
    })
    .await;
    id
}

/// The number of entries in the home space.
fn home_entries(node: &Node) -> usize {
    let status = node.status();
    status
        .spaces
        .iter()
        .find(|s| s.id == status.home)
        .map_or(0, |s| s.entries)
}

#[tokio::test(flavor = "multi_thread")]
async fn done_marks_are_no_events() {
    let apps = apps();
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    one_person(&laptop, &vps, &apps.join("Chat.app")).await;

    // Both nodes are in the list for `change`. The chat app watches its
    // /chat with no filter. Make it the whole home space, where the done
    // marks are: a done mark must not be a new event.
    laptop
        .app_grant(
            "chat",
            "/",
            &fileos_node::parse_permissions("read").unwrap(),
            Some("chat"),
        )
        .unwrap();
    // The key of the home space may come a little after the VPS joins.
    until("the laptop writes in the home space", || {
        laptop.put("/family/a.txt", b"hello").is_ok()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let before = home_entries(&laptop);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(home_entries(&laptop), before, "no events without end");
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_go_to_the_first_online_node_and_the_next_takes_over() {
    let apps = apps();
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    let id = one_person(&laptop, &vps, &apps.join("Photos.app")).await;
    assert_eq!(id, "photos");

    // The list for `change` is both nodes in the order of their keys, the
    // same on both nodes.
    let (first, second) = if laptop.key() < vps.key() {
        (&laptop, &vps)
    } else {
        (&vps, &laptop)
    };
    until("the second node writes in the home space", || {
        second.put("/photos/a.png", &png()).is_ok()
    })
    .await;
    until("the first node indexes the photo", || {
        indexed(first, "/photos/a.png")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !indexed(second, "/photos/a.png"),
        "only the first online node handles a change"
    );

    // The first node goes offline: the second one handles the next change.
    let (first_key, second) = (first.key(), second.clone());
    drop((laptop, vps));
    until("the second node sees the first go", || {
        !second.status().peers.contains(&first_key)
    })
    .await;
    second.put("/photos/b.png", &png()).unwrap();
    until("the second node takes over", || {
        indexed(&second, "/photos/b.png")
    })
    .await;
}
