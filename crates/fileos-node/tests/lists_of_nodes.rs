// SPDX-License-Identifier: AGPL-3.0-only

//! Lists of nodes for each event: the person says which nodes handle the
//! events of an app, every node reads the same list from the home space,
//! a request that comes to a node not in the list goes to a node in it, and
//! the next node takes over when the first one is offline. Uses the photos
//! app from `target/apps` (run `apps` first).

use std::path::{Path, PathBuf};
use std::time::Duration;

use fileos_node::{EventKind, Fetch, NetConfig, Node, Route, WorkAnswer};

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

fn get(path: &str) -> Fetch {
    Fetch {
        app: "photos".into(),
        method: "GET".into(),
        path: path.into(),
        headers: Vec::new(),
        body: Vec::new(),
    }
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
async fn done_marks_are_no_events_and_lists_have_only_nodes_of_the_person() {
    let apps = apps();
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    let id = one_person(&laptop, &vps, &apps.join("Chat.app")).await;

    // The chat app watches its /chat with no filter. Make it the whole home
    // space, where the done marks are: a done mark must not be a new event.
    let both = [laptop.key(), vps.key()];
    laptop
        .set_event_nodes(&id, EventKind::Change, Some(&both))
        .unwrap();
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

    // A node taken away from the identity is no longer in any list.
    laptop
        .set_event_nodes(&id, EventKind::Fetch, Some(&[vps.key()]))
        .unwrap();
    assert_eq!(laptop.fetch_route(&id), Route::To(vps.key()));
    laptop.identity_remove_node(vps.key()).unwrap();
    until("the laptop uses the default list again", || {
        laptop.fetch_route(&id) == Route::Here
    })
    .await;
    assert_eq!(
        laptop.event_nodes(&id, EventKind::Change),
        (vec![laptop.key()], true)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_apps_never_get_the_same_address() {
    let apps = apps();
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    assert_eq!(node.install(&apps.join("Photos.app")).unwrap().id, "photos");
    // Another app whose manifest ID is "Photos" would also be at
    // photos.localhost.
    let other = tempfile::tempdir().unwrap();
    let copy = other.path().join("Other.app");
    copy_dir(&apps.join("Photos.app"), &copy);
    let manifest = std::fs::read_to_string(copy.join("manifest.toml")).unwrap();
    std::fs::write(
        copy.join("manifest.toml"),
        manifest.replace("id = \"photos\"", "id = \"Photos\""),
    )
    .unwrap();
    let error = node.install(&copy).unwrap_err();
    assert!(error.to_string().contains("photos.localhost"), "{error}");
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn events_go_to_the_nodes_in_their_list() {
    let apps = apps();
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;

    // One person with two nodes, and the photos app on both, with the same
    // address: photos.localhost.
    let did = laptop.identity_new().unwrap();
    assert!(did.starts_with("did:fileos:"));
    let id = laptop.install(&apps.join("Photos.app")).unwrap().id;
    assert_eq!(id, "photos");
    let space = laptop.identity_add_node(vps.key()).unwrap();
    vps.identity_join(space).unwrap();
    until("the VPS runs the photos app", || {
        vps.http_app(&id).is_some()
    })
    .await;
    until("the laptop sees the VPS as a node of the person", || {
        laptop
            .identity()
            .is_some_and(|i| i.nodes.contains(&vps.key()))
    })
    .await;

    // By default, a request is handled where it comes.
    assert_eq!(laptop.fetch_route(&id), Route::Here);

    // Changes to photos go only to the VPS. The setting is in the home
    // space, so the VPS reads it too.
    laptop
        .set_event_nodes(&id, EventKind::Change, Some(&[vps.key()]))
        .unwrap();
    until("the VPS has the list", || {
        vps.event_nodes(&id, EventKind::Change) == (vec![vps.key()], true)
    })
    .await;
    laptop.put("/photos/a.png", &png()).unwrap();
    until("the VPS indexes the photo", || {
        indexed(&vps, "/photos/a.png")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !indexed(&laptop, "/photos/a.png"),
        "the laptop is not in the list"
    );

    // Requests that come to the laptop go to the VPS, and the answer comes
    // back: the gallery has the photo that only the VPS indexed.
    laptop
        .set_event_nodes(&id, EventKind::Fetch, Some(&[vps.key()]))
        .unwrap();
    assert_eq!(laptop.fetch_route(&id), Route::To(vps.key()));
    until("the VPS has the list for fetch", || {
        vps.fetch_route(&id) == Route::Here
    })
    .await;
    let answer = laptop.forward(vps.key(), get("/")).await.unwrap();
    let WorkAnswer::Fetched { status, body, .. } = answer else {
        panic!("no answer: {answer:?}");
    };
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("/photos/a.png"));
    let here = laptop
        .http_app(&id)
        .unwrap()
        .request("GET", "/", &[], Vec::new())
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&here.body).contains("/photos/a.png"));

    // Both nodes are in the list: the VPS first. The VPS handles the change
    // and writes a done mark; the laptop waits its turn, sees the mark, and
    // does not handle the change again.
    laptop
        .set_event_nodes(&id, EventKind::Change, Some(&[vps.key(), laptop.key()]))
        .unwrap();
    until("the VPS has the new list", || {
        vps.event_nodes(&id, EventKind::Change).0.len() == 2
    })
    .await;
    laptop.put("/photos/b.png", &png()).unwrap();
    until("the VPS indexes the photo", || {
        indexed(&vps, "/photos/b.png")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(
        !indexed(&laptop, "/photos/b.png"),
        "the laptop saw the done mark of the VPS"
    );

    // The VPS goes offline. A request cannot wait: with no node of its
    // list online, it fails. A change is handled by the next node in the
    // list.
    let vps_key = vps.key();
    drop(vps);
    until("the laptop sees the VPS go", || {
        !laptop.status().peers.contains(&vps_key)
    })
    .await;
    assert_eq!(laptop.fetch_route(&id), Route::NoNode);
    laptop.put("/photos/c.png", &png()).unwrap();
    until("the laptop takes over", || {
        indexed(&laptop, "/photos/c.png")
    })
    .await;

    // Back to the default: requests are handled where they come.
    laptop.set_event_nodes(&id, EventKind::Fetch, None).unwrap();
    assert_eq!(laptop.fetch_route(&id), Route::Here);
    assert!(!laptop.event_nodes(&id, EventKind::Fetch).1);
}
