// SPDX-License-Identifier: AGPL-3.0-only

//! Apps that a node had before it joined an identity move into the home
//! space of the identity, with their private data and their grants, unless
//! the identity has the same app already. Uses the photos app from
//! `target/apps` (run `apps` first).

use std::path::{Path, PathBuf};
use std::time::Duration;

use fileos_node::{NetConfig, Node, parse_permissions};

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

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&width.to_be_bytes());
    png.extend_from_slice(&height.to_be_bytes());
    png
}

async fn request(node: &Node, method: &str, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let Some(app) = node.http_app("photos") else {
        return (0, Vec::new());
    };
    let answer = app.request(method, path, &[], body).await.unwrap();
    (answer.status, answer.body)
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

/// Waits until `node` logs a line with `text` in it. The app moves when the
/// seed of app keys is here, which can be a little after the home space.
async fn until_logged(node: &Node, mut logs: Vec<String>, text: &str) {
    until(&format!("the node logs {text:?}"), || {
        logs.extend(node.status().logs);
        logs.iter().any(|l| l.contains(text))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_installed_before_joining_keeps_its_data_and_grants() {
    let photos = apps().join("Photos.app");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    laptop.identity_new().unwrap();

    // Before it joins, the VPS has the photos app. A photo goes into the
    // app's private data, and the person points its /photos at /pictures.
    vps.install(&photos).unwrap();
    vps.app_take("photos", "photos").unwrap();
    let (status, _) = request(&vps, "PUT", "/upload/dog.png", png(7, 7)).await;
    assert_eq!(status, 201);
    vps.create("/pictures").unwrap();
    vps.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read-write").unwrap(),
        Some("photos"),
    )
    .unwrap();
    let (status, _) = request(&vps, "PUT", "/upload/cat.png", png(2, 2)).await;
    assert_eq!(status, 201);

    let logs = join(&laptop, &vps).await;
    until_logged(
        &vps,
        logs,
        "the app photos of this node is now an app of the identity",
    )
    .await;

    // The app is in the home space of the identity: the laptop runs it too.
    until("the laptop runs the photos app", || {
        laptop.http_app("photos").is_some()
    })
    .await;

    // On the VPS, the app still writes to /pictures with the key it has now.
    let names: Vec<String> = vps.app_view("photos").into_iter().map(|v| v.name).collect();
    assert_eq!(names, ["photos"]);
    let (status, _) = request(&vps, "PUT", "/upload/bird.png", png(3, 3)).await;
    assert_eq!(status, 201);
    assert_eq!(vps.read("/pictures/bird.png").unwrap(), png(3, 3));

    // And it still reads its private data, on the VPS and on the laptop.
    vps.app_take("photos", "photos").unwrap();
    let mut got = (0, Vec::new());
    for node in [&vps, &laptop] {
        for _ in 0..600 {
            got = request(node, "GET", "/photo?path=/photos/dog.png", Vec::new()).await;
            if got.0 == 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(got, (200, png(7, 7)));
    }

    // A move that runs again (as after a stop part way) changes nothing:
    // no grant is given twice, and the view and mounts stay as they are.
    let grants = vps.grants("/pictures");
    let view = vps.app_view("photos");
    let mounts = vps.status().spaces;
    drop(vps);
    std::fs::remove_file(dir_b.path().join("local/moved-apps.cbor")).unwrap();
    let vps = start(dir_b.path());
    assert_eq!(vps.grants("/pictures"), grants);
    assert_eq!(vps.app_view("photos"), view);
    let at = |spaces: Vec<fileos_node::SpaceStatus>| -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = spaces.into_iter().map(|s| s.mounted_at).collect();
        out.sort();
        out
    };
    assert_eq!(at(vps.status().spaces), at(mounts));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_of_the_node_that_makes_the_identity_runs_on_every_node() {
    let photos = apps().join("Photos.app");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    // The laptop has the app, with a photo in its private data, before it
    // makes the identity. The seed of app keys comes after the home space,
    // and the app moves when it is there.
    laptop.install(&photos).unwrap();
    laptop.app_take("photos", "photos").unwrap();
    let (status, _) = request(&laptop, "PUT", "/upload/dog.png", png(5, 5)).await;
    assert_eq!(status, 201);
    laptop.identity_new().unwrap();
    join(&laptop, &vps).await;
    until("the VPS runs the photos app", || {
        vps.http_app("photos").is_some()
    })
    .await;
    let mut got = (0, Vec::new());
    for _ in 0..600 {
        got = request(&vps, "GET", "/photo?path=/photos/dog.png", Vec::new()).await;
        if got.0 == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(got, (200, png(5, 5)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_the_identity_has_already_does_not_move() {
    let photos = apps().join("Photos.app");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, vps) = two_nodes(dir_a.path(), dir_b.path()).await;
    laptop.identity_new().unwrap();
    laptop.install(&photos).unwrap();
    vps.install(&photos).unwrap();
    vps.app_take("photos", "photos").unwrap();
    vps.create("/mine").unwrap();
    vps.app_grant(
        "photos",
        "/mine",
        &parse_permissions("read").unwrap(),
        Some("mine"),
    )
    .unwrap();

    let logs = join(&laptop, &vps).await;
    until_logged(&vps, logs, "the identity has the app photos already").await;
    // The VPS uses the app of the identity, with the view the laptop gave
    // it, and not the one it had. The node finds that the identity has the
    // app from the mount files in the home space alone: the content of the
    // view file, and the logs of the app and of its data, can come after
    // that (under load, some hundred ms after), so wait for them.
    let view = |node: &Node| -> Vec<String> {
        node.app_view("photos")
            .into_iter()
            .map(|v| v.name)
            .collect()
    };
    until("the VPS has the view of the identity", || {
        view(&vps) == ["photos"]
    })
    .await;
    assert_eq!(view(&vps), view(&laptop));
    let apps = |node: &Node| -> Vec<String> {
        node.status()
            .spaces
            .iter()
            .flat_map(|s| s.mounted_at.clone())
            .filter(|at| at.starts_with("/apps/"))
            .collect()
    };
    until("the VPS has the app log of the identity", || {
        !apps(&vps).is_empty()
    })
    .await;
    assert_eq!(apps(&vps), ["/apps/Photos.app"]);
}
