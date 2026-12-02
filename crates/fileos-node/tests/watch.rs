// SPDX-License-Identifier: AGPL-3.0-only

//! Watches: changes come in batches, with their content, from where
//! the app last got to, also over a restart. Uses the photos app from
//! `target/apps` (run `apps` first): its watch of `/photos` has
//! `include = "content"`, a batch and `since = "last"`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use fileos_node::{Node, parse_permissions};

fn apps() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(
        dir.join("Photos.app").exists(),
        "{} is missing: run `apps` first",
        dir.display()
    );
    dir
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&width.to_be_bytes());
    png.extend_from_slice(&height.to_be_bytes());
    png
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..300 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

/// The messages of the photos app since the last call.
fn batches(node: &Node) -> Vec<String> {
    node.status()
        .logs
        .into_iter()
        .filter(|l| l.starts_with("[photos]") && l.ends_with("changes from the watch"))
        .collect()
}

/// Opens a node outside of Tokio. Its watches start with `start_watches`,
/// or with a change seen inside Tokio.
fn open(dir: &Path) -> Node {
    let dir = dir.to_path_buf();
    std::thread::spawn(move || Node::open(&dir).unwrap())
        .join()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn watches_send_batches_from_the_last_position() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    node.create("/pictures").unwrap();
    node.put("/pictures/old.png", &png(10, 20)).unwrap();
    node.install(&apps().join("Photos.app")).unwrap();
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read-write").unwrap(),
        Some("photos"),
    )
    .unwrap();
    until("the file that was there comes as made", || {
        node.cache_files("photos")
            .get("sizes/photos/old.png")
            .map(Vec::as_slice)
            == Some(b"10x20")
    })
    .await;
    batches(&node);

    // A photo larger than the limit of the watch (256 KiB) comes with no
    // content; the app reads it.
    let mut big = png(300, 200);
    big.resize(300 << 10, 0);
    node.put("/pictures/big.png", &big).unwrap();
    until("the big photo is indexed", || {
        node.cache_files("photos")
            .get("sizes/photos/big.png")
            .map(Vec::as_slice)
            == Some(b"300x200")
    })
    .await;

    // The node stops. When it starts again, outside of Tokio, the watches
    // do not run until `start_watches`.
    drop(node);
    let node = open(dir.path());
    // Changes made before the watches start are not lost, and many changes
    // come in one call. Changes made before the stop do not come again: the
    // position was kept.
    let other = node.clone();
    std::thread::spawn(move || {
        other.delete("/pictures/old.png").unwrap();
        for i in 0..5 {
            other
                .put(&format!("/pictures/{i}.png"), &png(i + 1, 1))
                .unwrap();
        }
        // Two versions of one file come as one change.
        other.put("/pictures/new.png", &png(1, 1)).unwrap();
        other.put("/pictures/new.png", &png(7, 7)).unwrap();
    })
    .join()
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        node.cache_files("photos")
            .contains_key("sizes/photos/old.png")
    );
    assert!(
        !node
            .cache_files("photos")
            .contains_key("sizes/photos/new.png")
    );
    batches(&node);
    node.start_watches();
    until("the missed changes come", || {
        let cache = node.cache_files("photos");
        !cache.contains_key("sizes/photos/old.png")
            && cache.get("sizes/photos/new.png").map(Vec::as_slice) == Some(b"7x7")
            && cache.contains_key("sizes/photos/4.png")
    })
    .await;
    assert_eq!(batches(&node), ["[photos] 7 changes from the watch"]);
}
