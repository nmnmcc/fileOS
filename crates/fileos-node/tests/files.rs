// SPDX-License-Identifier: AGPL-3.0-only

//! Apps use their view as standard `wasi:filesystem`. The photos app reads,
//! writes, lists and deletes its photos with `std::fs`, and the kernel checks
//! every call against the grants of the app's key. Uses the photos app from
//! `target/apps` (run `apps` first).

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

async fn request(
    node: &Node,
    app: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (u16, Vec<u8>) {
    let answer = node
        .http_app(app)
        .unwrap()
        .request(method, path, headers, body)
        .await
        .unwrap();
    (answer.status, answer.body)
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_uses_std_fs_and_the_kernel_checks_it() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    node.create("/pictures").unwrap();
    node.put("/pictures/old.png", &png(10, 20)).unwrap();
    let photos = node.install(&apps().join("Photos.app")).unwrap().id;

    // The app's /photos is /pictures, but only to read.
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read").unwrap(),
        Some("photos"),
    )
    .unwrap();
    let (status, body) = request(
        &node,
        &photos,
        "GET",
        "/photo?path=/photos/old.png",
        &[],
        vec![],
    )
    .await;
    assert_eq!((status, body), (200, png(10, 20)));
    // The app gets "no" when it opens the file.
    let (status, body) = request(&node, &photos, "PUT", "/upload/cat.png", &[], png(64, 32)).await;
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
    node.read("/pictures/cat.png").unwrap_err();
    let (status, _) = request(
        &node,
        &photos,
        "DELETE",
        "/photo?path=/photos/old.png",
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(node.read("/pictures/old.png").unwrap(), png(10, 20));

    // With write access, the same calls work, and the person sees the files.
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read-write").unwrap(),
        Some("photos"),
    )
    .unwrap();
    let (status, _) = request(&node, &photos, "PUT", "/upload/cat.png", &[], png(64, 32)).await;
    assert_eq!(status, 201);
    assert_eq!(node.read("/pictures/cat.png").unwrap(), png(64, 32));
    until("the app indexes cat.png", || {
        node.cache_files("photos")
            .contains_key("sizes/photos/cat.png")
    })
    .await;
    // The index is in cache files, on this node only.
    assert_eq!(
        node.cache_files("photos").get("sizes/photos/cat.png"),
        Some(&b"64x32".to_vec())
    );
    // /cache in the view of an app is for its cache files: no mount has it.
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read").unwrap(),
        Some("cache"),
    )
    .unwrap_err();

    // std::fs::read_dir lists the directory.
    let (status, body) = request(
        &node,
        &photos,
        "POST",
        "/.well-known/fileos/schedule/reindex",
        &[("fileos-event", "schedule")],
        vec![],
    )
    .await;
    assert_eq!(
        (status, &*String::from_utf8_lossy(&body)),
        (200, "indexed 2 files\n")
    );

    // std::fs::rename moves a file away, so it needs the permission to
    // delete the old name. Without it, nothing changes: not even the file
    // that the new name would replace.
    node.put("/pictures/dog.png", &png(1, 1)).unwrap();
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read,files.create,files.change").unwrap(),
        Some("photos"),
    )
    .unwrap();
    let rename = "/photo/rename?path=/photos/cat.png&to=/photos/dog.png";
    let (status, body) = request(&node, &photos, "POST", rename, &[], vec![]).await;
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
    assert_eq!(node.read("/pictures/cat.png").unwrap(), png(64, 32));
    assert_eq!(node.read("/pictures/dog.png").unwrap(), png(1, 1));
    node.app_grant(
        "photos",
        "/pictures",
        &parse_permissions("read-write").unwrap(),
        Some("photos"),
    )
    .unwrap();
    let (status, body) = request(&node, &photos, "POST", rename, &[], vec![]).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    node.read("/pictures/cat.png").unwrap_err();
    assert_eq!(node.read("/pictures/dog.png").unwrap(), png(64, 32));

    // std::fs::remove_file deletes it, and the app hears of it.
    let (status, _) = request(
        &node,
        &photos,
        "DELETE",
        "/photo?path=/photos/old.png",
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 200);
    node.read("/pictures/old.png").unwrap_err();
    until("the app takes old.png out of its index", || {
        !node
            .cache_files("photos")
            .contains_key("sizes/photos/old.png")
    })
    .await;
    let (status, _) = request(
        &node,
        &photos,
        "DELETE",
        "/photo?path=/photos/old.png",
        &[],
        vec![],
    )
    .await;
    assert_eq!(status, 404);
}
