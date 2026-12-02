// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use fileos_runtime::{AppHost, Bundle, ChangeKind, FsError, Runtime, Schedule, Watch, glob};

/// The .app folders that `apps` (scripts/apps.py) builds.
fn bundle(name: &str) -> Bundle {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/apps")
        .join(name);
    assert!(
        dir.exists(),
        "{} is missing: run `apps` first",
        dir.display()
    );
    Bundle::read_dir(&dir).unwrap()
}

/// Files in memory, as the app sees them. A node keeps the names under
/// `/cache/` on its own disk; here they are files like the others.
#[derive(Default)]
struct Host {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl Host {
    fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(path).cloned()
    }
}

impl AppHost for Host {
    fn read(&self, _: &str, path: &str) -> Result<Vec<u8>, FsError> {
        self.file(path).ok_or(FsError::NotFound)
    }
    fn write(&self, _: &str, path: &str, data: Vec<u8>) -> Result<(), FsError> {
        self.files.lock().unwrap().insert(path.into(), data);
        Ok(())
    }
    fn delete(&self, _: &str, path: &str) -> Result<(), FsError> {
        self.files
            .lock()
            .unwrap()
            .remove(path)
            .map(drop)
            .ok_or(FsError::NotFound)
    }
    fn list(&self, _: &str, path: &str) -> Result<Vec<String>, FsError> {
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let mut names: Vec<String> = self
            .files
            .lock()
            .unwrap()
            .keys()
            .filter_map(|k| Some(k.strip_prefix(&prefix)?.split('/').next()?.to_string()))
            .collect();
        names.dedup();
        Ok(names)
    }
    fn log(&self, _: &str, _: &str) {}
}

/// A PNG header of 64 by 32 pixels.
fn png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&64u32.to_be_bytes());
    png.extend_from_slice(&32u32.to_be_bytes());
    png
}

#[tokio::test(flavor = "multi_thread")]
async fn the_photos_app_indexes_the_changes_of_its_watch() {
    use fileos_runtime::watch::{Change, Include, WATCH_PATH, encode};
    let runtime = Runtime::new().unwrap();
    let host = Arc::new(Host::default());
    host.write("photos", "/photos/a.png", png()).unwrap();
    let app = runtime
        .http_app(&bundle("Photos.app"), Arc::<Host>::clone(&host).into())
        .unwrap();
    let manifest = bundle("Photos.app").manifest().clone();
    assert_eq!(manifest.name, "Photos");
    assert_eq!(manifest.watches_at("/photos/a.png"), ["photos"]);
    assert_eq!(manifest.watches_at("/photosx"), Vec::<String>::new());

    let send = |changes: Vec<Change>| {
        let app = app.clone();
        async move {
            let (content_type, body) = encode(&changes, Include::Content, 1 << 20);
            app.request(
                "POST",
                &format!("{WATCH_PATH}photos"),
                &[("fileos-event", "watch"), ("content-type", &content_type)],
                body,
            )
            .await
            .unwrap()
        }
    };
    let change = |path: &str, kind, content| Change {
        path: path.into(),
        kind,
        meta: None,
        content,
    };
    // The content comes with the change; one that is too large is read.
    let answer = send(vec![
        change("/photos/a.png", ChangeKind::Made, None),
        change("/photos/b.png", ChangeKind::Made, Some(png())),
    ])
    .await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(
        host.file("/cache/sizes/photos/a.png").as_deref(),
        Some(&b"64x32"[..])
    );
    assert!(host.file("/cache/sizes/photos/b.png").is_some());
    // A deleted file leaves the index.
    send(vec![change("/photos/b.png", ChangeKind::Deleted, None)]).await;
    assert!(host.file("/cache/sizes/photos/a.png").is_some());
    assert!(host.file("/cache/sizes/photos/b.png").is_none());
}

/// A request with no body, for tests.
fn get(
    path: &str,
    user: Option<&str>,
) -> hyper::Request<
    impl hyper::body::Body<Data = bytes::Bytes, Error = wasmtime_wasi_http::Error> + Send + 'static,
> {
    use http_body_util::BodyExt as _;
    let mut request = hyper::Request::builder()
        .uri(format!("http://photos-test.localhost{path}"))
        .header("host", "photos-test.localhost");
    if let Some(user) = user {
        request = request.header("fileos-user", user);
    }
    let body = http_body_util::Full::new(bytes::Bytes::new())
        .map_err(|never: std::convert::Infallible| -> wasmtime_wasi_http::Error { match never {} });
    request.body(body).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_photos_app_answers_http() {
    use http_body_util::BodyExt as _;
    let runtime = Runtime::new().unwrap();
    let host = Arc::new(Host::default());
    host.write("photos", "/cache/sizes/photos/a.png", b"64x32".to_vec())
        .unwrap();
    let app = runtime
        .http_app(&bundle("Photos.app"), Arc::<Host>::clone(&host).into())
        .unwrap();

    let response = app.handle(get("/", Some("did:fileos:abc"))).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "text/html; charset=utf-8"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&body);
    assert!(page.contains("/photos/a.png"), "{page}");
    assert!(page.contains("64x32"), "{page}");
    assert!(page.contains("did:fileos:abc"), "{page}");

    // Each request has a new instance; a second one works the same.
    let response = app.handle(get("/nothing", None)).await.unwrap();
    assert_eq!(response.status(), 404);
}

#[test]
fn schedule_times_are_read() {
    let s = |every: &str| Schedule {
        name: "x".into(),
        every: every.into(),
    };
    assert_eq!(s("1h").seconds().unwrap(), 3600);
    assert_eq!(s("2d").seconds().unwrap(), 172_800);
    assert_eq!(s("90s").seconds().unwrap(), 90);
    s("30s").seconds().unwrap_err();
    s("5x").seconds().unwrap_err();
    s("h").seconds().unwrap_err();
}

#[test]
fn watch_options_pick_the_changes() {
    assert!(glob("*.jpg", "a.jpg"));
    assert!(glob("a?c*", "abcdef"));
    assert!(!glob("*.jpg", "a.png"));
    assert!(glob("*", ""));
    let w = |recursive, filter: &[&str], kinds: &[ChangeKind]| Watch {
        path: "/photos".into(),
        recursive,
        filter: filter.iter().map(|f| (*f).to_string()).collect(),
        kinds: kinds.to_vec(),
        name: "w".into(),
        ..Watch::default()
    };
    let all = w(true, &[], &[]);
    assert!(all.wants("/photos/2026/a.jpg", ChangeKind::Made));
    assert!(all.wants("/photos", ChangeKind::Changed));
    assert!(!all.wants("/photosx/a.jpg", ChangeKind::Made));
    let flat = w(false, &[], &[]);
    assert!(flat.wants("/photos/a.jpg", ChangeKind::Made));
    assert!(!flat.wants("/photos/2026/a.jpg", ChangeKind::Made));
    let jpg = w(
        true,
        &["*.jpg", "*.png"],
        &[ChangeKind::Made, ChangeKind::Deleted],
    );
    assert!(jpg.wants("/photos/a.png", ChangeKind::Deleted));
    assert!(!jpg.wants("/photos/a.png", ChangeKind::Changed));
    assert!(!jpg.wants("/photos/notes.txt", ChangeKind::Made));
    let root = Watch {
        path: "/".into(),
        recursive: false,
        filter: Vec::new(),
        kinds: Vec::new(),
        name: "w".into(),
        ..Watch::default()
    };
    assert!(root.wants("/a", ChangeKind::Made));
    assert!(!root.wants("/a/b", ChangeKind::Made));
}
