// SPDX-License-Identifier: AGPL-3.0-only

//! The kernel API, as the command line uses it: which requests it takes,
//! and how it answers ones that are wrong. Needs no apps.

mod common;

use common::http;
use fileos_node::Node;

#[tokio::test(flavor = "multi_thread")]
async fn the_kernel_api_answers_by_path_and_method() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    let token = fileos_node::token(dir.path()).unwrap();
    let port = fileos_gateway::start(node.clone(), 0, token.clone())
        .await
        .unwrap();

    tokio::task::spawn_blocking(move || {
        let bearer = format!("Bearer {token}");
        let auth: &[(&str, &str)] = &[("Authorization", &bearer)];
        let kernel = |method: &str, path: &str, body: &str| {
            http(port, method, "fileos.localhost", path, auth, body)
        };

        // No token, a bad token, another site, a host that is not ours.
        let a = http(port, "GET", "fileos.localhost", "/v0/status", &[], "");
        assert_eq!((a.status, a.body.as_str()), (401, "a token is needed\n"));
        let a = http(
            port,
            "GET",
            "fileos.localhost",
            "/v0/status",
            &[("Authorization", "Bearer no")],
            "",
        );
        assert_eq!(a.status, 401);
        let a = http(
            port,
            "GET",
            "fileos.localhost",
            "/v0/status",
            &[("Authorization", &bearer), ("Sec-Fetch-Site", "cross-site")],
            "",
        );
        assert_eq!(
            (a.status, a.body.as_str()),
            (403, "no requests from other sites\n")
        );
        let a = http(port, "GET", "evil.example", "/v0/status", auth, "");
        assert_eq!(a.status, 421);

        // Node.
        let a = kernel("GET", "/v0/status", "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert!(a.body.contains(&node.key().to_string()), "{}", a.body);
        assert_eq!(kernel("POST", "/v0/dial", "not an address").status, 400);

        // Files.
        assert_eq!(kernel("PUT", "/v0/fs/a.txt", "one\n").status, 200);
        assert_eq!(kernel("POST", "/v0/fs/a.txt?append", "two\n").status, 200);
        let a = kernel("GET", "/v0/fs/a.txt", "");
        assert_eq!((a.status, a.body.as_str()), (200, "one\ntwo\n"));
        assert!(a.headers.contains("content-length: 8"), "{}", a.headers);
        let a = kernel("GET", "/v0/fs?list", "");
        assert_eq!(a.status, 200);
        assert!(a.body.lines().any(|l| l == "a.txt"), "{}", a.body);
        assert_eq!(kernel("POST", "/v0/fs/a.txt", "").status, 405);
        assert_eq!(kernel("PATCH", "/v0/fs/a.txt", "").status, 405);
        assert_eq!(kernel("DELETE", "/v0/fs/a.txt", "").status, 200);
        assert_eq!(kernel("GET", "/v0/fs/a.txt", "").status, 404);

        // Spaces and grants.
        let a = kernel("POST", "/v0/space?at=/shared", "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(kernel("POST", "/v0/space", "").body, "`at` is needed\n");
        assert_eq!(kernel("GET", "/v0/grants/shared", "").status, 200);
        let a = kernel("POST", "/v0/grants/shared?permissions=read", "");
        assert_eq!((a.status, a.body.as_str()), (400, "`to` is needed\n"));
        assert_eq!(kernel("PUT", "/v0/grants/shared", "").status, 405);
        assert_eq!(kernel("POST", "/v0/checkpoint/shared", "").status, 200);

        // Apps and requests.
        let a = kernel("GET", "/v0/requests", "");
        assert_eq!((a.status, a.body.as_str()), (200, ""));
        assert_eq!(kernel("PUT", "/v0/requests/x", "").status, 405);
        assert_eq!(kernel("GET", "/v0/apps/photos/view", "").status, 200);
        assert_eq!(kernel("PATCH", "/v0/apps/photos/view", "").status, 405);
        let a = kernel("POST", "/v0/install", "");
        assert_eq!((a.status, a.body.as_str()), (400, "`dir` is needed\n"));

        // Identity.
        let a = kernel("GET", "/v0/id", "");
        assert_eq!(a.status, 200);
        assert!(a.body.starts_with("no identity"), "{}", a.body);
        assert_eq!(kernel("POST", "/v0/auth/setup", "").status, 200);

        // Anything else.
        for (method, path) in [
            ("PUT", "/v0/status"),
            ("GET", "/v0/id/new"),
            ("GET", "/v0/nothing"),
            ("GET", "/"),
        ] {
            let a = kernel(method, path, "");
            assert_eq!(
                (a.status, a.body.as_str()),
                (404, "no such request\n"),
                "{method} {path}"
            );
        }
    })
    .await
    .unwrap();
}

/// Lists of nodes set by hand, and the setting that a node is on all the
/// time, are gone: apps will run on the authority. Their routes are now
/// like any request the kernel does not know.
#[tokio::test(flavor = "multi_thread")]
async fn the_removed_routes_are_gone() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    let token = fileos_node::token(dir.path()).unwrap();
    let port = fileos_gateway::start(node, 0, token.clone()).await.unwrap();

    tokio::task::spawn_blocking(move || {
        let bearer = format!("Bearer {token}");
        let auth: &[(&str, &str)] = &[("Authorization", &bearer)];
        for (method, path) in [
            ("GET", "/v0/always-on"),
            ("PUT", "/v0/always-on"),
            ("DELETE", "/v0/always-on"),
            ("GET", "/v0/apps/photos/nodes/fetch"),
            ("PUT", "/v0/apps/photos/nodes/fetch"),
            ("DELETE", "/v0/apps/photos/nodes/fetch"),
            ("GET", "/v0/apps/photos/nodes/change"),
            ("PUT", "/v0/apps/photos/nodes/schedule"),
        ] {
            let a = http(port, method, "fileos.localhost", path, auth, "");
            assert_eq!(
                (a.status, a.body.as_str()),
                (404, "no such request\n"),
                "{method} {path}"
            );
        }
    })
    .await
    .unwrap();
}
