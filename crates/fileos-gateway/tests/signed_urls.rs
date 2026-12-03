// SPDX-License-Identifier: AGPL-3.0-only

//! Signed URLs through the gateway: an app that is signed in asks the
//! kernel for a signed URL, which then works with no token, as in an
//! `<img>`; one for another path or method, one that has ended, and one
//! that was taken back do not. A link that one node signed works at
//! another node of the person, also when that node sends the request on.
//! Uses the chat app from `target/apps` (run `apps` first).

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{http, json, now, sign_in};
use fileos_auth::dpop::testing::Key;
use fileos_node::{EventKind, NetConfig, Node, Route};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

fn apps() -> PathBuf {
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(apps.join("Chat.app").exists(), "run `apps` first");
    apps
}

/// Asks the kernel for a signed URL, as the app does from its origin.
fn ask(port: u16, app: &str, access: &str, browser: &Key, jti: &str, form: &str) -> common::Answer {
    let url = format!("http://fileos.localhost:{port}/links");
    let proof = browser.proof("POST", &url, now(), jti, Some(access));
    http(
        port,
        "POST",
        "fileos.localhost",
        "/links",
        &[
            ("Origin", app),
            ("Authorization", &format!("DPoP {access}")),
            ("DPoP", &proof),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        form,
    )
}

/// The path and query of an absolute URL.
fn path_of(url: &str) -> String {
    let rest = url.split_once("://").unwrap().1;
    rest[rest.find('/').unwrap()..].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_urls_work_with_no_token() {
    let apps = apps();
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    node.create("/chat").unwrap();
    let chat = node.install(&apps.join("Chat.app")).unwrap().id;
    let token = fileos_node::token(dir.path()).unwrap();
    let port = fileos_gateway::start(node.clone(), 0, token.clone())
        .await
        .unwrap();
    let app = format!("http://{chat}.localhost:{port}");
    let host = format!("{chat}.localhost");
    let browser = Key::new();

    tokio::task::spawn_blocking(move || {
        let access = sign_in(port, &token, &app, &browser);

        // The app asks for a signed URL for its page, for an hour: longer
        // than the test, as its mark must not end before the count of marks
        // at the end.
        let a = ask(
            port,
            &app,
            &access,
            &browser,
            "l1",
            "path=/%3Froom%3Da&expires_in=3600",
        );
        assert_eq!(a.status, 200, "{}", a.body);
        assert!(
            a.headers
                .contains(&format!("access-control-allow-origin: {app}"))
        );
        let link = json(&a.body);
        let url = link["url"].as_str().unwrap().to_string();
        assert!(
            url.starts_with(&format!("{app}/?room=a&URISigningPackage=")),
            "{url}"
        );
        assert!(link["expires_at"].as_u64().unwrap() <= now() + 3600);
        let path = path_of(&url);

        // With no token, as in an <img>, the app gets the person.
        let a = http(port, "GET", &host, &path, &[], "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert!(a.body.contains("Signed in: did:key:"), "{}", a.body);
        // Again: a link is good many times until it ends.
        assert_eq!(http(port, "GET", &host, &path, &[], "").status, 200);

        // Another path, another query, another method: no.
        let other = path.replacen("/?", "/x?", 1);
        assert_eq!(http(port, "GET", &host, &other, &[], "").status, 403);
        let other = path.replacen("room=a", "room=b", 1);
        assert_eq!(http(port, "GET", &host, &other, &[], "").status, 403);
        assert_eq!(http(port, "POST", &host, &path, &[], "").status, 403);
        // A header that says who the person is, sent by the browser, is
        // never taken.
        let a = http(
            port,
            "GET",
            &host,
            "/",
            &[("FileOS-User", "did:key:thief"), ("FileOS-Link", "x")],
            "",
        );
        assert!(a.body.contains("Not signed in"), "{}", a.body);

        // A link that has ended.
        let (ended, _) = node
            .sign_link(&format!("{app}/"), "GET", now() - 100, 10)
            .unwrap();
        assert_eq!(
            http(port, "GET", &host, &path_of(&ended), &[], "").status,
            403
        );
        // A link may not last longer than the longest time.
        let a = ask(
            port,
            &app,
            &access,
            &browser,
            "l2",
            &format!("path=/&expires_in={}", fileos_node::LINK_MAX_TTL + 1),
        );
        assert_eq!(a.status, 400);

        // With no sign-in, or for a site that is not an app, no link.
        let a = http(
            port,
            "POST",
            "fileos.localhost",
            "/links",
            &[("Origin", &app)],
            "path=/",
        );
        assert_eq!(a.status, 401);
        let a = ask(
            port,
            "http://evil.localhost",
            &access,
            &browser,
            "l3",
            "path=/",
        );
        assert_eq!(a.status, 400);

        // The name of the parameter in a path or a value is no link: the
        // request goes to the app as one with no sign-in.
        for other in [
            "/URISigningPackage.txt",
            "/?q=URISigningPackage",
            "/?URISigningPackageX=1",
        ] {
            let a = http(port, "GET", &host, other, &[], "");
            assert_ne!(a.status, 403, "{other}");
        }

        // The app takes the link back, with the whole link.
        let revoke = |url: &str, jti: &str| {
            let to = format!("http://fileos.localhost:{port}/links/revoke");
            let proof = browser.proof("POST", &to, now(), jti, Some(&access));
            let form = format!("url={}", utf8_percent_encode(url, NON_ALPHANUMERIC));
            http(
                port,
                "POST",
                "fileos.localhost",
                "/links/revoke",
                &[
                    ("Origin", &app),
                    ("Authorization", &format!("DPoP {access}")),
                    ("DPoP", &proof),
                ],
                &form,
            )
        };
        let a = revoke(&url, "l4");
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(json(&a.body)["id"], link["id"]);
        assert_eq!(http(port, "GET", &host, &path, &[], "").status, 403);
        assert_eq!(node.taken_back_links(&chat), [link["id"].as_str().unwrap()]);
        // The same link with another last character, which gives the same
        // signature bytes, does not come back.
        let (rest, last) = path.split_at(path.len() - 1);
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let at = alphabet.find(last).unwrap();
        for (i, c) in alphabet.chars().enumerate() {
            if i != at && i >> 4 == at >> 4 {
                let other = format!("{rest}{c}");
                assert_eq!(
                    http(port, "GET", &host, &other, &[], "").status,
                    403,
                    "{other}"
                );
            }
        }

        // Only good links of this app that have not ended can be taken back.
        assert_eq!(revoke("not a link", "l5").status, 400);
        let (theirs, _) = node
            .sign_link(&format!("http://other.localhost:{port}/"), "GET", now(), 60)
            .unwrap();
        assert_eq!(revoke(&theirs, "l6").status, 400);
        let mut changed = url.clone();
        changed.pop();
        assert_eq!(revoke(&changed, "l7").status, 400);
        assert_eq!(revoke(&ended, "l8").status, 400);
        assert_eq!(node.taken_back_links(&chat).len(), 1);

        // A mark is kept only until its link ends: the next take-back
        // deletes the marks of links that ended.
        let (short, _) = node
            .sign_link(&format!("{app}/s"), "GET", now(), 1)
            .unwrap();
        assert_eq!(revoke(&short, "l9").status, 200);
        assert_eq!(node.taken_back_links(&chat).len(), 2);
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let (next, _) = node
            .sign_link(&format!("{app}/n"), "GET", now(), 3600)
            .unwrap();
        assert_eq!(revoke(&next, "l10").status, 200);
        assert_eq!(node.taken_back_links(&chat).len(), 2);

        // At most MAX_TAKEN_BACK links of one app are taken back and not
        // ended.
        for i in 2..fileos_node::MAX_TAKEN_BACK {
            let (u, _) = node
                .sign_link(&format!("{app}/{i}"), "GET", now(), 3600)
                .unwrap();
            node.revoke_link(&chat, &app, &u, now()).unwrap();
        }
        let (u, _) = node
            .sign_link(&format!("{app}/last"), "GET", now(), 3600)
            .unwrap();
        let a = revoke(&u, "l11");
        assert_eq!(a.status, 400);
        assert!(a.body.contains("wait for some to end"), "{}", a.body);
    })
    .await
    .unwrap();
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

async fn get(port: u16, host: &str, path: &str) -> common::Answer {
    let (host, path) = (host.to_string(), path.to_string());
    tokio::task::spawn_blocking(move || http(port, "GET", &host, &path, &[], ""))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_of_one_node_works_at_another_node_and_through_a_forward() {
    let apps = apps();
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    Node::init(dir_a.path()).unwrap();
    Node::init(dir_b.path()).unwrap();
    let laptop = start(dir_a.path());
    let vps = start(dir_b.path());
    until("the laptop listens", || {
        !laptop.status().listening.is_empty()
    })
    .await;
    vps.dial(&laptop.status().listening[0]).unwrap();
    until("they connect", || {
        laptop.status().peers.contains(&vps.key())
    })
    .await;

    // One person with two nodes, and the chat app on both.
    let did = laptop.identity_new().unwrap();
    laptop.create("/chat").unwrap();
    let chat = laptop.install(&apps.join("Chat.app")).unwrap().id;
    let space = laptop.identity_add_node(vps.key()).unwrap();
    vps.identity_join(space).unwrap();
    until("the VPS runs the app", || vps.http_app(&chat).is_some()).await;
    until("the laptop sees the VPS", || {
        laptop
            .identity()
            .is_some_and(|i| i.nodes.contains(&vps.key()))
    })
    .await;
    let token = fileos_node::token(dir_a.path()).unwrap();
    let port = fileos_gateway::start(laptop.clone(), 0, token)
        .await
        .unwrap();
    let host = format!("{chat}.localhost");
    let app = format!("http://{host}:{port}");

    // The JWK Set of the laptop has only the laptop's key: its ID tokens are
    // made there, though the person has two nodes.
    let a = get(port, "fileos.localhost", "/.well-known/jwks.json").await;
    let keys = json(&a.body)["keys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 1, "{}", a.body);
    assert_eq!(keys[0]["kid"], laptop.key().to_string());

    // The VPS signs a link; the browser opens it at the laptop.
    let (url, link) = vps
        .sign_link(&format!("{app}/"), "GET", now(), 600)
        .unwrap();
    assert_eq!(link.by, vps.key());
    let a = get(port, &host, &path_of(&url)).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains(&format!("Signed in: {did}")), "{}", a.body);

    // The laptop sends the requests of the app to the VPS: the laptop
    // checks the link, and the VPS gets the person.
    laptop
        .set_event_nodes(&chat, EventKind::Fetch, Some(&[vps.key()]))
        .unwrap();
    assert_eq!(laptop.fetch_route(&chat), Route::To(vps.key()));
    let (url, _) = laptop
        .sign_link(&format!("{app}/"), "GET", now(), 600)
        .unwrap();
    let a = get(port, &host, &path_of(&url)).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains(&format!("Signed in: {did}")), "{}", a.body);
    let a = get(port, &host, &path_of(&url).replacen("/?", "/x?", 1)).await;
    assert_eq!(a.status, 403);

    // The VPS takes back the link of the laptop; the laptop hears of it
    // when the home space syncs.
    vps.revoke_link(&chat, &app, &url, now()).unwrap();
    let path = path_of(&url);
    for _ in 0..600 {
        if get(port, &host, &path).await.status == 403 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(get(port, &host, &path).await.status, 403);

    // A node taken away from the identity: its links are no longer good.
    let (url, _) = vps
        .sign_link(&format!("{app}/"), "GET", now(), 600)
        .unwrap();
    laptop
        .set_event_nodes(&chat, EventKind::Fetch, None)
        .unwrap();
    assert_eq!(get(port, &host, &path_of(&url)).await.status, 200);
    laptop.identity_remove_node(vps.key()).unwrap();
    until("the laptop forgets the VPS", || {
        laptop
            .identity()
            .is_some_and(|i| !i.nodes.contains(&vps.key()))
    })
    .await;
    assert_eq!(get(port, &host, &path_of(&url)).await.status, 403);
}
