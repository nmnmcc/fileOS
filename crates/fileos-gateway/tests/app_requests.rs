// SPDX-License-Identifier: AGPL-3.0-only

//! Requests for an app that does not run on the node: the gateway answers
//! `404` and sends nothing to other nodes, also when a node it is connected
//! to runs the app. Uses the chat app from `target/apps` (run `apps`
//! first).

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::http;
use fileos_node::{NetConfig, Node};

fn apps() -> PathBuf {
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(apps.join("Chat.app").exists(), "run `apps` first");
    apps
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

/// The page of a room, as the app on `node` makes it.
async fn room(node: &Node, app: &str) -> String {
    let answer = node
        .http_app(app)
        .unwrap()
        .request("GET", "/room/family", &[], Vec::new())
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    String::from_utf8(answer.body).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_request_on_a_node_without_the_app_is_not_forwarded() {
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

    // The VPS runs the chat app; the laptop does not.
    vps.create("/chat").unwrap();
    let chat = vps.install(&apps.join("Chat.app")).unwrap().id;
    assert!(laptop.http_app(&chat).is_none());
    let token = fileos_node::token(dir_a.path()).unwrap();
    let port = fileos_gateway::start(laptop.clone(), 0, token)
        .await
        .unwrap();
    let host = format!("{chat}.localhost");

    // The app on the VPS takes a message, so a request that reached it
    // would show.
    let sent = vps
        .http_app(&chat)
        .unwrap()
        .request(
            "POST",
            "/room/family",
            &[("content-type", "application/x-www-form-urlencoded")],
            b"from=vps&text=here".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(sent.status, 303, "{}", String::from_utf8_lossy(&sent.body));
    assert!(room(&vps, &chat).await.contains("here"));

    // At the laptop, the request gets 404 at once, with a clear message.
    let peers = laptop.status().peers;
    let started = Instant::now();
    let (h, form) = (host.clone(), "from=laptop&text=forwarded");
    let answers = tokio::task::spawn_blocking(move || {
        let post = http(
            port,
            "POST",
            &h,
            "/room/family",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            form,
        );
        let get = http(port, "GET", &h, "/", &[], "");
        (post, get)
    })
    .await
    .unwrap();
    for a in [answers.0, answers.1] {
        assert_eq!(
            (a.status, a.body.as_str()),
            (404, "no app \"chat\" on this node\n")
        );
    }
    assert!(started.elapsed() < Duration::from_secs(5));

    // Nothing went to the VPS: its app never got the message, and the
    // laptop opened no new line.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!room(&vps, &chat).await.contains("forwarded"));
    assert_eq!(laptop.status().peers, peers);
}
