// SPDX-License-Identifier: AGPL-3.0-only

//! The origin that an app gets is the one that the browser has: once the
//! node knows the port of its gateway, the origin has it, for the apps that
//! run and for the apps that start later. Uses the apps from `target/apps`
//! (run `apps` first).

use std::path::{Path, PathBuf};

use fileos_node::Node;

fn apps() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(
        dir.join("Photos.app").exists() && dir.join("Chat.app").exists(),
        "{} is missing: run `apps` first",
        dir.display()
    );
    dir
}

fn origin(node: &Node, id: &str) -> String {
    node.http_app(id).unwrap().origin().to_string()
}

#[test]
fn apps_get_the_port_of_the_gateway_in_their_origin() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    node.create("/pictures").unwrap();
    node.create("/chat").unwrap();
    let photos = node.install(&apps().join("Photos.app")).unwrap().id;

    // With no gateway, there is no port to give.
    assert_eq!(origin(&node, &photos), format!("http://{photos}.localhost"));

    // The app that runs gets the port.
    node.set_gateway_port(7341);
    assert_eq!(
        origin(&node, &photos),
        format!("http://{photos}.localhost:7341")
    );

    // And so does an app that starts later.
    let chat = node.install(&apps().join("Chat.app")).unwrap().id;
    assert_eq!(
        origin(&node, &chat),
        format!("http://{chat}.localhost:7341")
    );

    // A new gateway on another port: the origins change with it.
    node.set_gateway_port(8000);
    assert_eq!(
        origin(&node, &photos),
        format!("http://{photos}.localhost:8000")
    );
    assert_eq!(
        origin(&node, &chat),
        format!("http://{chat}.localhost:8000")
    );
}
