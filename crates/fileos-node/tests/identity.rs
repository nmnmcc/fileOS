// SPDX-License-Identifier: AGPL-3.0-only

//! One identity (a did:fileos DID) with two nodes, over libp2p.

use std::path::Path;
use std::time::Duration;

use fileos_core::SecretKey;
use fileos_id::Link;
use fileos_node::{NetConfig, Node, parse_permissions, parse_principal};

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

fn start(dir: &Path) -> Node {
    let node = Node::open(dir).unwrap();
    node.start_net(NetConfig {
        listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
        peers: Vec::new(),
        mdns: false,
    })
    .unwrap();
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_has_its_nodes() {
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

    // The laptop makes the identity and holds its keys. It is the first node.
    assert!(laptop.identity().is_none());
    let did = laptop.identity_new().unwrap();
    assert!(did.starts_with("did:fileos:"));
    let id = laptop.identity().unwrap();
    assert_eq!(id.did.as_deref(), Some(did.as_str()));
    assert!(id.holds_rotation_key && id.holds_signing_key);
    assert_eq!(id.rotation_keys.len(), 1);
    assert_eq!(id.nodes, [laptop.key()]);
    let link: Link = id.link.unwrap().parse().unwrap();
    assert_eq!(link.did, did);
    // The hints are the addresses of the node, then the rendezvous list.
    let mut hints = laptop.status().listening;
    hints.extend(
        fileos_node::PROJECT_RENDEZVOUS
            .iter()
            .map(|a| (*a).to_string()),
    );
    assert_eq!(link.hints, hints);
    laptop.identity_new().unwrap_err();

    // The laptop adds the VPS, and the VPS joins.
    let space = laptop.identity_add_node(vps.key()).unwrap();
    assert_eq!(space, id.space);
    vps.identity_join(space).unwrap();
    // The VPS may learn the nodes from the laptop before the files of the
    // identity space are here, so wait for both.
    until("the VPS gets the identity space", || {
        vps.identity().is_some_and(|id| id.nodes.len() == 2)
            && vps.list("/identity/nodes").is_ok_and(|n| n.len() == 2)
    })
    .await;
    let on_vps = vps.identity().unwrap();
    assert_eq!(on_vps.did.as_deref(), Some(did.as_str()));
    assert!(!on_vps.holds_rotation_key && !on_vps.holds_signing_key);
    assert!(on_vps.nodes.contains(&laptop.key()) && on_vps.nodes.contains(&vps.key()));

    // Only the node that holds the signing key can add nodes. The VPS cannot, and
    // cannot write into the identity space.
    let stranger = SecretKey::from_seed(&[7; 32]).public();
    vps.identity_add_node(stranger).unwrap_err();
    vps.put("/identity/nodes/x", b"x").unwrap_err();
    assert_eq!(vps.list("/identity/nodes").unwrap().len(), 2);

    // A space shared with the person, not with one key, reaches every node
    // of the identity. The mount is in the home space of the identity, so
    // the VPS has it too, with no `mount` of its own.
    let shared = laptop.create("/shared").unwrap();
    laptop.put("/shared/note.txt", b"for all my nodes").unwrap();
    laptop
        .grant_to(
            "/shared",
            parse_principal(&did).unwrap(),
            &parse_permissions("read-write").unwrap(),
        )
        .unwrap();
    until("the VPS gets the space shared with the identity", || {
        vps.read("/shared/note.txt").is_ok()
    })
    .await;
    vps.put("/shared/from-vps.txt", b"hi").unwrap();
    until("the laptop gets the VPS's write", || {
        laptop.read("/shared/from-vps.txt").is_ok()
    })
    .await;

    // After a restart, the laptop still holds the keys and can take the VPS away.
    drop(laptop);
    let laptop = start(dir_a.path());
    assert!(laptop.identity().unwrap().holds_signing_key);
    until("the laptop listens", || {
        !laptop.status().listening.is_empty()
    })
    .await;
    vps.dial(&laptop.status().listening[0]).unwrap();
    until("they connect again", || {
        laptop.status().peers.contains(&vps.key())
    })
    .await;
    laptop.identity_remove_node(vps.key()).unwrap();
    assert_eq!(laptop.identity().unwrap().nodes, [laptop.key()]);
    // The VPS is no longer a node of the identity in the shared space: its
    // own node refuses its write once the revocation comes, and a write
    // that went out before has no effect on the laptop.
    let rejected = |node: &Node| {
        node.status()
            .spaces
            .iter()
            .find(|s| s.id == shared)
            .map_or(0, |s| s.rejected)
    };
    let before = rejected(&laptop);
    until("the VPS's write is refused", || {
        vps.put("/shared/after.txt", b"x").is_err() || rejected(&laptop) > before
    })
    .await;
    laptop.read("/shared/after.txt").unwrap_err();
    until("the VPS sees that it was taken away", || {
        vps.identity().is_some_and(|id| id.nodes == [laptop.key()])
    })
    .await;
    // A node that is not in the identity gives no addresses in its link.
    let link: Link = vps.identity().unwrap().link.unwrap().parse().unwrap();
    assert_eq!(link.hints, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_and_names_change() {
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
    let did = laptop.identity_new().unwrap();
    let first_space = laptop.identity_add_node(vps.key()).unwrap();
    vps.identity_join(first_space).unwrap();
    until("the VPS gets the identity space", || {
        vps.identity().is_some_and(|id| id.nodes.len() == 2)
    })
    .await;
    laptop.put("/notes.txt", b"mine").unwrap();
    until("the VPS uses the home space of the identity", || {
        vps.read("/notes.txt").is_ok()
    })
    .await;

    // Rotation keys: add one from another device, first, and take it out.
    let other = SecretKey::from_seed(&[8; 32]).public();
    laptop
        .identity_add_rotation_key(
            fileos_node::parse_key(&fileos_id::did_key(other)).unwrap(),
            true,
        )
        .unwrap();
    let id = laptop.identity().unwrap();
    assert_eq!(id.rotation_keys.len(), 2);
    assert_eq!(id.rotation_keys[0], fileos_id::did_key(other));
    laptop.identity_add_rotation_key(other, false).unwrap_err();
    laptop.identity_remove_rotation_key(other).unwrap();
    assert_eq!(laptop.identity().unwrap().rotation_keys.len(), 1);
    // The VPS holds no rotation key, so it can change nothing.
    vps.identity_add_rotation_key(other, false).unwrap_err();
    vps.identity_new_signing_key().unwrap_err();

    // A domain name goes into alsoKnownAs, and the VPS sees it.
    assert_eq!(
        laptop.identity_add_name("Alice.Example").unwrap(),
        "alice.example"
    );
    laptop.identity_add_name("not a name").unwrap_err();
    until("the VPS sees the name", || {
        vps.identity()
            .is_some_and(|id| id.also_known_as == ["fileos://alice.example"])
    })
    .await;
    laptop.identity_remove_name("alice.example").unwrap();
    assert_eq!(
        laptop.identity().unwrap().also_known_as,
        Vec::<String>::new()
    );

    // A recovery key on paper, with the highest priority.
    let words = laptop.identity_new_recovery_key().unwrap();
    assert_eq!(words.split(' ').count(), 24);
    let recovery = fileos_id::recovery::key_of(&words).unwrap().public();
    assert_eq!(
        laptop.identity().unwrap().rotation_keys[0],
        fileos_id::did_key(recovery)
    );

    // A new signing key: the identity moves to a new space, and the VPS
    // follows it, with a new certificate.
    let old_signing = laptop.identity().unwrap().signing_key.unwrap();
    let second_space = laptop.identity_new_signing_key().unwrap();
    assert_ne!(second_space, first_space);
    let id = laptop.identity().unwrap();
    assert_eq!(id.space, second_space);
    assert_eq!(id.did.as_deref(), Some(did.as_str()));
    assert!(id.holds_signing_key);
    assert_ne!(id.signing_key.unwrap(), old_signing);
    assert_eq!(id.nodes.len(), 2);
    until("the VPS moves to the new identity space", || {
        vps.identity()
            .is_some_and(|id| id.space == second_space && id.nodes.len() == 2)
    })
    .await;
    // The laptop can still add and change things with the new key.
    laptop.identity_add_name("alice.example").unwrap();

    // The laptop is lost. On the VPS, the words take the identity back:
    // the VPS holds the new signing key and a rotation key, and the laptop
    // follows.
    vps.identity_recover("not the words").unwrap_err();
    let third_space = vps.identity_recover(&words).unwrap();
    let id = vps.identity().unwrap();
    assert_eq!(id.space, third_space);
    assert!(id.holds_signing_key && id.holds_rotation_key);
    assert_eq!(id.rotation_keys.len(), 2);
    assert_eq!(id.rotation_keys[0], fileos_id::did_key(recovery));
    until("the laptop moves to the identity space of the VPS", || {
        laptop
            .identity()
            .is_some_and(|id| id.space == third_space && id.nodes.len() == 2)
    })
    .await;
    let on_laptop = laptop.identity().unwrap();
    assert!(!on_laptop.holds_signing_key && !on_laptop.holds_rotation_key);
    assert_eq!(on_laptop.nodes.len(), 2);
    // The old rotation key of the laptop can do nothing now.
    laptop.identity_add_name("bob.example").unwrap_err();
    vps.identity_add_name("bob.example").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_nodes_of_an_identity_find_each_other_by_their_addresses() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    for dir in &dirs {
        Node::init(dir.path()).unwrap();
    }
    let (home, vps, phone) = (
        start(dirs[0].path()),
        start(dirs[1].path()),
        start(dirs[2].path()),
    );
    until("they listen", || {
        [&home, &vps, &phone]
            .iter()
            .all(|n| !n.status().listening.is_empty())
    })
    .await;
    // Only a line: home - vps - phone.
    vps.dial(&home.status().listening[0]).unwrap();
    phone.dial(&vps.status().listening[0]).unwrap();
    until("they connect", || {
        vps.status().peers.contains(&home.key()) && vps.status().peers.contains(&phone.key())
    })
    .await;
    home.identity_new().unwrap();
    for node in [&vps, &phone] {
        let space = home.identity_add_node(node.key()).unwrap();
        node.identity_join(space).unwrap();
    }
    until("every node has the identity", || {
        [&vps, &phone]
            .iter()
            .all(|n| n.identity().is_some_and(|id| id.nodes.len() == 3))
    })
    .await;
    // Home signs its addresses; the VPS passes them on to the phone, which
    // then connects to home by itself.
    until("the phone knows where home is", || {
        phone.identity().is_some_and(|id| {
            id.addresses
                .iter()
                .any(|(n, addrs)| *n == home.key() && addrs.contains(&home.status().listening[0]))
        })
    })
    .await;
    until("the phone connects to home", || {
        home.status().peers.contains(&phone.key())
    })
    .await;
    assert!(
        phone
            .identity()
            .unwrap()
            .to_string()
            .contains("         at /ip4/")
    );
}

/// When a node joins an identity, it moves from its own home space to the
/// home space of the identity. `/identity` must not go away while it does,
/// not even for a moment.
#[tokio::test(flavor = "multi_thread")]
async fn the_identity_stays_while_the_home_space_changes() {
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
    laptop.identity_new().unwrap();
    let space = laptop.identity_add_node(vps.key()).unwrap();
    let own_home = vps.status().home;
    vps.identity_join(space).unwrap();

    // Look again and again, until a second after the VPS uses the home
    // space of the identity. Once the two nodes are there, they stay.
    let nodes = || vps.list("/identity/nodes").map(|n| n.len()).ok();
    let mut seen = false;
    let mut switched: Option<std::time::Instant> = None;
    let start = std::time::Instant::now();
    while switched.is_none_or(|at| at.elapsed() < Duration::from_secs(1)) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out: the VPS uses the home space of the identity"
        );
        let n = nodes();
        if seen {
            assert_eq!(n, Some(2), "/identity/nodes went away");
        }
        seen |= n == Some(2);
        if switched.is_none() && vps.status().home != own_home {
            switched = Some(std::time::Instant::now());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(seen);
}
