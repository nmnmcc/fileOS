// SPDX-License-Identifier: AGPL-3.0-only

//! SPIKE S4 STUB of fileos-net with no libp2p. It keeps the public API so
//! the rest of the workspace builds, but `start` always fails. It is only
//! for measuring the build without libp2p; see spikes/budget/RESULTS.md.
//!
//! The fileOS network, on libp2p.
//!
//! It carries [`Msg`] values between nodes, for sync, and work requests
//! ([`work::Request`]) between the nodes of a person, with an answer. It
//! does not know what they mean: [`fileos_dir::Node`] and the node do. The node key is the libp2p identity, so
//! a [`PublicKey`] and a `PeerId` name the same node.
//!
//! In use: TCP, Noise, Yamux, Identify, Ping, mDNS on the home
//! network, relays (Circuit Relay v2), hole punching (`DCUtR`) and `AutoNAT`.
//! There is no DHT and no bitswap.

use fileos_core::{Error, Hash, PublicKey};
use fileos_dir::Msg;
use fileos_dir::work;
use fileos_id::rendezvous::{Request as RvRequest, Response as RvResponse};
use tokio::sync::mpsc;

/// The libp2p protocol of fileOS sync.
pub const PROTOCOL: &str = "/fileos/sync/0.1.0";

/// The libp2p protocol for work between the nodes of a person: heartbeats
/// and HTTP requests sent on to another node.
pub const WORK_PROTOCOL: &str = "/fileos/work/0.1.0";

/// How the network starts.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Addresses to listen on, for example `/ip4/0.0.0.0/tcp/0`.
    pub listen: Vec<String>,
    /// Nodes to connect to at the start.
    pub peers: Vec<String>,
    /// Find nodes on the home network with mDNS.
    pub mdns: bool,
}

/// Something that happened on the network.
#[derive(Clone, Debug)]
pub enum Event {
    Listening(String),
    Connected(PublicKey),
    Disconnected(PublicKey),
    SendFailed {
        to: PublicKey,
        content: Option<Hash>,
    },
    Message {
        from: PublicKey,
        msg: Box<Msg>,
    },
    /// A work request from another node. Answer it with
    /// [`Command::Answer`] and the same `id`.
    Work {
        from: PublicKey,
        id: u64,
        request: Box<work::Request>,
    },
    /// The answer to [`Command::Ask`] with this `id`, or why there is none.
    Answered {
        id: u64,
        answer: Result<Box<work::Answer>, String>,
    },
    /// A rendezvous request from a peer. Answer it with
    /// [`Command::RendezvousAnswer`] and the same `id`.
    RendezvousRequest {
        from: PublicKey,
        /// The address the request came from, for the limits of the store.
        addr: Option<Address>,
        id: u64,
        request: Box<RvRequest>,
    },
    /// The answer to [`Command::Rendezvous`] with this `tag`: `None` when it
    /// failed.
    RendezvousResponse {
        tag: u64,
        response: Option<Box<RvResponse>>,
    },
}

/// Whom a rendezvous request goes to.
#[derive(Clone, Debug)]
pub enum To {
    Node(PublicKey),
    /// An address. With `/p2p/<peer>` at its end, the request goes to that
    /// peer there; without, to whatever node answers there.
    Addr(Address),
}

/// What the node asks the network to do.
#[derive(Clone, Debug)]
pub enum Command {
    Send {
        to: PublicKey,
        msg: Box<Msg>,
    },
    Dial(Address),
    /// Sends a work request. The answer comes as [`Event::Answered`] with
    /// the same `id`, which the caller picks.
    Ask {
        to: PublicKey,
        id: u64,
        request: Box<work::Request>,
    },
    /// Answers the [`Event::Work`] with this `id`.
    Answer {
        id: u64,
        answer: Box<work::Answer>,
    },
    /// Sends a rendezvous request. The answer comes as
    /// [`Event::RendezvousResponse`] with the same `tag`.
    Rendezvous {
        to: To,
        tag: u64,
        request: Box<RvRequest>,
    },
    /// Answers the rendezvous request `id`.
    RendezvousAnswer {
        id: u64,
        response: Box<RvResponse>,
    },
}

/// An address on the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address(String);

impl std::str::FromStr for Address {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        if text.starts_with('/') {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::invalid("not a multiaddr".to_owned()))
        }
    }
}

impl Address {
    /// The IP address that the address starts with, if it does.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        let mut parts = self.0.split('/').skip(1);
        match (parts.next()?, parts.next()?) {
            ("ip4" | "ip6", ip) => ip.parse().ok(),
            _ => None,
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The command side of a running network.
#[derive(Clone, Debug)]
pub struct Commands(mpsc::Sender<Command>);

impl Commands {
    /// Queues a command for the network.
    ///
    /// # Errors
    ///
    /// When the queue is full or the network has stopped.
    pub fn send(&self, command: Command) -> Result<(), Error> {
        self.0
            .try_send(command)
            .map_err(|e| Error::unavailable(format!("network command: {e}")))
    }
}

/// The event side of a running network.
#[derive(Debug)]
pub struct Events(mpsc::Receiver<Event>);

impl Events {
    /// Waits for the next event. Returns `None` when the network stops.
    pub async fn recv(&mut self) -> Option<Event> {
        self.0.recv().await
    }
}

/// The libp2p peer ID of a node key, as text. The stub has none.
pub fn peer_id(_key: PublicKey) -> Option<String> {
    None
}

/// Starts the network. The stub has no network, so it always fails.
///
/// # Errors
///
/// Always.
pub fn start(_seed: [u8; 32], _config: Config) -> Result<(Commands, Events), Error> {
    let _ = (Commands(mpsc::channel(1).0), Events(mpsc::channel(1).1));
    Err(Error::unavailable(
        "spike S4: this build has no network".to_owned(),
    ))
}
