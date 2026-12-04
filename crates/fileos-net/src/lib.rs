// SPDX-License-Identifier: AGPL-3.0-only

//! The fileOS network, on libp2p.
//!
//! # The edge
//!
//! The node and the network talk through [`Command`] and [`Event`]. They
//! carry bytes and handles, nothing more:
//!
//! - A line to another end is a [`Link`], a number. The node keeps a map
//!   from node keys to links. A link has a node key when the other end is a
//!   node, and none when it is a browser (this comes with WebRTC).
//! - Bytes go on numbered channels ([`Command::Send`], [`Event::Data`]).
//!   The network does not know what they mean: the node encodes and reads
//!   its own messages.
//! - Rendezvous requests and answers are the one thing the network reads,
//!   because they also go to and come from ends with no link.
//!
//! The same edge stays when the inside changes to WebRTC (step N6 of the
//! plan). Some parts of it are only there for that:
//!
//! - [`Event::Connected`] has a DTLS fingerprint with WebRTC. On libp2p it
//!   is `None`, and every link has a node key.
//! - [`Event::Writable`] comes when a channel can take more bytes after it
//!   was full. On libp2p a send never waits, so it never comes.
//! - [`Reach`] and [`Candidate`] have only a libp2p form (`Legacy`) now.
//!   The forms with IP addresses, ports and fingerprints come with WebRTC,
//!   and `Legacy` goes then.
//! - Signaling is not here yet: a command to be reached through a
//!   rendezvous node (`Listen`) and the event that gives a signal from
//!   another end (`Signal`) come with steps N4 and N6.
//!
//! # Inside
//!
//! The node key is the libp2p identity, so a [`PublicKey`] and a `PeerId`
//! name the same node. One link is one peer with one or more connections.
//! Each [`Command::Send`] is one request of the protocol [`PROTOCOL`],
//! which carries the channel and the bytes; the other end says it got
//! them.
//!
//! In use: TCP, Noise, Yamux, Identify, Ping, mDNS on the home
//! network, relays (Circuit Relay v2), hole punching (`DCUtR`) and `AutoNAT`.
//! There is no DHT and no bitswap.

pub mod udp;

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use fileos_core::{Bytes, Error, Hash, PublicKey};
use fileos_id::rendezvous::{Request as RvRequest, Response as RvResponse, Source};
use libp2p::futures::StreamExt as _;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, autonat, dcutr, identify, identity, mdns, noise,
    ping, relay, tcp, yamux,
};
use tokio::sync::mpsc;

/// The libp2p protocol that carries the bytes of a channel on a link.
pub const PROTOCOL: &str = "/fileos/link/0.1.0";

/// A line to another end: a node, or (with WebRTC) a browser. The network
/// gives the numbers; a number is not used again while the network runs.
pub type Link = u64;

/// How long the other end has to say it got a send.
const SEND_TIMEOUT: Duration = Duration::from_secs(120);

/// The most bytes in one send. A message may carry a batch of entries.
const MAX_MESSAGE: u64 = 64 << 20;
/// Keep queues short because a sync message can hold many entries.
const QUEUE_CAPACITY: usize = 8;
/// The largest rendezvous request: one record.
const MAX_RENDEZVOUS_REQUEST: u64 = 8 << 10;
/// The largest rendezvous answer: the records under one name.
const MAX_RENDEZVOUS_RESPONSE: u64 = 256 << 10;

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

/// Where to reach another end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// A libp2p address. With `/p2p/<peer>` at its end, only that node may
    /// answer there. Only until the network is on WebRTC.
    Legacy(Address),
}

/// An address where this node may be reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Candidate {
    /// A libp2p address that this node listens on, with `/p2p/<this
    /// node>` at its end. Only until the network is on WebRTC.
    Legacy(Address),
}

impl std::fmt::Display for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Legacy(addr) => addr.fmt(f),
        }
    }
}

/// Something that happened on the network.
#[derive(Clone, Debug)]
pub enum Event {
    /// The addresses where this node may be reached now: all of them, not
    /// only the new ones.
    Candidates(Vec<Candidate>),
    /// A new link. `node` is `None` for an end with no node key (a
    /// browser). `fingerprint` is the DTLS fingerprint of the other end,
    /// `None` on libp2p.
    Connected {
        link: Link,
        node: Option<PublicKey>,
        fingerprint: Option<[u8; 32]>,
    },
    /// The link is gone. Its number is not used again.
    Disconnected(Link),
    /// Bytes came on a channel of a link.
    Data {
        link: Link,
        channel: u16,
        bytes: Vec<u8>,
    },
    /// A channel that was full can take bytes again. It never comes on
    /// libp2p.
    Writable { link: Link, channel: u16 },
    /// Bytes sent on a channel of a link may not have come to the other
    /// end. The node sends what it still needs again.
    SendFailed { link: Link, channel: u16 },
    /// A rendezvous request. Answer it with [`Command::RendezvousAnswer`]
    /// and the same `id`.
    RendezvousRequest {
        id: u64,
        /// The node that asks, when it has a node key.
        from: Option<PublicKey>,
        /// Where the request came from, for the limits of the store.
        source: Source,
        request: Box<RvRequest>,
    },
    /// The answer to [`Command::Rendezvous`] with this `tag`: `None` when it
    /// failed.
    RendezvousResponse {
        tag: u64,
        response: Option<Box<RvResponse>>,
    },
}

/// What the node asks the network to do.
#[derive(Clone, Debug)]
pub enum Command {
    /// Connects to a node, at `reach` or where the network last saw it. An
    /// [`Event::Connected`] comes when there is a new link; nothing comes
    /// when there is a link already or no way to the node.
    Connect {
        node: PublicKey,
        reach: Option<Reach>,
    },
    /// Sends bytes on a channel of a link. When the link is gone, an
    /// [`Event::SendFailed`] comes.
    Send {
        to: Link,
        channel: u16,
        bytes: Vec<u8>,
    },
    /// Closes a link.
    Close { to: Link },
    /// Sends a rendezvous request. The answer comes as
    /// [`Event::RendezvousResponse`] with the same `tag`.
    Rendezvous {
        at: Reach,
        tag: u64,
        request: Box<RvRequest>,
    },
    /// Answers the rendezvous request `id`.
    RendezvousAnswer { id: u64, response: Box<RvResponse> },
}

/// An address on the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address(Multiaddr);

impl std::str::FromStr for Address {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        text.parse::<Multiaddr>()
            .map(Self)
            .map_err(|e| Error::invalid(format!("not a multiaddr: {e}")))
    }
}

impl Address {
    /// The address that names only a node, with no place: `/p2p/<peer>`.
    /// `None` when the key is not a good ed25519 key.
    pub fn of_node(node: PublicKey) -> Option<Self> {
        let mut addr = Multiaddr::empty();
        addr.push(libp2p::multiaddr::Protocol::P2p(peer_for(node)?));
        Some(Self(addr))
    }

    /// The IP address that the address starts with, if it does.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.0.iter().next()? {
            libp2p::multiaddr::Protocol::Ip4(ip) => Some(ip.into()),
            libp2p::multiaddr::Protocol::Ip6(ip) => Some(ip.into()),
            _ => None,
        }
    }

    /// The node that the address names at its end (`/p2p/<peer>`), if it
    /// names one.
    pub fn node(&self) -> Option<PublicKey> {
        node_key(&peer_of(&self.0)?)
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

mod behaviour {
    // The code that the derive makes has a match on an event type with no
    // values.
    #![allow(unreachable_code, reason = "made by the NetworkBehaviour derive")]

    use super::{
        Bytes, NetworkBehaviour, Toggle, autonat, dcutr, identify, mdns, ping, relay,
        request_response,
    };

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub identify: identify::Behaviour,
        pub ping: ping::Behaviour,
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        pub relay: relay::client::Behaviour,
        pub dcutr: dcutr::Behaviour,
        pub autonat: autonat::Behaviour,
        /// A channel and its bytes; the answer says they came.
        pub link: request_response::cbor::Behaviour<(u16, Bytes), bool>,
        pub rendezvous: request_response::cbor::Behaviour<
            fileos_id::rendezvous::Request,
            fileos_id::rendezvous::Response,
        >,
    }
}

use behaviour::{Behaviour, BehaviourEvent};

/// The libp2p peer ID of a node key, as text.
pub fn peer_id(key: PublicKey) -> Option<String> {
    peer_for(key).map(|id| id.to_string())
}

fn peer_for(key: PublicKey) -> Option<PeerId> {
    let key = identity::ed25519::PublicKey::try_from_bytes(&key.0).ok()?;
    Some(identity::PublicKey::from(key).to_peer_id())
}

fn node_key(peer: &PeerId) -> Option<PublicKey> {
    let multihash = peer.as_ref();
    // An ed25519 PeerId is the "identity" multihash of the public key.
    if multihash.code() != 0 {
        return None;
    }
    let key = identity::PublicKey::try_decode_protobuf(multihash.digest()).ok()?;
    Some(PublicKey(key.try_into_ed25519().ok()?.to_bytes()))
}

/// Starts the network. Gives a channel for commands and one for events.
///
/// # Errors
///
/// When a transport or a listen address does not work.
pub fn start(seed: [u8; 32], config: Config) -> Result<(Commands, Events), Error> {
    let net_error = |e: &dyn std::fmt::Display| Error::invalid(format!("network: {e}"));
    let keypair = identity::Keypair::ed25519_from_bytes(seed).map_err(|e| net_error(&e))?;
    let mdns_on = config.mdns;
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| net_error(&e))?
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .map_err(|e| net_error(&e))?
        .with_behaviour(|key, relay| {
            let me = key.public().to_peer_id();
            let link = request_response::cbor::Behaviour::with_codec(
                request_response::cbor::codec::Codec::default()
                    .set_request_size_maximum(MAX_MESSAGE)
                    .set_response_size_maximum(1024),
                [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(SEND_TIMEOUT),
            );
            let rendezvous = request_response::cbor::Behaviour::with_codec(
                request_response::cbor::codec::Codec::default()
                    .set_request_size_maximum(MAX_RENDEZVOUS_REQUEST)
                    .set_response_size_maximum(MAX_RENDEZVOUS_RESPONSE),
                [(
                    StreamProtocol::new(fileos_id::rendezvous::PROTOCOL),
                    ProtocolSupport::Full,
                )],
                request_response::Config::default().with_request_timeout(Duration::from_secs(20)),
            );
            let mdns = if mdns_on {
                mdns::tokio::Behaviour::new(mdns::Config::default(), me).ok()
            } else {
                None
            };
            Behaviour {
                identify: identify::Behaviour::new(identify::Config::new(
                    "/fileos/0.1.0".into(),
                    key.public(),
                )),
                ping: ping::Behaviour::default(),
                mdns: Toggle::from(mdns),
                relay,
                dcutr: dcutr::Behaviour::new(me),
                autonat: autonat::Behaviour::new(me, autonat::Config::default()),
                link,
                rendezvous,
            }
        })
        .map_err(|e| net_error(&e))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();

    for addr in config.listen {
        swarm
            .listen_on(addr.parse::<Address>()?.0)
            .map_err(|e| Error::invalid(format!("cannot listen on {addr}: {e}")))?;
    }
    for addr in config.peers {
        swarm
            .dial(addr.parse::<Address>()?.0)
            .map_err(|e| Error::invalid(format!("cannot dial {addr}: {e}")))?;
    }

    let (cmd_tx, cmd_rx) = mpsc::channel(QUEUE_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(QUEUE_CAPACITY);
    tokio::spawn(run(swarm, cmd_rx, event_tx));
    Ok((Commands(cmd_tx), Events(event_rx)))
}

/// The links, and the sends on their way.
#[derive(Default)]
struct Links {
    by_peer: HashMap<PeerId, Link>,
    peers: HashMap<Link, PeerId>,
    /// Sends that the other end has not said it got: where they went. Each
    /// goes when the answer or the failure comes, which libp2p gives in
    /// [`SEND_TIMEOUT`] at the most.
    sending: HashMap<request_response::OutboundRequestId, (Link, u16)>,
    /// The last link number given.
    last: Link,
    /// The addresses this node listens on, in the order they came.
    listening: Vec<Multiaddr>,
}

impl Links {
    fn open(&mut self, peer: PeerId) -> Link {
        self.last += 1;
        self.by_peer.insert(peer, self.last);
        self.peers.insert(self.last, peer);
        self.last
    }

    fn close(&mut self, peer: &PeerId) -> Option<Link> {
        let link = self.by_peer.remove(peer)?;
        self.peers.remove(&link);
        Some(link)
    }

    /// The addresses this node listens on, as candidates.
    fn candidates(&self, me: PeerId) -> Event {
        Event::Candidates(
            self.listening
                .iter()
                .map(|addr| {
                    Candidate::Legacy(Address(addr.clone().with_p2p(me).unwrap_or_else(|a| a)))
                })
                .collect(),
        )
    }
}

/// Rendezvous requests on their way.
#[derive(Default)]
struct Rendezvous {
    /// Requests sent, by libp2p ID: their tags.
    out: HashMap<request_response::OutboundRequestId, u64>,
    /// Requests to send once a dial to an address with no peer ID connects,
    /// by the ID of the connection.
    dialing: HashMap<libp2p::swarm::ConnectionId, (u64, RvRequest)>,
    /// Requests from peers, by our ID: where the answer goes.
    answers: HashMap<u64, request_response::ResponseChannel<RvResponse>>,
    /// The address at the other end of each connection.
    remote: HashMap<libp2p::swarm::ConnectionId, Multiaddr>,
    next: u64,
}

/// An address with `/dns/…`, `/dns4/…` or `/dns6/…` first, as IP addresses
/// from the resolver of the machine.
async fn resolve(addr: Multiaddr) -> Vec<Multiaddr> {
    use libp2p::multiaddr::Protocol;
    let mut parts = addr.iter();
    let (host, want) = match parts.next() {
        Some(Protocol::Dns(h)) => (h.to_string(), None),
        Some(Protocol::Dns4(h)) => (h.to_string(), Some(true)),
        Some(Protocol::Dns6(h)) => (h.to_string(), Some(false)),
        _ => return vec![addr],
    };
    let rest: Vec<Protocol<'_>> = parts.collect();
    let port = rest
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) => Some(*port),
            _ => None,
        })
        .unwrap_or(0);
    let Ok(ips) = tokio::net::lookup_host((host.as_str(), port)).await else {
        return Vec::new();
    };
    ips.filter(|ip| want.is_none_or(|v4| ip.is_ipv4() == v4))
        .map(|ip| {
            let mut out = Multiaddr::empty();
            out.push(match ip.ip() {
                IpAddr::V4(a) => Protocol::Ip4(a),
                IpAddr::V6(a) => Protocol::Ip6(a),
            });
            for p in &rest {
                out.push(p.clone());
            }
            out
        })
        .collect()
}

fn is_dns(addr: &Multiaddr) -> bool {
    use libp2p::multiaddr::Protocol;
    matches!(
        addr.iter().next(),
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_))
    )
}

/// The peer ID at the end of an address, if there is one.
fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last()? {
        libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
        _ => None,
    }
}

/// Where a rendezvous request came from, for the limits of the store.
///
/// It is the IP address (for IPv6, its first 64 bits, which one machine
/// often has all of), or else the key of the node. The network gives it
/// with each [`Event::RendezvousRequest`]; a node uses it for its own
/// records too.
pub fn source(ip: Option<IpAddr>, from: Option<PublicKey>) -> Source {
    let mut out = [0u8; 16];
    match (ip, from) {
        (Some(IpAddr::V4(ip)), _) => out[..4].copy_from_slice(&ip.octets()),
        (Some(IpAddr::V6(ip)), _) => out[..8].copy_from_slice(&ip.octets()[..8]),
        (None, Some(from)) => out.copy_from_slice(&Hash::of(&from.0).0[..16]),
        (None, None) => {}
    }
    out
}

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
) {
    let mut links = Links::default();
    let mut rv = Rendezvous::default();
    // Rendezvous requests to /dns/ addresses, once the names are looked up.
    let (resolved_tx, mut resolved) = mpsc::channel::<(u64, Box<RvRequest>, Option<Multiaddr>)>(64);
    loop {
        let event = tokio::select! {
            Some((tag, request, addr)) = resolved.recv() => match addr {
                Some(addr) => send_rendezvous(&mut swarm, &mut rv, addr, tag, *request),
                None => Some(Event::RendezvousResponse { tag, response: None }),
            },
            command = commands.recv() => match command {
                None => return,
                Some(Command::Rendezvous { at: Reach::Legacy(addr), tag, request }) if is_dns(&addr.0) => {
                    let back = resolved_tx.clone();
                    tokio::spawn(async move {
                        let addr = resolve(addr.0).await.into_iter().next();
                        let _ = back.send((tag, request, addr)).await;
                    });
                    None
                }
                Some(command) => command_to_swarm(&mut swarm, &mut links, &mut rv, command),
            },
            event = swarm.select_next_some() => handle(&mut swarm, event, &mut links, &mut rv),
        };
        if let Some(event) = event
            && events.send(event).await.is_err()
        {
            return;
        }
    }
}

/// Does a command. Gives an event when it failed at once.
fn command_to_swarm(
    swarm: &mut Swarm<Behaviour>,
    links: &mut Links,
    rv: &mut Rendezvous,
    command: Command,
) -> Option<Event> {
    match command {
        Command::Connect { node, reach } => {
            let peer = peer_for(node)?;
            let opts = match reach {
                None => DialOpts::peer_id(peer).build(),
                Some(Reach::Legacy(addr)) => {
                    if peer_of(&addr.0).is_some_and(|p| p != peer) {
                        tracing::warn!(name: "network.dial.wrong_node", address = %addr, %node, "the address names another node");
                        return None;
                    }
                    swarm.add_peer_address(peer, addr.0.clone());
                    DialOpts::peer_id(peer)
                        .addresses(vec![addr.0])
                        .condition(PeerCondition::Disconnected)
                        .build()
                }
            };
            if let Err(e) = swarm.dial(opts) {
                tracing::debug!(name: "network.dial.failed", %node, error = %e, "could not dial node");
            }
            None
        }
        Command::Send { to, channel, bytes } => {
            let Some(peer) = links.peers.get(&to) else {
                return Some(Event::SendFailed { link: to, channel });
            };
            let id = swarm
                .behaviour_mut()
                .link
                .send_request(peer, (channel, Bytes(bytes)));
            links.sending.insert(id, (to, channel));
            None
        }
        Command::Close { to } => {
            if let Some(peer) = links.peers.get(&to) {
                let _ = swarm.disconnect_peer_id(*peer);
            }
            None
        }
        Command::Rendezvous {
            at: Reach::Legacy(addr),
            tag,
            request,
        } => send_rendezvous(swarm, rv, addr.0, tag, *request),
        Command::RendezvousAnswer { id, response } => {
            if let Some(channel) = rv.answers.remove(&id) {
                let _ = swarm
                    .behaviour_mut()
                    .rendezvous
                    .send_response(channel, *response);
            }
            None
        }
    }
}

/// Sends a rendezvous request, or dials first. Gives an event when it
/// failed at once.
fn send_rendezvous(
    swarm: &mut Swarm<Behaviour>,
    rv: &mut Rendezvous,
    addr: Multiaddr,
    tag: u64,
    request: RvRequest,
) -> Option<Event> {
    if let Some(peer) = peer_of(&addr) {
        // Only `/p2p/<peer>` names the node and no place: libp2p uses the
        // addresses it knows.
        if addr.iter().count() > 1 {
            swarm.add_peer_address(peer, addr);
        }
        let id = swarm
            .behaviour_mut()
            .rendezvous
            .send_request(&peer, request);
        rv.out.insert(id, tag);
    } else {
        let opts = DialOpts::unknown_peer_id().address(addr).build();
        let connection = opts.connection_id();
        if swarm.dial(opts).is_err() {
            return Some(Event::RendezvousResponse {
                tag,
                response: None,
            });
        }
        rv.dialing.insert(connection, (tag, request));
    }
    None
}

/// Handles a swarm event and gives any event for the node.
fn handle(
    swarm: &mut Swarm<Behaviour>,
    event: SwarmEvent<BehaviourEvent>,
    links: &mut Links,
    rv: &mut Rendezvous,
) -> Option<Event> {
    // A dial for a rendezvous request ended.
    match &event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            ..
        } => {
            rv.remote
                .insert(*connection_id, endpoint.get_remote_address().clone());
            if let Some((tag, request)) = rv.dialing.remove(connection_id) {
                let id = swarm
                    .behaviour_mut()
                    .rendezvous
                    .send_request(peer_id, request);
                rv.out.insert(id, tag);
            }
        }
        SwarmEvent::ConnectionClosed { connection_id, .. } => {
            rv.remote.remove(connection_id);
        }
        SwarmEvent::OutgoingConnectionError { connection_id, .. } => {
            if let Some((tag, _)) = rv.dialing.remove(connection_id) {
                return Some(Event::RendezvousResponse {
                    tag,
                    response: None,
                });
            }
        }
        _ => {}
    }
    let event = match event {
        SwarmEvent::Behaviour(BehaviourEvent::Rendezvous(request_response::Event::Message {
            peer,
            connection_id,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
        })) => {
            let from = node_key(&peer);
            let ip = rv.remote.get(&connection_id).cloned().map(Address);
            rv.next += 1;
            rv.answers.insert(rv.next, channel);
            // Answers that never come must not pile up.
            if rv.answers.len() > 1024 {
                rv.answers.retain(|_, c| c.is_open());
            }
            Event::RendezvousRequest {
                id: rv.next,
                from,
                source: source(ip.as_ref().and_then(Address::ip), from),
                request: Box::new(request),
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Rendezvous(request_response::Event::Message {
            message:
                request_response::Message::Response {
                    request_id,
                    response,
                },
            ..
        })) => Event::RendezvousResponse {
            tag: rv.out.remove(&request_id)?,
            response: Some(Box::new(response)),
        },
        SwarmEvent::Behaviour(BehaviourEvent::Rendezvous(
            request_response::Event::OutboundFailure { request_id, .. },
        )) => Event::RendezvousResponse {
            tag: rv.out.remove(&request_id)?,
            response: None,
        },

        SwarmEvent::NewListenAddr { address, .. } => {
            links.listening.push(address);
            links.candidates(*swarm.local_peer_id())
        }
        SwarmEvent::ExpiredListenAddr { address, .. } => {
            links.listening.retain(|a| *a != address);
            links.candidates(*swarm.local_peer_id())
        }
        SwarmEvent::ConnectionEstablished {
            peer_id,
            num_established,
            ..
        } if num_established.get() == 1 => Event::Connected {
            link: links.open(peer_id),
            node: node_key(&peer_id),
            fingerprint: None,
        },
        SwarmEvent::ConnectionClosed {
            peer_id,
            num_established: 0,
            ..
        } => Event::Disconnected(links.close(&peer_id)?),
        SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(found))) => {
            for (peer, addr) in found {
                if !swarm.is_connected(&peer) {
                    let _ = swarm.dial(addr);
                }
            }
            return None;
        }
        SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
            peer_id,
            info,
            ..
        })) => {
            // Keep the addresses a peer says it has, for dialing it again.
            for addr in info.listen_addrs {
                swarm.add_peer_address(peer_id, addr);
            }
            return None;
        }
        SwarmEvent::Behaviour(BehaviourEvent::Link(event)) => {
            return handle_link(swarm, event, links);
        }
        _ => return None,
    };
    Some(event)
}

fn handle_link(
    swarm: &mut Swarm<Behaviour>,
    event: request_response::Event<(u16, Bytes), bool>,
    links: &mut Links,
) -> Option<Event> {
    match event {
        request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request: (channel, bytes),
                    channel: answer,
                    ..
                },
            ..
        } => {
            let _ = swarm.behaviour_mut().link.send_response(answer, true);
            Some(Event::Data {
                link: *links.by_peer.get(&peer)?,
                channel,
                bytes: bytes.0,
            })
        }
        request_response::Event::Message {
            message: request_response::Message::Response { request_id, .. },
            ..
        } => {
            links.sending.remove(&request_id);
            None
        }
        request_response::Event::OutboundFailure {
            peer,
            error,
            request_id,
            ..
        } => {
            tracing::debug!(name: "network.send.failed", %peer, %error, "bytes may be lost");
            let (link, channel) = links.sending.remove(&request_id)?;
            Some(Event::SendFailed { link, channel })
        }
        request_response::Event::InboundFailure { .. }
        | request_response::Event::ResponseSent { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_keys_and_peer_ids_match() {
        let key = fileos_core::SecretKey::from_seed(&[9; 32]);
        let id = peer_for(key.public()).unwrap();
        let from_libp2p = identity::Keypair::ed25519_from_bytes(key.seed())
            .unwrap()
            .public()
            .to_peer_id();
        assert_eq!(id, from_libp2p);
        assert_eq!(node_key(&id), Some(key.public()));
    }

    #[test]
    fn addresses_name_their_node() {
        let key = fileos_core::SecretKey::from_seed(&[3; 32]).public();
        let only = Address::of_node(key).unwrap();
        assert_eq!(only.node(), Some(key));
        assert_eq!(only.ip(), None);
        let full: Address = format!("/ip4/192.0.2.1/tcp/1/p2p/{}", peer_id(key).unwrap())
            .parse()
            .unwrap();
        assert_eq!(full.node(), Some(key));
        let none: Address = "/ip4/192.0.2.1/tcp/1".parse().unwrap();
        assert_eq!(none.node(), None);
    }

    #[test]
    fn sources() {
        let key = fileos_core::SecretKey::from_seed(&[1; 32]).public();
        let ip = |text: &str| text.parse::<Address>().unwrap().ip();
        let v4 = ip("/ip4/192.0.2.1/tcp/1");
        let v6a = ip("/ip6/2001:db8::1/tcp/1");
        let v6b = ip("/ip6/2001:db8::2/tcp/1");
        assert_eq!(source(v6a, Some(key)), source(v6b, Some(key)));
        assert_ne!(source(v4, Some(key)), source(v6a, Some(key)));
        assert_ne!(source(None, Some(key)), source(v4, Some(key)));
    }

    /// The next event, in a short time.
    async fn next(events: &mut Events) -> Event {
        tokio::time::timeout(Duration::from_secs(20), events.recv())
            .await
            .expect("an event in time")
            .expect("the network runs")
    }

    /// The next event that `pick` takes, after others that it does not.
    async fn wait<T>(events: &mut Events, mut pick: impl FnMut(Event) -> Option<T>) -> T {
        loop {
            if let Some(found) = pick(next(events).await) {
                return found;
            }
        }
    }

    /// Two networks on this machine: a link, bytes on channels both ways,
    /// and failed sends to links that are not there.
    #[tokio::test(flavor = "multi_thread")]
    async fn links_carry_bytes_on_channels() {
        let config = || Config {
            listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
            ..Config::default()
        };
        let a_key = fileos_core::SecretKey::from_seed(&[1; 32]);
        let b_key = fileos_core::SecretKey::from_seed(&[2; 32]);
        let (a, mut a_events) = start(a_key.seed(), config()).unwrap();
        let (b, mut b_events) = start(b_key.seed(), config()).unwrap();

        let Candidate::Legacy(addr) = wait(&mut b_events, |e| match e {
            Event::Candidates(list) => list.into_iter().next(),
            _ => None,
        })
        .await;
        assert_eq!(addr.node(), Some(b_key.public()));
        a.send(Command::Connect {
            node: b_key.public(),
            reach: Some(Reach::Legacy(addr)),
        })
        .unwrap();

        let connected = |e| match e {
            Event::Connected {
                link,
                node,
                fingerprint,
            } => Some((link, node, fingerprint)),
            _ => None,
        };
        let (a_link, node, fingerprint) = wait(&mut a_events, connected).await;
        assert_eq!((node, fingerprint), (Some(b_key.public()), None));
        let (b_link, node, _) = wait(&mut b_events, connected).await;
        assert_eq!(node, Some(a_key.public()));

        let data = |e| match e {
            Event::Data {
                link,
                channel,
                bytes,
            } => Some((link, channel, bytes)),
            _ => None,
        };
        a.send(Command::Send {
            to: a_link,
            channel: 1,
            bytes: b"to b".to_vec(),
        })
        .unwrap();
        let got = wait(&mut b_events, data).await;
        assert_eq!(got, (b_link, 1, b"to b".to_vec()));
        b.send(Command::Send {
            to: b_link,
            channel: 300,
            bytes: vec![7; 100_000],
        })
        .unwrap();
        let got = wait(&mut a_events, data).await;
        assert_eq!(got, (a_link, 300, vec![7; 100_000]));

        let failed = |e| match e {
            Event::SendFailed { link, channel } => Some((link, channel)),
            _ => None,
        };
        a.send(Command::Send {
            to: a_link + 100,
            channel: 2,
            bytes: Vec::new(),
        })
        .unwrap();
        assert_eq!(wait(&mut a_events, failed).await, (a_link + 100, 2));

        // Closing the link ends it on both ends, and its number is not
        // used again.
        a.send(Command::Close { to: a_link }).unwrap();
        let gone = |e| match e {
            Event::Disconnected(link) => Some(link),
            _ => None,
        };
        assert_eq!(wait(&mut a_events, gone).await, a_link);
        assert_eq!(wait(&mut b_events, gone).await, b_link);
        a.send(Command::Send {
            to: a_link,
            channel: 1,
            bytes: Vec::new(),
        })
        .unwrap();
        assert_eq!(wait(&mut a_events, failed).await, (a_link, 1));
    }
}
