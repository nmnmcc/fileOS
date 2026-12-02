// SPDX-License-Identifier: AGPL-3.0-only

//! The fileOS network, on libp2p.
//!
//! It carries [`Msg`] values between nodes, for sync, and work requests
//! ([`work::Request`]) between the nodes of a person, with an answer. It
//! does not know what they mean: [`fileos_space::Node`] and the node do. The node key is the libp2p identity, so
//! a [`PublicKey`] and a `PeerId` name the same node.
//!
//! In use: TCP, Noise, Yamux, Identify, Ping, mDNS on the home
//! network, relays (Circuit Relay v2), hole punching (`DCUtR`) and `AutoNAT`.
//! There is no DHT and no bitswap.

use std::collections::HashMap;
use std::time::Duration;

use fileos_core::{Error, Hash, PublicKey};
use fileos_id::rendezvous::{Request as RvRequest, Response as RvResponse};
use fileos_space::Msg;
use fileos_space::work;
use libp2p::futures::StreamExt as _;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, autonat, dcutr, identify, identity, mdns, noise,
    ping, relay, tcp, yamux,
};
use tokio::sync::mpsc;

/// The libp2p protocol of fileOS sync.
pub const PROTOCOL: &str = "/fileos/sync/0.1.0";

/// The libp2p protocol for work between the nodes of a person: heartbeats
/// and HTTP requests sent on to another node.
pub const WORK_PROTOCOL: &str = "/fileos/work/0.1.0";

/// How long a node waits for the answer to a work request.
const WORK_TIMEOUT: Duration = Duration::from_secs(120);

/// The largest message, in bytes. A message may carry a batch of entries.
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
    /// The IP address that the address starts with, if it does.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        match self.0.iter().next()? {
            libp2p::multiaddr::Protocol::Ip4(ip) => Some(ip.into()),
            libp2p::multiaddr::Protocol::Ip6(ip) => Some(ip.into()),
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

mod behaviour {
    // The code that the derive makes has a match on an event type with no
    // values.
    #![allow(unreachable_code, reason = "made by the NetworkBehaviour derive")]

    use super::{
        Msg, NetworkBehaviour, Toggle, autonat, dcutr, identify, mdns, ping, relay,
        request_response, work,
    };

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub identify: identify::Behaviour,
        pub ping: ping::Behaviour,
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        pub relay: relay::client::Behaviour,
        pub dcutr: dcutr::Behaviour,
        pub autonat: autonat::Behaviour,
        pub sync: request_response::cbor::Behaviour<Msg, bool>,
        pub work: request_response::cbor::Behaviour<work::Request, work::Answer>,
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
            let sync = request_response::cbor::Behaviour::with_codec(
                request_response::cbor::codec::Codec::default()
                    .set_request_size_maximum(MAX_MESSAGE)
                    .set_response_size_maximum(1024),
                [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(Duration::from_secs(60)),
            );
            let work = request_response::cbor::Behaviour::with_codec(
                request_response::cbor::codec::Codec::default()
                    .set_request_size_maximum(MAX_MESSAGE)
                    .set_response_size_maximum(MAX_MESSAGE),
                [(StreamProtocol::new(WORK_PROTOCOL), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(WORK_TIMEOUT),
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
                sync,
                work,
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
                std::net::IpAddr::V4(a) => Protocol::Ip4(a),
                std::net::IpAddr::V6(a) => Protocol::Ip6(a),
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

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
) {
    let mut requests = HashMap::new();
    let mut work = Work::default();
    let mut rv = Rendezvous::default();
    // Rendezvous requests to /dns/ addresses, once the names are looked up.
    let (resolved_tx, mut resolved) = mpsc::channel::<(u64, Box<RvRequest>, Option<Multiaddr>)>(64);
    loop {
        tokio::select! {
            Some((tag, request, addr)) = resolved.recv() => {
                let failed = match addr {
                    Some(addr) => send_rendezvous(&mut swarm, &mut rv, To::Addr(Address(addr)), tag, *request),
                    None => Some(Event::RendezvousResponse { tag, response: None }),
                };
                if let Some(failed) = failed
                    && events.send(failed).await.is_err()
                {
                    return;
                }
            }
            command = commands.recv() => match command {
                None => return,
                Some(Command::Send { to, msg }) => {
                    if let Some(peer) = peer_for(to) {
                        let content = match msg.as_ref() {
                            Msg::WantContent(hash) => Some(*hash),
                            _ => None,
                        };
                        let id = swarm.behaviour_mut().sync.send_request(&peer, *msg);
                        if let Some(hash) = content {
                            requests.insert(id, hash);
                        }
                    }
                }
                Some(Command::Ask { to, id, request }) => {
                    let Some(peer) = peer_for(to) else {
                        let answer = Err("not a node key".to_string());
                        if events.send(Event::Answered { id, answer }).await.is_err() {
                            return;
                        }
                        continue;
                    };
                    let request_id = swarm.behaviour_mut().work.send_request(&peer, *request);
                    work.asked.insert(request_id, id);
                }
                Some(Command::Answer { id, answer }) => {
                    if let Some(channel) = work.answers.remove(&id) {
                        let _ = swarm.behaviour_mut().work.send_response(channel, *answer);
                    }
                }
                Some(Command::Dial(addr)) => {
                    let text = addr.to_string();
                    if let Err(e) = swarm.dial(addr.0) {
                        tracing::warn!(name: "network.dial.failed", address = %text, error = %e, "could not dial node");
                    }
                }
                Some(Command::Rendezvous { to: To::Addr(addr), tag, request }) if is_dns(&addr.0) => {
                    let back = resolved_tx.clone();
                    tokio::spawn(async move {
                        let addr = resolve(addr.0).await.into_iter().next();
                        let _ = back.send((tag, request, addr)).await;
                    });
                }
                Some(Command::Rendezvous { to, tag, request }) => {
                    if let Some(failed) = send_rendezvous(&mut swarm, &mut rv, to, tag, *request)
                        && events.send(failed).await.is_err()
                    {
                        return;
                    }
                }
                Some(Command::RendezvousAnswer { id, response }) => {
                    if let Some(channel) = rv.answers.remove(&id) {
                        let _ = swarm.behaviour_mut().rendezvous.send_response(channel, *response);
                    }
                }
            },
            event = swarm.select_next_some() => {
                if let Some(event) = handle(&mut swarm, event, &mut requests, &mut work, &mut rv)
                    && events.send(event).await.is_err()
                {
                    return;
                }
            }
        }
    }
}

/// The work requests in flight.
#[derive(Default)]
struct Work {
    /// Requests this node sent: the IDs that the node picked.
    asked: HashMap<request_response::OutboundRequestId, u64>,
    /// Requests from other nodes that wait for an answer.
    answers: HashMap<u64, request_response::ResponseChannel<work::Answer>>,
    next: u64,
}

/// The most work requests from other nodes that wait for an answer at one
/// time. More are answered at once with a failure.
const MAX_WORK_IN: usize = 64;

/// Sends a rendezvous request, or dials first. Gives an event when it
/// failed at once.
fn send_rendezvous(
    swarm: &mut Swarm<Behaviour>,
    rv: &mut Rendezvous,
    to: To,
    tag: u64,
    request: RvRequest,
) -> Option<Event> {
    let failed = Event::RendezvousResponse {
        tag,
        response: None,
    };
    match to {
        To::Node(key) => {
            let peer = peer_for(key)?;
            let id = swarm
                .behaviour_mut()
                .rendezvous
                .send_request(&peer, request);
            rv.out.insert(id, tag);
        }
        To::Addr(addr) => {
            if let Some(peer) = peer_of(&addr.0) {
                swarm.add_peer_address(peer, addr.0);
                let id = swarm
                    .behaviour_mut()
                    .rendezvous
                    .send_request(&peer, request);
                rv.out.insert(id, tag);
            } else {
                let opts = DialOpts::unknown_peer_id().address(addr.0).build();
                let connection = opts.connection_id();
                if swarm.dial(opts).is_err() {
                    return Some(failed);
                }
                rv.dialing.insert(connection, (tag, request));
            }
        }
    }
    None
}

/// Handles a swarm event and gives any event for the node.
fn handle(
    swarm: &mut Swarm<Behaviour>,
    event: SwarmEvent<BehaviourEvent>,
    requests: &mut HashMap<request_response::OutboundRequestId, Hash>,
    work: &mut Work,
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
            let from = node_key(&peer)?;
            rv.next += 1;
            rv.answers.insert(rv.next, channel);
            // Answers that never come must not pile up.
            if rv.answers.len() > 1024 {
                rv.answers.retain(|_, c| c.is_open());
            }
            Event::RendezvousRequest {
                from,
                addr: rv.remote.get(&connection_id).cloned().map(Address),
                id: rv.next,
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

        SwarmEvent::NewListenAddr { address, .. } => Event::Listening(address.to_string()),
        SwarmEvent::ConnectionEstablished {
            peer_id,
            num_established,
            ..
        } if num_established.get() == 1 => {
            let key = node_key(&peer_id)?;
            Event::Connected(key)
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            num_established: 0,
            ..
        } => {
            let key = node_key(&peer_id)?;
            Event::Disconnected(key)
        }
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
        SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
            ..
        })) => {
            let _ = swarm.behaviour_mut().sync.send_response(channel, true);
            let from = node_key(&peer)?;
            Event::Message {
                from,
                msg: Box::new(request),
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::Message {
            message: request_response::Message::Response { request_id, .. },
            ..
        })) => {
            requests.remove(&request_id);
            return None;
        }
        SwarmEvent::Behaviour(BehaviourEvent::Sync(request_response::Event::OutboundFailure {
            peer,
            error,
            request_id,
            ..
        })) => {
            tracing::debug!(name: "network.send.failed", %peer, %error, "message lost");
            let content = requests.remove(&request_id);
            Event::SendFailed {
                to: node_key(&peer)?,
                content,
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Work(event)) => {
            return handle_work(swarm, event, work);
        }
        _ => return None,
    };
    Some(event)
}

fn handle_work(
    swarm: &mut Swarm<Behaviour>,
    event: request_response::Event<work::Request, work::Answer>,
    work: &mut Work,
) -> Option<Event> {
    match event {
        request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
            ..
        } => {
            if work.answers.len() >= MAX_WORK_IN {
                let busy = work::Answer::Failed("the node is busy".into());
                let _ = swarm.behaviour_mut().work.send_response(channel, busy);
                return None;
            }
            let from = node_key(&peer)?;
            work.next += 1;
            let id = work.next;
            work.answers.insert(id, channel);
            Some(Event::Work {
                from,
                id,
                request: Box::new(request),
            })
        }
        request_response::Event::Message {
            message:
                request_response::Message::Response {
                    request_id,
                    response,
                },
            ..
        } => {
            let id = work.asked.remove(&request_id)?;
            Some(Event::Answered {
                id,
                answer: Ok(Box::new(response)),
            })
        }
        request_response::Event::OutboundFailure {
            request_id, error, ..
        } => {
            let id = work.asked.remove(&request_id)?;
            Some(Event::Answered {
                id,
                answer: Err(error.to_string()),
            })
        }
        request_response::Event::InboundFailure { .. }
        | request_response::Event::ResponseSent { .. } => {
            // The channel is gone: drop answers that can no longer be sent.
            work.answers.retain(|_, channel| channel.is_open());
            None
        }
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
}
