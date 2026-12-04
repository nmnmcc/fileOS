// SPDX-License-Identifier: AGPL-3.0-only

//! Runs the network and passes its events to the node in order.

use std::sync::Arc;
use std::time::Duration;

use fileos_core::{Error, PublicKey};
use fileos_dir::Msg;

use super::{Inner, Node};

/// The channel of sync messages ([`Msg`]), in CBOR.
const TREE: u16 = 1;
/// The channel of work requests from other nodes: an ID and a
/// [`fileos_dir::work::Request`], in CBOR. Only until event lists go.
pub(super) const WORK_ASK: u16 = 14;
/// The channel of answers to work requests: the ID of the request and a
/// [`fileos_dir::work::Answer`], in CBOR. Only until event lists go.
pub(super) const WORK_ANSWER: u16 = 15;

/// Where to listen, whom to dial, and whether to find local nodes.
#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    pub listen: Vec<String>,
    pub peers: Vec<String>,
    pub mdns: bool,
}

impl Node {
    /// Starts the network. Call it inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// When the network does not start.
    pub fn start_net(&self, config: NetConfig) -> Result<(), Error> {
        let mut inner = self.inner();
        if inner.net.is_some() {
            return Err(Error::invalid("the network is already started".into()));
        }
        let config = fileos_net::Config {
            listen: config.listen,
            peers: config.peers,
            mdns: config.mdns,
        };
        let (commands, mut events) = fileos_net::start(inner.key.seed(), config)?;
        inner.net = Some(commands);
        drop(inner);
        self.start_work();
        let shared = Arc::downgrade(&self.shared);
        tokio::spawn(async move {
            // Missing content is retried after three of these ticks.
            let mut retry = tokio::time::interval(Duration::from_secs(5));
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let event = tokio::select! {
                    event = events.recv() => {
                        let Some(event) = event else { break };
                        Some(event)
                    },
                    _ = retry.tick() => None,
                };
                let Some(shared) = shared.upgrade() else {
                    break;
                };
                let node = Node { shared };
                // One job at a time keeps events in order and provides
                // backpressure without holding up a Tokio worker.
                if let Err(error) = tokio::task::spawn_blocking(move || node.on_net(event)).await {
                    tracing::error!(name: "node.network.worker.failed", %error, "network work stopped");
                    break;
                }
            }
        });
        Ok(())
    }

    /// Connects to another node, at an address that ends with
    /// `/p2p/<node>`.
    ///
    /// # Errors
    ///
    /// When the network is not started, or the address does not name the
    /// node.
    pub fn dial(&self, addr: &str) -> Result<(), Error> {
        let addr: fileos_net::Address = addr.parse()?;
        let node = addr.node().ok_or_else(|| {
            Error::invalid(format!(
                "{addr} does not say which node is there: put /p2p/<node> at its end, as \
                 `fileos node status` on that node shows"
            ))
        })?;
        let inner = self.inner();
        let net = inner
            .net
            .as_ref()
            .ok_or_else(|| Error::unavailable("the network is not started".into()))?;
        net.send(fileos_net::Command::Connect {
            node,
            reach: Some(fileos_net::Reach::Legacy(addr)),
        })
    }

    fn on_net(&self, event: Option<fileos_net::Event>) {
        {
            let mut inner = self.inner();
            let step = match event {
                Some(fileos_net::Event::Candidates(list)) => {
                    inner.listening = list.iter().map(ToString::to_string).collect();
                    inner.publish_addresses(&self.shared.changed);
                    return;
                }
                Some(fileos_net::Event::Connected {
                    link,
                    node: Some(peer),
                    ..
                }) => {
                    inner.links.insert(peer, link);
                    inner.link_nodes.insert(link, peer);
                    inner.node.connected(peer)
                }
                Some(fileos_net::Event::Disconnected(link)) => {
                    let peer = inner.link_nodes.remove(&link);
                    if let Some(peer) = peer
                        && inner.links.get(&peer) == Some(&link)
                    {
                        inner.links.remove(&peer);
                        inner.node.disconnected(peer);
                    }
                    drop(inner);
                    self.link_lost(link);
                    return;
                }
                Some(fileos_net::Event::Data {
                    link,
                    channel,
                    bytes,
                }) => {
                    let Some(&from) = inner.link_nodes.get(&link) else {
                        return;
                    };
                    match channel {
                        TREE => match fileos_core::decode::<Msg>(&bytes) {
                            Ok(msg) => {
                                let Inner { node, store, .. } = &mut *inner;
                                node.receive(from, msg, store)
                            }
                            Err(error) => {
                                tracing::debug!(name: "node.sync.bad_message", %from, %error, "a message could not be read");
                                return;
                            }
                        },
                        WORK_ASK | WORK_ANSWER => {
                            drop(inner);
                            self.on_work_bytes(from, link, channel, &bytes);
                            return;
                        }
                        _ => return,
                    }
                }
                // Ends with no node key (browsers) come with WebRTC, and
                // sends on libp2p never wait.
                Some(
                    fileos_net::Event::Connected { node: None, .. }
                    | fileos_net::Event::Writable { .. },
                ) => return,
                Some(fileos_net::Event::SendFailed { link, channel }) => {
                    if channel == TREE {
                        if let Some(&peer) = inner.link_nodes.get(&link) {
                            inner.send_failed(peer, None);
                        }
                    } else if channel == WORK_ASK {
                        drop(inner);
                        self.link_lost(link);
                    }
                    return;
                }
                Some(fileos_net::Event::RendezvousRequest {
                    id,
                    from,
                    source,
                    request,
                }) => {
                    inner.rendezvous_request(from, source, id, *request);
                    return;
                }
                Some(fileos_net::Event::RendezvousResponse { tag, response }) => {
                    inner.rendezvous_response(tag, response.map(|r| *r));
                    return;
                }
                None => {
                    // Peers may have shown a new operation of the DID log
                    // that moves the identity to a new space.
                    if let Err(e) = inner.follow_identity_move(&self.shared.changed) {
                        tracing::debug!("could not follow the identity: {e}");
                    }
                    let now = (inner.clock)();
                    inner.node.set_time(now);
                    inner.publish_addresses(&self.shared.changed);
                    inner.publish_rendezvous(&self.shared.changed);
                    let Inner {
                        node,
                        store,
                        net_dirty,
                        ..
                    } = &mut *inner;
                    if std::mem::take(net_dirty) {
                        let mut step = node.announce();
                        step.out.extend(node.retry_contents(store).out);
                        step
                    } else {
                        node.retry_contents(store)
                    }
                }
            };
            if let Err(e) = inner.process(step, &self.shared.changed) {
                tracing::warn!(name: "node.sync.apply.failed", error = %e, "could not apply sync changes");
            }
        }
        self.pump();
    }
}

impl Inner {
    /// Sends a sync message to a node. Gives false when it could not go:
    /// with no link to the node, the network is asked to connect, and the
    /// node sends what is needed again once it is connected.
    pub(super) fn send_msg(&self, to: PublicKey, msg: &Msg) -> bool {
        let Some(net) = &self.net else {
            return false;
        };
        let Some(&link) = self.links.get(&to) else {
            let _ = net.send(fileos_net::Command::Connect {
                node: to,
                reach: None,
            });
            return false;
        };
        net.send(fileos_net::Command::Send {
            to: link,
            channel: TREE,
            bytes: fileos_core::encode(msg),
        })
        .is_ok()
    }
}
