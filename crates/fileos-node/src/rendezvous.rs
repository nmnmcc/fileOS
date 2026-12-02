// SPDX-License-Identifier: AGPL-3.0-only

//! Rendezvous on a node: it keeps records for others (as its policy says),
//! sends its own records to the rendezvous nodes of its identity, and looks
//! for the nodes of an identity.
//!
//! The records, the store, its limits and the steps of a look are in
//! [`fileos_id::rendezvous`] (sans-IO). This module sends and gets them.

use std::fmt::{self, Write as _};
use std::time::Duration;

use fileos_core::{Error, PublicKey};
use fileos_id::rendezvous::{self, Look, Request, Response, Target};
use fileos_space::Principal;

use super::{Changed, IDENTITY_AT, Inner, Node};

/// The rendezvous nodes of the project: the default rendezvous list of an
/// identity that has no list of its own.
///
/// It is empty: the project does not run a rendezvous node yet. When it
/// does, its address goes here:
/// `/dns/rendezvous.fileos.app/tcp/4001/p2p/<peer ID>`. The peer ID at the
/// end is needed, so that no other node can answer in its place. A test checks that every address
/// here has one. The node would run the normal `fileos`; nothing in the
/// kernel needs it, and one command takes it out of the list
/// (`fileos identity remove-rendezvous`).
pub const PROJECT_RENDEZVOUS: &[&str] = &[];

/// The file in the identity space with the rendezvous list: one multiaddr
/// on each line.
pub const RENDEZVOUS_FILE: &str = "/rendezvous";

/// A node sends its records again after this time, before they end.
const SEND_AGAIN: u64 = 60 * 60 * 1000;

/// How long a look waits for answers.
const LOOK_TIME: Duration = Duration::from_secs(15);

/// Whom a node keeps rendezvous records for: a policy, with a default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Help {
    /// The nodes of the identity of this node, and the nodes that it
    /// trusts: nodes and people that have a grant in a space here.
    #[default]
    Owner,
    /// Everyone, within the limits: for a node that is a rendezvous node
    /// for many people, such as the one of the project.
    Everyone,
    /// No one. The node still answers for the records of its own identity.
    Nobody,
}

impl std::str::FromStr for Help {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        match text {
            "owner" => Ok(Self::Owner),
            "everyone" => Ok(Self::Everyone),
            "off" | "nobody" => Ok(Self::Nobody),
            _ => Err(Error::invalid(format!(
                "not a rendezvous policy: {text:?} (owner, everyone or off)"
            ))),
        }
    }
}

/// What rendezvous does on this node.
#[derive(Clone, Copy, Debug, Default)]
pub struct RendezvousConfig {
    pub help: Help,
    pub limits: rendezvous::Limits,
}

/// A node of an identity that a look found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundNode {
    pub node: PublicKey,
    pub addrs: Vec<String>,
}

/// What a look found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub did: String,
    pub nodes: Vec<FoundNode>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = format!("did      {}\n", self.did);
        if self.nodes.is_empty() {
            out.push_str("         (no node found: ask for a link with hints)\n");
        }
        for n in &self.nodes {
            let _ = writeln!(out, "node     {}", n.node);
            for a in &n.addrs {
                let _ = writeln!(out, "         at {a}");
            }
        }
        f.write_str(&out)
    }
}

impl Inner {
    /// The rendezvous list of the identity of this node: from its identity
    /// space, or the default.
    pub(super) fn rendezvous_list(&self) -> Vec<String> {
        let Some(space) = self.identity_space() else {
            return Vec::new();
        };
        match self.read_name(space, RENDEZVOUS_FILE.trim_start_matches('/')) {
            Some(bytes) => String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect(),
            None => PROJECT_RENDEZVOUS
                .iter()
                .map(|a| (*a).to_string())
                .collect(),
        }
    }

    /// Says if the policy of this node keeps records from `peer`.
    fn helps(&self, peer: PublicKey) -> bool {
        match self.rendezvous_config.help {
            Help::Everyone => true,
            Help::Nobody => false,
            Help::Owner => {
                let theirs = self.node.peer_identity(peer);
                if theirs.is_some() && theirs == self.node.identity() {
                    return true;
                }
                self.node.spaces().any(|s| {
                    s.grants().iter().any(|g| {
                        g.given.to == Principal::Key(peer)
                            || theirs.is_some_and(|did| g.given.to == Principal::Identity(did))
                    })
                })
            }
        }
    }

    /// Answers a rendezvous request from a peer, which came from `addr`.
    pub(super) fn rendezvous_request(
        &mut self,
        from: PublicKey,
        addr: Option<&fileos_net::Address>,
        id: u64,
        request: Request,
    ) {
        let now = (self.clock)();
        let helped = self.helps(from);
        let response = self
            .rendezvous
            .answer(request, helped, source(addr, from), now);
        if let Some(net) = &self.net {
            let _ = net.send(fileos_net::Command::RendezvousAnswer {
                id,
                response: Box::new(response),
            });
        }
    }

    /// Takes an answer to a request this node sent.
    pub(super) fn rendezvous_response(&mut self, tag: u64, response: Option<Response>) {
        if let Some(look) = self.looks.get_mut(&tag) {
            look.answer(response);
        } else if let Some(Response::Refused(why)) = response {
            tracing::debug!(name: "node.rendezvous.refused", %why, "a rendezvous node did not keep a record");
        }
    }

    /// Sends a rendezvous request; the answer comes with `tag`.
    fn send_rendezvous(&mut self, to: &Target, tag: u64, request: Request) {
        let Some(net) = self.net.clone() else {
            self.rendezvous_response(tag, None);
            return;
        };
        let to = match to {
            Target::Node(key) => fileos_net::To::Node(*key),
            Target::Addr(addr) => {
                let Ok(addr) = addr.parse() else {
                    self.rendezvous_response(tag, None);
                    return;
                };
                fileos_net::To::Addr(addr)
            }
        };
        let command = fileos_net::Command::Rendezvous {
            to,
            tag,
            request: Box::new(request),
        };
        if net.send(command).is_err() {
            self.rendezvous_response(tag, None);
        }
    }

    fn next_tag(&mut self) -> u64 {
        self.rendezvous_tag += 1;
        self.rendezvous_tag
    }

    /// Sends the records of this node to the rendezvous nodes of its
    /// identity and to the other nodes of the identity that are connected,
    /// and keeps them in its own store: when its address record is new, at
    /// a new period, or every hour.
    pub(super) fn publish_rendezvous(&mut self, _changed: &Changed) {
        let now = (self.clock)();
        self.rendezvous.expire(now);
        let Some(address) = self.own_record.clone() else {
            return;
        };
        let periods = rendezvous::periods_to_publish(now);
        if self.rendezvous_sent.as_ref().is_some_and(|(seq, ps, at)| {
            *seq == address.seq && *ps == periods && now.saturating_sub(*at) < SEND_AGAIN
        }) {
            return;
        }
        let (Some(did), Some(space)) = (
            self.node.identity().map(fileos_id::did_of),
            self.identity_space(),
        ) else {
            return;
        };
        let me = self.key.public().to_string();
        let Some(cert) = self
            .files_in(space, fileos_id::NODES)
            .into_iter()
            .find(|(name, _)| *name == me)
            .map(|(_, bytes)| bytes)
        else {
            return;
        };
        // The line of the DID log goes into the record, so that readers can
        // check the certificate.
        let ops = self.did_ops(space, &did);
        let ops: Vec<fileos_core::Bytes> = fileos_id::line(&did, &ops)
            .unwrap_or_default()
            .iter()
            .filter_map(|step| ops.iter().find(|o| o.hash() == step.hash))
            .map(|o| fileos_core::Bytes(o.to_bytes()))
            .collect();
        let records = match rendezvous::records(&did, &self.key, &cert, &address, &ops, now) {
            Ok(records) => records,
            Err(e) => {
                tracing::warn!("could not make the rendezvous records of this node: {e}");
                return;
            }
        };
        self.rendezvous_sent = Some((address.seq, periods, now));
        let mut targets: Vec<Target> = self
            .rendezvous_list()
            .into_iter()
            .map(Target::Addr)
            .collect();
        let me = self.key.public();
        let did_hash = self.node.identity();
        let siblings: Vec<PublicKey> = self
            .node
            .peers()
            .copied()
            .filter(|p| *p != me && did_hash.is_some() && self.node.peer_identity(*p) == did_hash)
            .collect();
        targets.extend(siblings.into_iter().map(Target::Node));
        let own = source(None, self.key.public());
        for record in records {
            let _ = self.rendezvous.publish(record.clone(), own, now);
            for target in &targets {
                let tag = self.next_tag();
                self.send_rendezvous(target, tag, Request::Publish(record.clone()));
            }
        }
    }

    /// Starts a look for `did` with these hints. Gives its tag.
    fn start_look(&mut self, did: &str, hints: Vec<String>) -> u64 {
        let now = (self.clock)();
        let hints = hints.into_iter().map(Target::Addr).collect();
        let list = self
            .rendezvous_list()
            .into_iter()
            .map(Target::Addr)
            .collect();
        let peers = self.node.peers().copied().map(Target::Node).collect();
        let mut look = Look::new(did, hints, list, peers, now);
        // The log this node knows comes first, so a record cannot show an
        // old part of it to make an old certificate good.
        if let Ok(hash) = fileos_id::did_hash(did) {
            let mut known = Vec::new();
            if let Some(space) = self.identity_space()
                && self.node.identity() == Some(hash)
            {
                known = self.did_ops(space, did);
            }
            known.extend(
                self.node
                    .peer_ops(hash)
                    .iter()
                    .filter_map(|b| fileos_id::Op::from_bytes(&b.0).ok()),
            );
            look.know(known);
        }
        let id = self.next_tag();
        self.looks.insert(id, look);
        self.step_look(id);
        id
    }

    /// Sends the next requests of a look. Answers to them come back under
    /// the tag of the look.
    fn step_look(&mut self, id: u64) {
        let Some(look) = self.looks.get_mut(&id) else {
            return;
        };
        // Answers to the requests of one look all come back under its tag.
        let requests = look.requests();
        for (target, request) in requests {
            self.send_rendezvous(&target, id, request);
        }
    }
}

impl Node {
    /// Sets whom this node keeps rendezvous records for, and the limits of
    /// its store. What the store kept is dropped.
    pub fn set_rendezvous(&self, config: RendezvousConfig) {
        let mut inner = self.inner();
        inner.rendezvous = rendezvous::Store::new(config.limits);
        inner.rendezvous_config = config;
    }

    /// Finds the nodes of an identity: `text` is a DID, a link with hints,
    /// or a domain name. Asks the hints, then the rendezvous list of this
    /// node, then the nodes it is connected to, and connects to the nodes
    /// it finds. A found node shows that it is a node of the identity when
    /// it connects.
    ///
    /// # Errors
    ///
    /// When the text is none of these, or the domain points to no DID.
    pub fn identity_find(&self, text: &str) -> Result<Finding, Error> {
        let text = text.trim();
        let link: fileos_id::Link = if text.starts_with("did:") {
            text.parse()?
        } else {
            let lookup = crate::names::lookup(text)?;
            let did = lookup
                .did()
                .ok_or_else(|| Error::not_found(format!("{} points to no DID", lookup.domain)))?;
            fileos_id::Link {
                did: did.to_string(),
                hints: Vec::new(),
            }
        };
        fileos_id::did_hash(&link.did)?;
        let id = self.inner().start_look(&link.did, link.hints);
        let start = std::time::Instant::now();
        loop {
            let mut inner = self.inner();
            let done = inner.looks.get(&id).is_none_or(Look::done);
            if done || start.elapsed() > LOOK_TIME {
                let look = inner.looks.remove(&id);
                let found = look.map(|l| l.found()).unwrap_or_default();
                let nodes: Vec<FoundNode> = found
                    .into_iter()
                    .map(|f| FoundNode {
                        node: f.address.node,
                        addrs: f.address.addrs,
                    })
                    .collect();
                if let Some(net) = &inner.net {
                    for n in &nodes {
                        if inner.node.peers().any(|p| *p == n.node) {
                            continue;
                        }
                        for addr in &n.addrs {
                            if let Ok(addr) = addr.parse() {
                                let _ = net.send(fileos_net::Command::Dial(addr));
                            }
                        }
                    }
                }
                return Ok(Finding {
                    did: link.did,
                    nodes,
                });
            }
            inner.step_look(id);
            drop(inner);
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The rendezvous list of the identity of this node.
    pub fn rendezvous_list(&self) -> Vec<String> {
        self.inner().rendezvous_list()
    }

    /// Writes the rendezvous list of the identity. Only the node that holds
    /// the signing key can.
    fn set_rendezvous_list(&self, list: &[String]) -> Result<(), Error> {
        let mut inner = self.inner();
        let (_, signing, _) = inner.held_identity()?;
        let text: String = list.iter().map(|a| format!("{a}\n")).collect();
        let path = format!("{IDENTITY_AT}{RENDEZVOUS_FILE}");
        inner.put(Some(&signing), &path, text.as_bytes(), &self.shared.changed)?;
        inner.rendezvous_sent = None;
        drop(inner);
        self.pump();
        Ok(())
    }

    /// Adds a rendezvous node (a multiaddr) to the list of the identity.
    /// With `first`, it goes first, as for a node of the identity with a
    /// public address.
    ///
    /// # Errors
    ///
    /// When this node does not hold the signing key, the address is not a
    /// multiaddr, or it is in the list already.
    pub fn identity_add_rendezvous(&self, addr: &str, first: bool) -> Result<(), Error> {
        addr.parse::<fileos_net::Address>()?;
        let mut list = self.rendezvous_list();
        if list.iter().any(|a| a == addr) {
            return Err(Error::invalid(format!("{addr} is in the list already")));
        }
        if first {
            list.insert(0, addr.to_string());
        } else {
            list.push(addr.to_string());
        }
        self.set_rendezvous_list(&list)
    }

    /// Takes a rendezvous node out of the list of the identity, the one of
    /// the project too.
    ///
    /// # Errors
    ///
    /// When this node does not hold the signing key, or the address is not
    /// in the list.
    pub fn identity_remove_rendezvous(&self, addr: &str) -> Result<(), Error> {
        let mut list = self.rendezvous_list();
        let before = list.len();
        list.retain(|a| a != addr);
        if list.len() == before {
            return Err(Error::not_found(format!("{addr} is not in the list")));
        }
        self.set_rendezvous_list(&list)
    }

    /// How many records this node keeps as a rendezvous node.
    pub fn rendezvous_records(&self) -> usize {
        self.inner().rendezvous.len()
    }
}

/// Where a rendezvous request came from, for the limits of the store: the
/// IP address (for IPv6, its first 64 bits, which one machine often has
/// all of), or else the key of the node.
fn source(addr: Option<&fileos_net::Address>, from: PublicKey) -> rendezvous::Source {
    let mut out = [0u8; 16];
    match addr.and_then(fileos_net::Address::ip) {
        Some(std::net::IpAddr::V4(ip)) => out[..4].copy_from_slice(&ip.octets()),
        Some(std::net::IpAddr::V6(ip)) => out[..8].copy_from_slice(&ip.octets()[..8]),
        None => {
            out.copy_from_slice(&fileos_core::Hash::of(&from.0).0[..16]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_rendezvous_nodes_are_pinned() {
        for addr in PROJECT_RENDEZVOUS {
            assert!(
                addr.contains("/p2p/"),
                "{addr} has no peer ID: another node could answer in its place"
            );
            addr.parse::<fileos_net::Address>().unwrap();
        }
    }

    #[test]
    fn sources() {
        let key = fileos_core::SecretKey::from_seed(&[1; 32]).public();
        let v4: fileos_net::Address = "/ip4/192.0.2.1/tcp/1".parse().unwrap();
        let v6a: fileos_net::Address = "/ip6/2001:db8::1/tcp/1".parse().unwrap();
        let v6b: fileos_net::Address = "/ip6/2001:db8::2/tcp/1".parse().unwrap();
        assert_eq!(source(Some(&v6a), key), source(Some(&v6b), key));
        assert_ne!(source(Some(&v4), key), source(Some(&v6a), key));
        assert_ne!(source(None, key), source(Some(&v4), key));
    }

    #[test]
    fn policies() {
        assert_eq!("everyone".parse::<Help>().unwrap(), Help::Everyone);
        assert_eq!("off".parse::<Help>().unwrap(), Help::Nobody);
        "all".parse::<Help>().unwrap_err();
    }
}
