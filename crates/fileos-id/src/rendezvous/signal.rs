// SPDX-License-Identifier: AGPL-3.0-only

//! The signaling table of a rendezvous node: who is attached now, and which
//! signals wait for a reply. Memory only, sans-IO.

use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Bytes, PublicKey};

use super::{MAX_SIGNAL_BYTES, Refusal, Request, Response, SIGNAL_TIMEOUT, Source};

/// A minute, in milliseconds: the window of [`SignalLimits::per_minute`].
const MINUTE: u64 = 60_000;

/// The limits of signaling on a rendezvous node. A policy, with defaults
/// for a normal node; a node that does signaling for many people uses
/// bigger ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalLimits {
    /// The most signaling requests ([`Request::Listen`],
    /// [`Request::Signal`] and [`Request::Reply`]) one source may send in a
    /// minute, over all of its connections.
    pub per_minute: u32,
    /// The most bytes of the payload of one signal or reply. At most
    /// [`MAX_SIGNAL_BYTES`]: a bigger number has the effect of that one.
    pub bytes: usize,
    /// The most signals that wait for a reply from one attached node.
    pub pending_per_node: usize,
    /// The most signals that wait for a reply, in all.
    pub pending: usize,
    /// The most attached nodes.
    pub nodes: usize,
    /// The most connections.
    pub conns: usize,
    /// The most connections from one source.
    pub conns_per_source: usize,
    /// A connection that is not attached is dropped when it has sent
    /// nothing for this long, in milliseconds.
    pub idle: u64,
}

impl Default for SignalLimits {
    fn default() -> Self {
        Self {
            per_minute: 120,
            bytes: MAX_SIGNAL_BYTES,
            pending_per_node: 64,
            pending: 10_000,
            nodes: 10_000,
            conns: 20_000,
            conns_per_source: 256,
            idle: 5 * MINUTE,
        }
    }
}

/// How many things each table of a [`Signaling`] has now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Connections.
    pub conns: usize,
    /// Attached nodes.
    pub nodes: usize,
    /// Signals that wait for a reply.
    pub pending: usize,
    /// Sources whose requests of the last minute are counted.
    pub sources: usize,
}

/// One connection that the host told of.
#[derive(Debug)]
struct Conn {
    source: Source,
    /// The newest challenge sent on it.
    challenge: [u8; 32],
    /// The node attached on it.
    node: Option<PublicKey>,
    /// When it last sent a request.
    last: u64,
}

/// The signaling table of a rendezvous node, in memory only.
///
/// The host gives each connection a number, says when it opens
/// ([`connected`](Self::connected)) and closes ([`closed`](Self::closed)),
/// gives it every signaling request ([`request`](Self::request)), and sends
/// each message the table gives to the connection with its number. Records
/// ([`Request::Publish`] and [`Request::Find`]) go to the
/// [`Store`](super::Store), on the same connections:
/// [`Request::is_signaling`] says which is which.
///
/// Every table has a cap and a time:
///
/// | Table               | Cap                                                         | Time                                                    |
/// | ------------------- | ----------------------------------------------------------- | ------------------------------------------------------- |
/// | Connections         | [`conns`](SignalLimits::conns), [`conns_per_source`](SignalLimits::conns_per_source) | Until closed; [`idle`](SignalLimits::idle) when not attached |
/// | Attached nodes      | [`nodes`](SignalLimits::nodes)                              | While their connection is open                          |
/// | Signals that wait   | [`pending_per_node`](SignalLimits::pending_per_node), [`pending`](SignalLimits::pending) | [`SIGNAL_TIMEOUT`] after the last signal                |
/// | Requests per source | `conns`, and at least 1024                                  | A minute                                                |
#[derive(Debug)]
pub struct Signaling {
    me: PublicKey,
    limits: SignalLimits,
    conns: BTreeMap<u64, Conn>,
    /// How many connections each source has.
    per_source: BTreeMap<Source, usize>,
    /// The connection of each attached node.
    nodes: BTreeMap<PublicKey, u64>,
    /// Signals that wait for a reply: (the node they went to, the
    /// connection they came on, their nonce), and when the last came.
    pending: BTreeMap<(PublicKey, u64, u64), u64>,
    /// For each source: the start of its minute, and how many requests it
    /// sent in it.
    writes: BTreeMap<Source, (u64, u32)>,
}

impl Signaling {
    /// The table of the rendezvous node with the key `me`.
    pub fn new(me: PublicKey, limits: SignalLimits) -> Self {
        Self {
            me,
            limits,
            conns: BTreeMap::new(),
            per_source: BTreeMap::new(),
            nodes: BTreeMap::new(),
            pending: BTreeMap::new(),
            writes: BTreeMap::new(),
        }
    }

    /// The key of this rendezvous node.
    pub fn me(&self) -> PublicKey {
        self.me
    }

    pub fn limits(&self) -> SignalLimits {
        self.limits
    }

    pub fn counts(&self) -> Counts {
        Counts {
            conns: self.conns.len(),
            nodes: self.nodes.len(),
            pending: self.pending.len(),
            sources: self.writes.len(),
        }
    }

    /// The connection where `node` is attached now.
    pub fn attached(&self, node: &PublicKey) -> Option<u64> {
        self.nodes.get(node).copied()
    }

    /// The connection `conn` from `source` is open, at the time `now`.
    /// `fill` is 32 new random bytes from the host. Gives the message to
    /// send on it first: [`Response::Challenge`], or [`Refusal::Full`] when
    /// the table has no room, and then the host closes it.
    ///
    /// For a connection the table knows, this makes a new challenge and
    /// changes nothing else.
    pub fn connected(&mut self, conn: u64, source: Source, fill: [u8; 32], now: u64) -> Response {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.challenge = fill;
            c.last = now;
            return Response::Challenge(fill);
        }
        if self.conns.len() >= self.limits.conns
            || self.per_source.get(&source).copied().unwrap_or(0) >= self.limits.conns_per_source
        {
            return Response::Refused(Refusal::Full);
        }
        self.conns.insert(
            conn,
            Conn {
                source,
                challenge: fill,
                node: None,
                last: now,
            },
        );
        *self.per_source.entry(source).or_default() += 1;
        Response::Challenge(fill)
    }

    /// The connection `conn` has closed. Gives the messages to send: when a
    /// node was attached on it, [`Response::Gone`] to every connection
    /// with a signal that waits for its reply.
    pub fn closed(&mut self, conn: u64) -> Vec<(u64, Response)> {
        let Some(c) = self.conns.remove(&conn) else {
            return Vec::new();
        };
        self.forget_source(c.source);
        self.pending.retain(|&(_, from, _), _| from != conn);
        match c.node {
            Some(node) => {
                self.nodes.remove(&node);
                self.waiters_gone(node)
            }
            None => Vec::new(),
        }
    }

    fn forget_source(&mut self, source: Source) {
        if let Some(n) = self.per_source.get_mut(&source) {
            *n -= 1;
            if *n == 0 {
                self.per_source.remove(&source);
            }
        }
    }

    /// Drops the signals that wait for `node`, and gives [`Response::Gone`]
    /// to each connection that sent one.
    fn waiters_gone(&mut self, node: PublicKey) -> Vec<(u64, Response)> {
        let keys: Vec<_> = self
            .pending
            .range((node, 0, 0)..=(node, u64::MAX, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        let mut waiters = BTreeSet::new();
        for key in keys {
            self.pending.remove(&key);
            waiters.insert(key.1);
        }
        waiters.into_iter().map(|w| (w, Response::Gone)).collect()
    }

    /// Drops what has ended at the time `now`: signals that waited for more
    /// than [`SIGNAL_TIMEOUT`], counts of requests older than a minute, and
    /// connections that are not attached and sent nothing for
    /// [`idle`](SignalLimits::idle). Gives the numbers of the connections it
    /// dropped: the host closes them.
    pub fn expire(&mut self, now: u64) -> Vec<u64> {
        self.pending
            .retain(|_, at| now.saturating_sub(*at) < SIGNAL_TIMEOUT);
        self.writes
            .retain(|_, (start, _)| now.saturating_sub(*start) < MINUTE);
        let idle: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.node.is_none() && now.saturating_sub(c.last) >= self.limits.idle)
            .map(|(n, _)| *n)
            .collect();
        for conn in &idle {
            // Not attached, so no one waits on it.
            self.closed(*conn);
        }
        idle
    }

    /// Counts one more request of `source` in its minute.
    fn count(&mut self, source: Source, now: u64) -> Result<(), Refusal> {
        let max = self.limits.conns.max(1024);
        if !self.writes.contains_key(&source) && self.writes.len() >= max {
            self.writes
                .retain(|_, (start, _)| now.saturating_sub(*start) < MINUTE);
            if self.writes.len() >= max {
                return Err(Refusal::TooOften);
            }
        }
        let writes = self.writes.entry(source).or_insert((now, 0));
        if now.saturating_sub(writes.0) >= MINUTE {
            *writes = (now, 0);
        }
        writes.1 = writes.1.saturating_add(1);
        if writes.1 > self.limits.per_minute {
            return Err(Refusal::TooOften);
        }
        Ok(())
    }

    /// Answers a signaling request that came on the connection `conn`, at
    /// the time `now`. `helped` says if the policy of this node does
    /// signaling for the node of a [`Request::Listen`]; it does not count
    /// for other requests. Gives the messages to send, each with the
    /// connection to send it on.
    ///
    /// - [`Request::Listen`] attaches the node on `conn` when it is signed
    ///   by the node over the newest challenge of `conn` and the key of this
    ///   rendezvous node. The answer is [`Response::Ok`]. When the node was
    ///   attached on another connection, that one gets [`Response::Gone`]
    ///   and is no longer attached, and the signals that wait for the node
    ///   are dropped, with [`Response::Gone`] to who sent them. A connection
    ///   attaches one node.
    /// - [`Request::Signal`] goes to the connection where `to` is attached,
    ///   as [`Response::Signal`] with `from: conn`, and waits there for a
    ///   reply. When `to` is not attached, the answer is [`Response::Gone`].
    ///   Nothing comes back when it went.
    /// - [`Request::Reply`] from an attached node goes to the connection
    ///   `to` as [`Response::Signal`], only when `to` sent a signal with
    ///   that nonce to the node in the last [`SIGNAL_TIMEOUT`]; else the
    ///   answer is [`Response::Gone`]. A node may send more than one reply
    ///   to one signal (an answer, then candidates).
    ///
    /// Refusals: [`Refusal::Full`] for a connection the table does not
    /// know, or when a table is full; [`Refusal::TooOften`] over the
    /// requests a source may send in a minute; [`Refusal::TooBig`] for a
    /// payload over [`bytes`](SignalLimits::bytes); [`Refusal::Bad`] for a
    /// listen that does not check, a reply from a connection with no node
    /// attached, and a request for records, which goes to the
    /// [`Store`](super::Store); [`Refusal::NotHelped`] for a listen the
    /// policy says no to; [`Refusal::TooMany`] when the node has as many
    /// signals that wait as it may have.
    pub fn request(
        &mut self,
        conn: u64,
        request: Request,
        helped: bool,
        now: u64,
    ) -> Vec<(u64, Response)> {
        match self.answer(conn, request, helped, now) {
            Ok(out) => out,
            Err(refusal) => vec![(conn, Response::Refused(refusal))],
        }
    }

    fn answer(
        &mut self,
        conn: u64,
        request: Request,
        helped: bool,
        now: u64,
    ) -> Result<Vec<(u64, Response)>, Refusal> {
        let c = self.conns.get_mut(&conn).ok_or(Refusal::Full)?;
        c.last = now;
        let source = c.source;
        let challenge = c.challenge;
        let attached = c.node;
        if !request.is_signaling() {
            return Err(Refusal::Bad);
        }
        self.count(source, now)?;
        match request {
            Request::Listen { .. } => {
                let node = request.listener(self.me, &challenge).ok_or(Refusal::Bad)?;
                self.listen(conn, node, attached, helped, now)
            }
            Request::Signal { to, nonce, payload } => {
                self.check_size(&payload)?;
                self.signal(conn, to, nonce, payload, now)
            }
            Request::Reply { to, nonce, payload } => {
                self.check_size(&payload)?;
                let node = attached.ok_or(Refusal::Bad)?;
                let waits = self
                    .pending
                    .get(&(node, to, nonce))
                    .is_some_and(|at| now.saturating_sub(*at) < SIGNAL_TIMEOUT);
                Ok(if waits {
                    vec![(
                        to,
                        Response::Signal {
                            from: conn,
                            nonce,
                            payload,
                        },
                    )]
                } else {
                    vec![(conn, Response::Gone)]
                })
            }
            Request::Publish(_) | Request::Find(_) => Err(Refusal::Bad),
        }
    }

    fn check_size(&self, payload: &Bytes) -> Result<(), Refusal> {
        if payload.0.len() > self.limits.bytes.min(MAX_SIGNAL_BYTES) {
            return Err(Refusal::TooBig);
        }
        Ok(())
    }

    fn listen(
        &mut self,
        conn: u64,
        node: PublicKey,
        attached: Option<PublicKey>,
        helped: bool,
        now: u64,
    ) -> Result<Vec<(u64, Response)>, Refusal> {
        if !helped {
            return Err(Refusal::NotHelped);
        }
        match attached {
            Some(n) if n == node => return Ok(vec![(conn, Response::Ok)]),
            Some(_) => return Err(Refusal::Bad),
            None => {}
        }
        let mut out = Vec::new();
        if let Some(old) = self.nodes.get(&node).copied() {
            if let Some(c) = self.conns.get_mut(&old) {
                c.node = None;
                // It is not attached now, so it may become idle: its time
                // starts now.
                c.last = now;
            }
            out.push((old, Response::Gone));
            out.extend(self.waiters_gone(node));
        } else if self.nodes.len() >= self.limits.nodes {
            return Err(Refusal::Full);
        }
        self.nodes.insert(node, conn);
        if let Some(c) = self.conns.get_mut(&conn) {
            c.node = Some(node);
        }
        out.push((conn, Response::Ok));
        Ok(out)
    }

    fn signal(
        &mut self,
        conn: u64,
        to: PublicKey,
        nonce: u64,
        payload: Bytes,
        now: u64,
    ) -> Result<Vec<(u64, Response)>, Refusal> {
        let Some(at) = self.nodes.get(&to).copied() else {
            return Ok(vec![(conn, Response::Gone)]);
        };
        let key = (to, conn, nonce);
        if !self.pending.contains_key(&key) {
            let for_node = |pending: &BTreeMap<(PublicKey, u64, u64), u64>| {
                pending.range((to, 0, 0)..=(to, u64::MAX, u64::MAX)).count()
            };
            if for_node(&self.pending) >= self.limits.pending_per_node {
                self.pending
                    .retain(|_, at| now.saturating_sub(*at) < SIGNAL_TIMEOUT);
                if for_node(&self.pending) >= self.limits.pending_per_node {
                    return Err(Refusal::TooMany);
                }
            }
            if self.pending.len() >= self.limits.pending {
                self.pending
                    .retain(|_, at| now.saturating_sub(*at) < SIGNAL_TIMEOUT);
                if self.pending.len() >= self.limits.pending {
                    return Err(Refusal::Full);
                }
            }
        }
        self.pending.insert(key, now);
        Ok(vec![(
            at,
            Response::Signal {
                from: conn,
                nonce,
                payload,
            },
        )])
    }
}
