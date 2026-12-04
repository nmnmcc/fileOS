// SPDX-License-Identifier: AGPL-3.0-only

//! A simulated network of rendezvous nodes, for tests of
//! [`fileos_id::rendezvous`]: stores, records, looks and their order, and
//! signaling on connections.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fileos_core::{Bytes, Hash, PublicKey, SecretKey};
use fileos_id::NodeCert;
use fileos_id::address::AddressRecord;
use fileos_id::rendezvous::{
    Dial, DialEvent, Limits, Look, Record, Request, Response, SignalLimits, Signaling, Source,
    Store, Target,
};

/// Rendezvous nodes by address, and nodes we are connected to by key.
///
/// Records go with [`send`](Self::send), as one request and its answer.
/// Signaling goes on connections: [`connect`](Self::connect) opens one to
/// a rendezvous node, [`request`](Self::request) sends on it, and what the
/// rendezvous node sends on a connection waits in its inbox
/// ([`take`](Self::take)).
#[derive(Debug, Default)]
pub struct Net {
    /// The time now, in milliseconds since 1970.
    pub time: u64,
    /// The stores of the nodes that are up. A node that is down has none.
    pub stores: BTreeMap<Target, Option<Store>>,
    /// Who was asked, in order.
    pub asked: Vec<Target>,
    /// Where the requests come from (an IP address), for the limits.
    pub source: Source,
    /// The nodes that do signaling: their key and limits.
    pub signal_config: BTreeMap<Target, (PublicKey, SignalLimits)>,
    /// The signaling tables of the nodes that are up.
    pub signaling: BTreeMap<Target, Signaling>,
    /// The nodes whose listen the policy says no to. Every other node is
    /// helped.
    pub not_helped: BTreeSet<PublicKey>,
    /// The open connections: the rendezvous node of each one.
    pub conns: BTreeMap<u64, Target>,
    /// What each connection got, in order, and not taken yet. A connection
    /// that closed keeps what it got.
    pub inbox: BTreeMap<u64, VecDeque<Response>>,
    next_conn: u64,
}

impl Net {
    /// Adds a rendezvous node that keeps records for everyone.
    pub fn add(&mut self, target: Target, limits: Limits) {
        self.stores.insert(target, Some(Store::new(limits)));
    }

    /// Adds signaling to the rendezvous node `target`, which has the key
    /// `key`.
    pub fn add_signaling(&mut self, target: &Target, key: PublicKey, limits: SignalLimits) {
        self.signal_config.insert(target.clone(), (key, limits));
        self.signaling
            .insert(target.clone(), Signaling::new(key, limits));
    }

    /// Stops a node. A rendezvous node works from memory only, so what it
    /// kept is gone, and so are its connections.
    pub fn down(&mut self, target: &Target) {
        self.stores.insert(target.clone(), None);
        self.signaling.remove(target);
        self.conns.retain(|_, t| t != target);
    }

    /// Starts a node again, with nothing in it.
    pub fn up(&mut self, target: &Target, limits: Limits) {
        self.stores.insert(target.clone(), Some(Store::new(limits)));
        if let Some((key, limits)) = self.signal_config.get(target) {
            self.signaling
                .insert(target.clone(), Signaling::new(*key, *limits));
        }
    }

    /// Opens a connection to the rendezvous node `to` from `source`. Its
    /// first message (a challenge, or a refusal) is in its inbox. `None`
    /// when the node is down or does no signaling; when it refuses, the
    /// connection is closed at once.
    pub fn connect(&mut self, to: &Target, source: Source) -> Option<u64> {
        let now = self.time;
        let table = self.signaling.get_mut(to)?;
        self.next_conn += 1;
        let conn = self.next_conn;
        let fill = Hash::of(&conn.to_be_bytes()).0;
        let first = table.connected(conn, source, fill, now);
        let open = matches!(first, Response::Challenge(_));
        self.inbox.entry(conn).or_default().push_back(first);
        if open {
            self.conns.insert(conn, to.clone());
        }
        Some(conn)
    }

    /// The newest challenge that `conn` got, if it is still in its inbox.
    pub fn challenge(&self, conn: u64) -> Option<[u8; 32]> {
        self.inbox.get(&conn)?.iter().rev().find_map(|r| match r {
            Response::Challenge(c) => Some(*c),
            _ => None,
        })
    }

    /// Takes what `conn` got.
    pub fn take(&mut self, conn: u64) -> Vec<Response> {
        self.inbox
            .get_mut(&conn)
            .map(|q| q.drain(..).collect())
            .unwrap_or_default()
    }

    fn deliver(&mut self, out: Vec<(u64, Response)>) {
        for (conn, response) in out {
            // A message for a connection that is not open is lost.
            if self.conns.contains_key(&conn) {
                self.inbox.entry(conn).or_default().push_back(response);
            }
        }
    }

    /// Sends a request on the connection `conn`: requests for records go to
    /// the store, and requests for signaling to the signaling table, as a
    /// host does. Does nothing when the connection is not open.
    pub fn request(&mut self, conn: u64, request: Request) {
        let now = self.time;
        let Some(target) = self.conns.get(&conn).cloned() else {
            return;
        };
        if request.is_signaling() {
            let helped = match &request {
                Request::Listen { node, .. } => !self.not_helped.contains(node),
                _ => true,
            };
            let Some(table) = self.signaling.get_mut(&target) else {
                return;
            };
            let out = table.request(conn, request, helped, now);
            self.deliver(out);
        } else {
            let source = self.source;
            let Some(Some(store)) = self.stores.get_mut(&target) else {
                return;
            };
            let answer = store.answer(request, true, source, now);
            self.deliver(vec![(conn, answer)]);
        }
    }

    /// Closes the connection `conn`.
    pub fn close(&mut self, conn: u64) {
        let Some(target) = self.conns.remove(&conn) else {
            return;
        };
        if let Some(table) = self.signaling.get_mut(&target) {
            let out = table.closed(conn);
            self.deliver(out);
        }
    }

    /// Lets the time go to `time`, and lets every signaling table drop what
    /// ended. The connections they drop are closed.
    pub fn tick(&mut self, time: u64) {
        self.time = time;
        let mut dropped = Vec::new();
        for table in self.signaling.values_mut() {
            dropped.extend(table.expire(time));
        }
        for conn in dropped {
            self.conns.remove(&conn);
        }
    }

    /// The node with the key `key` connects from `source` to the
    /// rendezvous node `to` and attaches. Gives the connection and the
    /// answer to the listen.
    ///
    /// # Panics
    ///
    /// When the rendezvous node does not give a challenge.
    pub fn attach(&mut self, to: &Target, key: &SecretKey, source: Source) -> (u64, Response) {
        let conn = self
            .connect(to, source)
            .expect("a rendezvous node that is up");
        let challenge = self.challenge(conn).expect("a challenge");
        self.take(conn);
        let me = self.signal_config[to].0;
        self.request(conn, Request::listen(key, me, &challenge));
        let answer = self.take(conn).pop().expect("an answer to the listen");
        (conn, answer)
    }

    /// Sends what `dial` has to send on `conn`, and gives it what `conn`
    /// got. Gives the events, and the payloads it threw away.
    pub fn dial(&mut self, conn: u64, dial: &mut Dial) -> (Vec<DialEvent>, usize) {
        for request in dial.requests() {
            self.request(conn, request);
        }
        let now = self.time;
        let mut events = Vec::new();
        let mut thrown = 0;
        for response in self.take(conn) {
            match dial.answer(response, now) {
                Ok(Some(event)) => events.push(event),
                Ok(None) => {}
                Err(_thrown_away) => thrown += 1,
            }
        }
        events.extend(dial.tick(now));
        (events, thrown)
    }

    /// Sends a request; `None` when the node is down or not there.
    pub fn send(&mut self, to: &Target, request: Request) -> Option<Response> {
        self.asked.push(to.clone());
        let now = self.time;
        let store = self.stores.get_mut(to)?.as_mut()?;
        Some(store.answer(request, true, self.source, now))
    }

    /// Sends the records of a node to rendezvous nodes. Gives the answers.
    pub fn publish(&mut self, to: &[Target], records: &[Record]) -> Vec<Option<Response>> {
        let mut out = Vec::new();
        for target in to {
            for record in records {
                out.push(self.send(target, Request::Publish(record.clone())));
            }
        }
        out
    }

    /// Runs a look to its end.
    pub fn look(&mut self, look: &mut Look) {
        loop {
            let requests = look.requests();
            if requests.is_empty() {
                break;
            }
            for (to, request) in requests {
                let answer = self.send(&to, request);
                look.answer(answer);
            }
        }
    }
}

/// One identity with its nodes, for tests.
#[derive(Debug)]
pub struct Person {
    pub did: String,
    pub signing: SecretKey,
    pub nodes: Vec<SecretKey>,
    /// The DID log: its first operation.
    pub ops: Vec<fileos_id::Op>,
}

impl Person {
    /// An identity with `n` nodes; keys come from `seed`.
    ///
    /// # Panics
    ///
    /// Never: the first operation is good.
    pub fn new(seed: u8, n: u8) -> Self {
        let rotation = SecretKey::from_seed(&[seed; 32]);
        let signing = SecretKey::from_seed(&[seed.wrapping_add(1); 32]);
        let state = fileos_id::State {
            rotation_keys: vec![fileos_id::did_key(rotation.public())],
            verification_methods: [(
                fileos_id::SIGNING_METHOD.to_string(),
                fileos_id::did_key(signing.public()),
            )]
            .into(),
            ..fileos_id::State::default()
        };
        let genesis = fileos_id::Op::genesis(state, &rotation).expect("a good first operation");
        let did = genesis.did();
        let nodes = (0..n)
            .map(|i| SecretKey::from_seed(&[seed.wrapping_add(10 + i); 32]))
            .collect();
        Self {
            did,
            signing,
            nodes,
            ops: vec![genesis],
        }
    }

    pub fn node(&self, i: usize) -> PublicKey {
        self.nodes[i].public()
    }

    /// The records that node `i` sends at the time `now`, with these
    /// addresses, good for a day.
    ///
    /// # Panics
    ///
    /// Never: the records are good.
    pub fn records(&self, i: usize, addrs: &[&str], now: u64) -> Vec<Record> {
        let key = &self.nodes[i];
        let cert = NodeCert::sign(&self.did, &self.signing, key.public());
        let address = AddressRecord::sign(
            key,
            addrs.iter().map(|a| (*a).to_string()).collect(),
            now,
            now + 24 * 60 * 60 * 1000,
        )
        .expect("a good address record");
        let ops: Vec<Bytes> = self.ops.iter().map(|o| Bytes(o.to_bytes())).collect();
        fileos_id::rendezvous::records(&self.did, key, &cert.to_bytes(), &address, &ops, now)
            .expect("good records")
    }
}

#[cfg(test)]
mod signal_tests;
#[cfg(test)]
mod tests;
