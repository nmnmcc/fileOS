// SPDX-License-Identifier: AGPL-3.0-only

//! A simulated network of rendezvous nodes, for tests of
//! [`fileos_id::rendezvous`]: stores, records, looks and their order.

use std::collections::BTreeMap;

use fileos_core::{Bytes, PublicKey, SecretKey};
use fileos_id::NodeCert;
use fileos_id::address::AddressRecord;
use fileos_id::rendezvous::{Limits, Look, Record, Request, Response, Source, Store, Target};

/// Rendezvous nodes by address, and nodes we are connected to by key.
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
}

impl Net {
    /// Adds a rendezvous node that keeps records for everyone.
    pub fn add(&mut self, target: Target, limits: Limits) {
        self.stores.insert(target, Some(Store::new(limits)));
    }

    /// Stops a node. A rendezvous node works from memory only, so what it
    /// kept is gone.
    pub fn down(&mut self, target: &Target) {
        self.stores.insert(target.clone(), None);
    }

    /// Starts a node again, with nothing in it.
    pub fn up(&mut self, target: &Target, limits: Limits) {
        self.stores.insert(target.clone(), Some(Store::new(limits)));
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
mod tests;
