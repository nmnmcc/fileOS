// SPDX-License-Identifier: AGPL-3.0-only

//! Rendezvous: how anyone who knows a DID finds the nodes of that identity,
//! with no center and no DHT.
//!
//! A rendezvous node keeps small records under names, and gives them to
//! people who ask for a name. It keeps only pointers, looks up only by an
//! exact name, works from memory only, and has limits.
//!
//! Records are not kept under the DID. For each period of 24 hours `p`,
//! the nodes of an identity make
//!
//! ```text
//! name = BLAKE3 derive_key("fileos rendezvous name v1", DID || p)
//! key  = BLAKE3 derive_key("fileos rendezvous key v1",  DID || p)
//! ```
//!
//! The record is kept under `name`, and is encrypted with `key`
//! (XChaCha20-Poly1305). Inside it are the node certificate, the address
//! record of the node, and the line of the DID log, so that a reader can
//! check the certificate with the signing key of the identity before it
//! uses the record. Anyone who knows the DID can make `name` and `key`;
//! the rendezvous node cannot, so it does not learn the identity, and no one
//! can make a list of identities from what it keeps.
//!
//! Each node `N` has its own place under a name: the record is signed by
//! `N`, so only `N` can change its place.
//!
//! Anyone who knows the DID can also put records under its name, with its
//! own node key. A rendezvous node cannot tell them from good ones, because
//! it does not know the DID. So it only has limits (by the IP address the
//! records come from, and by name, where the oldest goes first), and the
//! reader throws away every record whose certificate does not check.
//!
//! Everything here is sans-IO: the records, the checks, the store with its
//! limits, and the steps of a look. The host sends and gets the messages of
//! the protocol `/fileos/rendezvous/1`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fileos_core::{Bytes, Error, Hash, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

use crate::NodeCert;
use crate::address::AddressRecord;

/// The libp2p protocol of rendezvous.
pub const PROTOCOL: &str = "/fileos/rendezvous/1";

/// The length of a period, in milliseconds: 24 hours.
pub const PERIOD: u64 = 24 * 60 * 60 * 1000;

/// In this last part of a period, nodes also send their records for the
/// next period: 2 hours.
pub const EARLY: u64 = 2 * 60 * 60 * 1000;

/// The most bytes of one record. It has room for a DID log of about 25
/// operations.
pub const MAX_RECORD_BYTES: usize = 16 * 1024;

/// How far after the time now a record may end: a period, the early part
/// before it and after it, and an hour for clocks that are not the same.
pub const MAX_AHEAD: u64 = PERIOD + 2 * EARLY + 60 * 60 * 1000;

/// The most DID operations a look keeps from the records it gets.
const MAX_LOOK_OPS: usize = 1024;

/// The period of the time `now` (milliseconds since 1970).
pub fn period(now: u64) -> u64 {
    now / PERIOD
}

/// The periods to send records for at the time `now`: this one, and in its
/// last two hours the next one too.
pub fn periods_to_publish(now: u64) -> Vec<u64> {
    let p = period(now);
    if now % PERIOD >= PERIOD - EARLY {
        vec![p, p + 1]
    } else {
        vec![p]
    }
}

/// The periods to look in at the time `now`: this one, and in its first
/// two hours the one before it too, in case clocks are not the same.
pub fn periods_to_look(now: u64) -> Vec<u64> {
    let p = period(now);
    if p > 0 && now % PERIOD < EARLY {
        vec![p, p - 1]
    } else {
        vec![p]
    }
}

fn derive(context: &str, did: &str, p: u64) -> [u8; 32] {
    let mut input = did.as_bytes().to_vec();
    input.extend_from_slice(&p.to_be_bytes());
    blake3::derive_key(context, &input)
}

/// The name of the records of `did` in the period `p`.
pub fn name(did: &str, p: u64) -> Hash {
    Hash(derive("fileos rendezvous name v1", did, p))
}

/// The key of the records of `did` in the period `p`.
fn key(did: &str, p: u64) -> [u8; 32] {
    derive("fileos rendezvous key v1", did, p)
}

/// A record on a rendezvous node: where one node of an identity is, for one
/// period, encrypted, and signed by that node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub name: Hash,
    pub node: PublicKey,
    /// A bigger number takes the place of a smaller one.
    pub seq: u64,
    /// The record is good until this time, in milliseconds since 1970.
    pub expires: u64,
    /// The node certificate, the address record and the DID log,
    /// encrypted.
    pub sealed: Bytes,
    pub sig: Signature,
}

fn signed(name: Hash, node: PublicKey, seq: u64, expires: u64, sealed: &[u8]) -> Vec<u8> {
    encode(&(
        "fileOS rendezvous record v1",
        name,
        node,
        seq,
        expires,
        Hash::of(sealed),
    ))
}

fn aad(name: Hash, node: PublicKey, seq: u64, expires: u64) -> Vec<u8> {
    encode(&("fileOS rendezvous record v1", name, node, seq, expires))
}

/// What is inside a record: the bytes of a node certificate, of an address
/// record, and of the operations of the line of the DID log.
type Inside = (Bytes, Bytes, Vec<Bytes>);

/// What a record holds, once opened. The certificate is not checked yet:
/// [`Look`] checks it with the DID log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub cert: NodeCert,
    pub address: AddressRecord,
    pub ops: Vec<crate::Op>,
}

impl Record {
    /// The record of the node `node_key` of `did` for the period `p`, with
    /// its certificate (bytes of a [`NodeCert`]), its address record, and
    /// the operations of the line of the DID log (`ops`, as bytes). It ends
    /// when the address record ends, or when no one looks in the period any
    /// more.
    ///
    /// # Errors
    ///
    /// When the address record is not of this node, or the record is too
    /// big.
    pub fn seal(
        did: &str,
        p: u64,
        node_key: &SecretKey,
        cert: &[u8],
        address: &AddressRecord,
        ops: &[Bytes],
    ) -> Result<Self, Error> {
        let node = node_key.public();
        if address.node != node {
            return Err(Error::invalid(
                "the address record is of another node".into(),
            ));
        }
        let name = name(did, p);
        let seq = address.seq;
        let expires = address.expires.min((p + 1) * PERIOD + EARLY);
        let plain = encode(&(
            Bytes(cert.to_vec()),
            Bytes(address.to_bytes()),
            ops.to_vec(),
        ));
        let key = key(did, p);
        // The nonce comes from the key and what is sealed, so the same
        // record is sealed the same way, and two records never share one.
        let mut nonce = [0u8; 24];
        let mut input = aad(name, node, seq, expires);
        input.extend_from_slice(&plain);
        nonce.copy_from_slice(&blake3::keyed_hash(&key, &input).as_bytes()[..24]);
        let sealed = XChaCha20Poly1305::new(&key.into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &aad(name, node, seq, expires),
                },
            )
            .map_err(|e| Error::internal(format!("could not encrypt a record: {e}")))?;
        let mut sealed_with_nonce = nonce.to_vec();
        sealed_with_nonce.extend_from_slice(&sealed);
        let sig = node_key.sign(&signed(name, node, seq, expires, &sealed_with_nonce));
        let record = Self {
            name,
            node,
            seq,
            expires,
            sealed: Bytes(sealed_with_nonce),
            sig,
        };
        if record.to_bytes().len() > MAX_RECORD_BYTES {
            return Err(Error::invalid(format!(
                "a rendezvous record has at most {MAX_RECORD_BYTES} bytes"
            )));
        }
        Ok(record)
    }

    /// Checks what a rendezvous node can check: the signature of the node,
    /// the size, and that the record is good at the time `now`.
    ///
    /// # Errors
    ///
    /// When the record is not good.
    pub fn check(&self, now: u64) -> Result<(), Refusal> {
        if self.to_bytes().len() > MAX_RECORD_BYTES {
            return Err(Refusal::TooBig);
        }
        if !self.node.verify(
            &signed(self.name, self.node, self.seq, self.expires, &self.sealed.0),
            &self.sig,
        ) {
            return Err(Refusal::Bad);
        }
        if self.expires <= now || self.expires > now.saturating_add(MAX_AHEAD) {
            return Err(Refusal::Ended);
        }
        Ok(())
    }

    /// Opens the record with the DID, for the period `p`: gives the
    /// certificate of the node, its address record and the DID log in it.
    /// The certificate is for `did` and the node, but its signature is not
    /// checked here: [`Look`] checks it with all of the log it knows.
    ///
    /// # Errors
    ///
    /// When the record is not for `did` in `p`, or it does not check.
    pub fn open(&self, did: &str, p: u64, now: u64) -> Result<Opened, Error> {
        let bad =
            |why: &str| Error::invalid(format!("a rendezvous record that does not check: {why}"));
        if self.name != name(did, p) {
            return Err(bad("another name"));
        }
        self.check(now).map_err(|r| bad(&r.to_string()))?;
        let (nonce, sealed) = self
            .sealed
            .0
            .split_at_checked(24)
            .ok_or_else(|| bad("too short"))?;
        let nonce: [u8; 24] = nonce.try_into().map_err(|_short| bad("too short"))?;
        let plain = XChaCha20Poly1305::new(&key(did, p).into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad(self.name, self.node, self.seq, self.expires),
                },
            )
            .map_err(|_wrong_key| bad("it does not open"))?;
        let (cert, address, ops): Inside = decode(&plain)?;
        let ops = ops
            .iter()
            .map(|o| crate::Op::from_bytes(&o.0))
            .collect::<Result<_, _>>()?;
        let cert = NodeCert::from_bytes(&cert.0)?;
        let address = AddressRecord::from_bytes(&address.0)?;
        address.check(now)?;
        if cert.did != did || cert.node != self.node || address.node != self.node {
            return Err(bad("it is for another node"));
        }
        if address.seq != self.seq {
            return Err(bad("another number"));
        }
        Ok(Opened { cert, address, ops })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }
}

/// The records that a node sends at the time `now`: one for each period of
/// [`periods_to_publish`].
///
/// # Errors
///
/// When a record cannot be made (see [`Record::seal`]).
pub fn records(
    did: &str,
    node_key: &SecretKey,
    cert: &[u8],
    address: &AddressRecord,
    ops: &[Bytes],
    now: u64,
) -> Result<Vec<Record>, Error> {
    periods_to_publish(now)
        .into_iter()
        .map(|p| Record::seal(did, p, node_key, cert, address, ops))
        .collect()
}

/// Why a rendezvous node did not keep a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// The signature does not check.
    Bad,
    /// It has ended, or is good for too long.
    Ended,
    TooBig,
    /// The source (an IP address) wrote too often.
    TooOften,
    /// The source (an IP address) has as many records here as it may have.
    TooMany,
    /// The store has as many records as it may have.
    Full,
    /// This rendezvous node does not keep records for this node (its
    /// policy).
    NotHelped,
    /// A record with the same or a bigger number is there.
    Old,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::Bad => "the signature does not check",
            Refusal::Ended => "the record has ended, or is good for too long",
            Refusal::TooBig => "the record is too big",
            Refusal::TooOften => "too many records from this address: wait a minute",
            Refusal::TooMany => "this address has as many records here as it may have",
            Refusal::Full => "this rendezvous node is full",
            Refusal::NotHelped => "this rendezvous node does not keep records for this node",
            Refusal::Old => "a newer record is there",
        })
    }
}

/// A request of the protocol `/fileos/rendezvous/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Keep this record.
    Publish(Record),
    /// Give me the records under this name.
    Find(Hash),
}

/// An answer of the protocol `/fileos/rendezvous/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Ok,
    Refused(Refusal),
    Found(Vec<Record>),
}

/// Where records come from, for the limits: an IP address (for IPv6, the
/// first 64 bits), or something else that the host picks.
pub type Source = [u8; 16];

/// The limits of a rendezvous store. A policy, with defaults for a normal
/// node; a node that is a rendezvous node for many people uses bigger ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most records in the store.
    pub records: usize,
    /// The most places (nodes) under one name. When a name is full, the
    /// oldest record under it goes.
    pub per_name: usize,
    /// The most records one source may send in a minute.
    pub per_minute: u32,
    /// The most records of one source in the store.
    pub per_source: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            records: 10_000,
            per_name: 16,
            per_minute: 10,
            per_source: 64,
        }
    }
}

/// A record in the store, with where and when it came.
#[derive(Debug)]
struct Kept {
    record: Record,
    source: Source,
    at: u64,
}

/// The records a rendezvous node keeps, in memory only.
#[derive(Debug, Default)]
pub struct Store {
    limits: Limits,
    names: BTreeMap<Hash, Vec<Kept>>,
    count: usize,
    /// How many records each source has in the store.
    sources: BTreeMap<Source, usize>,
    /// For each source that wrote: the start of its minute, and how many it
    /// wrote in it. At most as many sources as the store has records, or 1024.
    writes: BTreeMap<Source, (u64, u32)>,
}

impl Store {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Counts the records again, after some went.
    fn recount(&mut self) {
        self.count = 0;
        self.sources.clear();
        for kept in self.names.values().flatten() {
            self.count += 1;
            *self.sources.entry(kept.source).or_default() += 1;
        }
    }

    /// Counts one more write of `source` in its minute.
    fn count_write(&mut self, source: Source, now: u64) -> Result<(), Refusal> {
        let max = self.limits.records.max(1024);
        if !self.writes.contains_key(&source) && self.writes.len() >= max {
            self.writes
                .retain(|_, (start, _)| now.saturating_sub(*start) < 60_000);
            if self.writes.len() >= max {
                return Err(Refusal::TooOften);
            }
        }
        let writes = self.writes.entry(source).or_insert((now, 0));
        if now.saturating_sub(writes.0) >= 60_000 {
            *writes = (now, 0);
        }
        writes.1 += 1;
        if writes.1 > self.limits.per_minute {
            return Err(Refusal::TooOften);
        }
        Ok(())
    }

    /// Takes a record from `source`, at the time `now`.
    ///
    /// # Errors
    ///
    /// When the record is not good, or a limit says no.
    pub fn publish(&mut self, record: Record, source: Source, now: u64) -> Result<(), Refusal> {
        record.check(now)?;
        self.count_write(source, now)?;
        let kept = Kept {
            record,
            source,
            at: now,
        };
        let places = self.names.entry(kept.record.name).or_default();
        if let Some(old) = places
            .iter_mut()
            .find(|k| k.record.node == kept.record.node)
        {
            if old.record.seq >= kept.record.seq {
                return if old.record == kept.record {
                    Ok(())
                } else {
                    Err(Refusal::Old)
                };
            }
            *old = kept;
            self.recount();
            return Ok(());
        }
        if self.sources.get(&source).copied().unwrap_or(0) >= self.limits.per_source {
            self.expire(now);
            if self.sources.get(&source).copied().unwrap_or(0) >= self.limits.per_source {
                return Err(Refusal::TooMany);
            }
        }
        if self.count >= self.limits.records {
            self.expire(now);
            if self.count >= self.limits.records {
                return Err(Refusal::Full);
            }
        }
        let places = self.names.entry(kept.record.name).or_default();
        places.retain(|k| k.record.expires > now);
        // A full name drops its oldest record: someone who fills a name
        // cannot keep the nodes of the identity out of it, because they
        // send their records again every hour.
        while places.len() >= self.limits.per_name.max(1) {
            let oldest = places
                .iter()
                .enumerate()
                .min_by_key(|(_, k)| k.at)
                .map_or(0, |(i, _)| i);
            places.remove(oldest);
        }
        places.push(kept);
        self.recount();
        Ok(())
    }

    /// The records under `name` that have not ended.
    pub fn find(&self, name: Hash, now: u64) -> Vec<Record> {
        self.names
            .get(&name)
            .map(|places| {
                places
                    .iter()
                    .filter(|k| k.record.expires > now)
                    .map(|k| k.record.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drops the records that have ended.
    pub fn expire(&mut self, now: u64) {
        self.names.retain(|_, places| {
            places.retain(|k| k.record.expires > now);
            !places.is_empty()
        });
        self.recount();
        self.writes
            .retain(|_, (start, _)| now.saturating_sub(*start) < 60_000);
    }

    /// Answers a request from `source`. `helped` says if the policy of this
    /// node keeps records for the node that asks.
    pub fn answer(&mut self, request: Request, helped: bool, source: Source, now: u64) -> Response {
        match request {
            Request::Find(name) => Response::Found(self.find(name, now)),
            Request::Publish(_) if !helped => Response::Refused(Refusal::NotHelped),
            Request::Publish(record) => match self.publish(record, source, now) {
                Ok(()) => Response::Ok,
                Err(refusal) => Response::Refused(refusal),
            },
        }
    }
}

/// Whom to ask in a look.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// A node by its address (a multiaddr), from a hint or a list.
    Addr(String),
    /// A node we are connected to.
    Node(PublicKey),
}

/// A node of an identity that a look found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub cert: NodeCert,
    pub address: AddressRecord,
}

/// The steps of a look for the nodes of a DID.
///
/// A look asks, in order: the hints (rendezvous nodes and nodes in the
/// link), the rendezvous list, and the nodes we are connected to. It asks
/// all of one group at the same time, for the names of the periods of
/// [`periods_to_look`]. A record counts only when its certificate is
/// signed by the signing key that the DID log has now: the log is all the
/// operations the look knows, from the reader and from every record. When
/// a group gave a record that counts, the look ends; else it asks the next
/// group.
#[derive(Debug)]
pub struct Look {
    did: String,
    now: u64,
    groups: VecDeque<Vec<Target>>,
    asked: BTreeSet<Target>,
    waiting: usize,
    /// The records opened, newest for each node; not checked yet.
    opened: BTreeMap<PublicKey, (NodeCert, AddressRecord)>,
    /// The operations of the DID log known, in the order they were seen.
    ops: Vec<crate::Op>,
}

impl Look {
    /// A look for `did` at the time `now`.
    pub fn new(
        did: &str,
        hints: Vec<Target>,
        list: Vec<Target>,
        peers: Vec<Target>,
        now: u64,
    ) -> Self {
        Self {
            did: did.to_string(),
            now,
            groups: [hints, list, peers].into(),
            asked: BTreeSet::new(),
            waiting: 0,
            opened: BTreeMap::new(),
            ops: Vec::new(),
        }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// Adds operations of the DID log that the reader knows already. Give
    /// them first: at a fork, the operation seen first stands.
    pub fn know(&mut self, ops: Vec<crate::Op>) {
        for op in ops {
            if self.ops.len() >= MAX_LOOK_OPS {
                return;
            }
            if !self.ops.contains(&op) {
                self.ops.push(op);
            }
        }
    }

    /// The requests to send now. Empty while answers are awaited, and at
    /// the end.
    pub fn requests(&mut self) -> Vec<(Target, Request)> {
        if self.waiting > 0 || self.has_found() {
            return Vec::new();
        }
        while let Some(group) = self.groups.pop_front() {
            let mut out = Vec::new();
            for target in group {
                if !self.asked.insert(target.clone()) {
                    continue;
                }
                for p in periods_to_look(self.now) {
                    out.push((target.clone(), Request::Find(name(&self.did, p))));
                }
            }
            if !out.is_empty() {
                self.waiting = out.len();
                return out;
            }
        }
        Vec::new()
    }

    /// Takes an answer to one request; `None` when it failed. Records that
    /// do not open with the DID are thrown away.
    pub fn answer(&mut self, response: Option<Response>) {
        self.waiting = self.waiting.saturating_sub(1);
        let Some(Response::Found(records)) = response else {
            return;
        };
        for record in records {
            let opened = periods_to_look(self.now)
                .into_iter()
                .find_map(|p| record.open(&self.did, p, self.now).ok());
            let Some(Opened { cert, address, ops }) = opened else {
                continue;
            };
            self.know(ops);
            if self
                .opened
                .get(&address.node)
                .is_some_and(|(_, a)| a.seq >= address.seq)
            {
                continue;
            }
            self.opened.insert(address.node, (cert, address));
        }
    }

    /// The signing key that the DID log has now, as far as the look knows.
    fn signing_key(&self) -> Option<PublicKey> {
        crate::line(&self.did, &self.ops)
            .ok()?
            .last()?
            .state
            .as_ref()?
            .signing_key()
    }

    fn has_found(&self) -> bool {
        self.signing_key()
            .is_some_and(|k| self.opened.values().any(|(cert, _)| cert.verify(k)))
    }

    /// The look has ended: nothing is awaited, and it found nodes or has no
    /// one left to ask.
    pub fn done(&self) -> bool {
        self.waiting == 0 && (self.groups.is_empty() || self.has_found())
    }

    /// The nodes found, with their newest address records: only the ones
    /// whose certificate checks.
    pub fn found(&self) -> Vec<Found> {
        let Some(key) = self.signing_key() else {
            return Vec::new();
        };
        self.opened
            .values()
            .filter(|(cert, _)| cert.verify(key))
            .map(|(cert, address)| Found {
                cert: cert.clone(),
                address: address.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_change_every_period_and_do_not_show_the_did() {
        let did = "did:fileos:abc";
        assert_ne!(name(did, 1), name(did, 2));
        assert_ne!(name(did, 1), name("did:fileos:abd", 1));
        assert_ne!(name(did, 1).0, key(did, 1));
        assert_eq!(periods_to_publish(PERIOD * 5 + 1), [5]);
        assert_eq!(periods_to_publish(PERIOD * 6 - EARLY), [5, 6]);
        assert_eq!(periods_to_look(PERIOD * 5 + 1), [5, 4]);
        assert_eq!(periods_to_look(PERIOD * 5 + EARLY), [5]);
    }

    #[test]
    fn the_sources_a_store_counts_are_few() {
        let node = SecretKey::from_seed(&[3; 32]);
        let now = PERIOD * 20_000 + PERIOD / 2;
        let address =
            AddressRecord::sign(&node, vec!["/ip4/192.0.2.1/tcp/1".into()], 1, now + PERIOD)
                .unwrap();
        let record =
            Record::seal("did:fileos:abc", period(now), &node, b"cert", &address, &[]).unwrap();
        let mut store = Store::new(Limits {
            records: 10,
            ..Limits::default()
        });
        for i in 0..1024u32 {
            let mut source = [0; 16];
            source[..4].copy_from_slice(&i.to_be_bytes());
            store.publish(record.clone(), source, now).unwrap();
        }
        assert_eq!(
            store.publish(record.clone(), [0xff; 16], now),
            Err(Refusal::TooOften)
        );
        assert_eq!(store.writes.len(), 1024);
        // A minute later, the old ones are forgotten.
        store.publish(record, [0xff; 16], now + 60_000).unwrap();
        assert_eq!(store.writes.len(), 1);
    }
}
