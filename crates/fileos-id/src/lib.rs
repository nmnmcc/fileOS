// SPDX-License-Identifier: AGPL-3.0-only

//! Identities: one person, many nodes.
//!
//! An identity is a [W3C DID](https://www.w3.org/TR/did-core/) of the method
//! `did:fileos`. The method is the `did:plc` method of AT Protocol, with three
//! changes (see the page "Identity and finding nodes"):
//!
//! - Keys are ed25519 and the hash is BLAKE3, as in the rest of fileOS.
//! - The DID is the full hash, not the first 120 bits of it.
//! - There is no directory server. When the log forks, the branch whose
//!   first operation was signed by the rotation key with the higher priority
//!   wins. Between operations of the same priority, the one that the node
//!   saw first stands, as in `did:plc`. There is no 72-hour limit, because
//!   no clock is trusted by all nodes.
//!
//! The DID is the hash of the first operation of a signed log. Each
//! operation gives the whole state: the rotation keys (which control the
//! identity, the first one with the highest priority), the verification
//! methods (keys for other work), other names, and services. Every operation
//! after the first is signed by a rotation key of the state before it.
//!
//! The verification method `fileos` is the signing key of the identity in
//! fileOS. It signs [`NodeCert`]s, which say that a node is one of the nodes
//! of the identity.
//!
//! This crate is portable: it builds for `wasm32-unknown-unknown` and has no
//! threads, files, sockets or clocks.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use fileos_core::{Error, Hash, PublicKey, SecretKey, Signature, decode, encode};
use serde::{Deserialize, Serialize};

pub mod address;
pub mod name;
pub mod recovery;
pub mod rendezvous;

/// The version of the node certificate format.
pub const VERSION: u64 = 1;

/// The name of the identity folder.
pub const FOLDER_NAME: &str = "identity";

/// The directory of the operations of the DID log, in the identity folder.
pub const OPS: &str = "/did";

/// The directory of node certificates, in the identity folder.
pub const NODES: &str = "/nodes";

/// The file in the identity space with the ID of the identity's home space,
/// which the identity owns: its apps, settings and mounts, the same on
/// every node.
pub const HOME: &str = "/home";

/// The verification method that signs node certificates.
pub const SIGNING_METHOD: &str = "fileos";

/// The service that names the identity folder.
pub const FOLDER_SERVICE: &str = "fileos_identity";

/// The type of the service that names the identity folder.
pub const FOLDER_SERVICE_TYPE: &str = "FileOSIdentityFolder";

/// The most rotation keys an operation may have, as in `did:plc`.
pub const MAX_ROTATION_KEYS: usize = 5;

/// The most verification methods an operation may have, as in `did:plc`.
pub const MAX_VERIFICATION_METHODS: usize = 10;

/// The most bytes an operation may have, as in `did:plc`.
pub const MAX_OP_BYTES: usize = 7500;

/// The path of the certificate of `node` in the identity folder.
pub fn node_path(node: PublicKey) -> String {
    format!("{NODES}/{node}")
}

/// The path of an operation in the identity folder, by its hash.
pub fn op_path(op: &Op) -> String {
    format!("{OPS}/{}", op.hash())
}

// did:key

/// The multicodec prefix of an ed25519 public key.
const ED25519_PUB: [u8; 2] = [0xed, 0x01];

/// The `did:key` form of an ed25519 public key.
pub fn did_key(key: PublicKey) -> String {
    let mut bytes = ED25519_PUB.to_vec();
    bytes.extend_from_slice(&key.0);
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

/// Reads an ed25519 public key from its `did:key` form.
///
/// # Errors
///
/// When the text is not the `did:key` of an ed25519 key.
pub fn parse_did_key(text: &str) -> Result<PublicKey, Error> {
    let bad = |why: &dyn fmt::Display| {
        Error::invalid(format!(
            "not the did:key of an ed25519 key: {text:?}: {why}"
        ))
    };
    let base58 = text
        .strip_prefix("did:key:z")
        .ok_or_else(|| bad(&"no did:key:z at the start"))?;
    let bytes = bs58::decode(base58).into_vec().map_err(|e| bad(&e))?;
    let key = bytes
        .strip_prefix(&ED25519_PUB[..])
        .ok_or_else(|| bad(&"not an ed25519 key"))?;
    PublicKey::try_from(key).map_err(|e| bad(&e))
}

// base32, lowercase, with no padding (RFC 4648), for the DID.

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = BASE32.iter().position(|b| *b == c)? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// The hash of the first operation of `did`: the part of the DID after
/// `did:fileos:`.
///
/// # Errors
///
/// When the text is not a `did:fileos` DID.
pub fn did_hash(did: &str) -> Result<Hash, Error> {
    let bad = || Error::invalid(format!("not a did:fileos DID: {did:?}"));
    let bytes = did
        .strip_prefix("did:fileos:")
        .and_then(unbase32)
        .ok_or_else(bad)?;
    let hash = Hash::try_from(bytes.as_slice()).ok().ok_or_else(bad)?;
    (did_of(hash) == did).then_some(hash).ok_or_else(bad)
}

/// The DID whose first operation has the hash `hash`.
pub fn did_of(hash: Hash) -> String {
    format!("did:fileos:{}", base32(&hash.0))
}

// Operations

/// A service of an identity, as in a DID document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    #[serde(rename = "type")]
    pub kind: String,
    pub endpoint: String,
}

/// The state of an identity, as an operation gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    /// The keys that control the identity, as `did:key`. The first one has
    /// the highest priority.
    pub rotation_keys: Vec<String>,
    /// Keys for other work, by name, as `did:key`.
    pub verification_methods: BTreeMap<String, String>,
    /// Other names of the identity, as URIs, for example `fileos://alice.example`.
    pub also_known_as: Vec<String>,
    pub services: BTreeMap<String, Service>,
}

impl State {
    /// The rotation keys, read from their `did:key` form.
    ///
    /// # Errors
    ///
    /// When one of them is not the `did:key` of an ed25519 key.
    pub fn rotation_keys(&self) -> Result<Vec<PublicKey>, Error> {
        self.rotation_keys
            .iter()
            .map(|k| parse_did_key(k))
            .collect()
    }

    /// The signing key of the identity in fileOS, if it has one.
    pub fn signing_key(&self) -> Option<PublicKey> {
        parse_did_key(self.verification_methods.get(SIGNING_METHOD)?).ok()
    }

    /// The ID of the identity folder, if the state names one.
    pub fn folder(&self) -> Option<Hash> {
        let service = self.services.get(FOLDER_SERVICE)?;
        if service.kind != FOLDER_SERVICE_TYPE {
            return None;
        }
        service.endpoint.parse().ok()
    }

    /// Makes `key` the signing key of the identity in fileOS.
    pub fn set_signing_key(&mut self, key: PublicKey) {
        self.verification_methods
            .insert(SIGNING_METHOD.to_string(), did_key(key));
    }

    /// Names `space` as the identity folder.
    pub fn set_folder(&mut self, space: Hash) {
        self.services.insert(
            FOLDER_SERVICE.to_string(),
            Service {
                kind: FOLDER_SERVICE_TYPE.to_string(),
                endpoint: space.to_string(),
            },
        );
    }

    /// The domain names of the identity: the `fileos://` names in
    /// `alsoKnownAs`.
    pub fn names(&self) -> Vec<String> {
        self.also_known_as
            .iter()
            .filter_map(|aka| aka.strip_prefix(name::SCHEME))
            .map(str::to_string)
            .collect()
    }

    fn check(&self) -> Result<(), Error> {
        let keys = self.rotation_keys()?;
        if keys.is_empty() || keys.len() > MAX_ROTATION_KEYS {
            return Err(Error::invalid(format!(
                "an identity has 1 to {MAX_ROTATION_KEYS} rotation keys, not {}",
                keys.len()
            )));
        }
        if (1..keys.len()).any(|i| keys[..i].contains(&keys[i])) {
            return Err(Error::invalid(
                "a rotation key is in the list two times".into(),
            ));
        }
        if self.verification_methods.len() > MAX_VERIFICATION_METHODS {
            return Err(Error::invalid(format!(
                "an identity has at most {MAX_VERIFICATION_METHODS} verification methods"
            )));
        }
        Ok(())
    }
}

/// What an operation does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    /// Gives the new state of the identity.
    Update(State),
    /// Ends the identity. No operation can come after it.
    Tombstone,
}

/// One operation of a DID log, signed by a rotation key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub change: Change,
    /// The hash of the operation before this one. `None` for the first one.
    pub prev: Option<Hash>,
    /// The rotation key that signed the operation.
    pub key: PublicKey,
    pub sig: Signature,
}

/// What an operation signs. The first part keeps the signature from being
/// used as a signature of anything else.
fn op_message(change: &Change, prev: Option<Hash>, key: PublicKey) -> Vec<u8> {
    encode(&("did:fileos operation", change, prev, key))
}

impl Op {
    /// The first operation of a new identity, signed by `rotation_key`,
    /// which must be one of the rotation keys of `state`.
    ///
    /// # Errors
    ///
    /// When the state is not valid, or `rotation_key` is not one of its
    /// rotation keys.
    pub fn genesis(state: State, rotation_key: &SecretKey) -> Result<Op, Error> {
        state.check()?;
        if !state.rotation_keys()?.contains(&rotation_key.public()) {
            return Err(Error::invalid(
                "the first operation must be signed by one of its own rotation keys".into(),
            ));
        }
        Ok(Self::sign(Change::Update(state), None, rotation_key))
    }

    /// An operation that comes after `prev`, signed by `rotation_key`.
    pub fn sign(change: Change, prev: Option<Hash>, rotation_key: &SecretKey) -> Op {
        let key = rotation_key.public();
        let sig = rotation_key.sign(&op_message(&change, prev, key));
        Op {
            change,
            prev,
            key,
            sig,
        }
    }

    pub fn hash(&self) -> Hash {
        Hash::of_value(self)
    }

    /// The DID that this operation makes, if it is a first operation.
    pub fn did(&self) -> String {
        did_of(self.hash())
    }

    fn verify_sig(&self) -> bool {
        self.key
            .verify(&op_message(&self.change, self.prev, self.key), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    /// # Errors
    ///
    /// When the bytes are too many, or are not an operation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Op, Error> {
        if bytes.len() > MAX_OP_BYTES {
            return Err(Error::invalid(format!(
                "an operation has at most {MAX_OP_BYTES} bytes"
            )));
        }
        decode(bytes)
    }
}

/// The state of an identity after its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub did: String,
    /// The state now. `None` when the identity has ended.
    pub state: Option<State>,
    /// The operations of the line that wins, first to last.
    pub line: Vec<Hash>,
}

/// Says if `op` may be the first operation of an identity.
fn valid_genesis(op: &Op) -> bool {
    op.prev.is_none()
        && op.verify_sig()
        && matches!(&op.change, Change::Update(s)
            if s.check().is_ok() && s.rotation_keys().is_ok_and(|keys| keys.contains(&op.key)))
}

/// The DIDs that the valid first operations in `ops` make.
pub fn dids(ops: &[Op]) -> Vec<String> {
    ops.iter()
        .filter(|op| valid_genesis(op))
        .map(Op::did)
        .collect()
}

/// One step of the line that wins: an operation, the key that signed it,
/// and the state after it (`None` when it ended the identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineStep {
    pub hash: Hash,
    pub key: PublicKey,
    pub state: Option<State>,
}

/// Gives the state of the identity `did` from the operations of its log,
/// in any order. Operations that are not valid, or that are not in the line
/// that wins, are not used.
///
/// The line goes from the first operation. At each step, the next
/// operation is one that is signed by a rotation key of the state now. When
/// there are more than one (a fork), the rule of `did:plc` is used: the
/// operation that was seen first stands, and only an operation signed by a
/// key with a higher priority takes its place. "Seen first" is the order of
/// `ops`: give them in the order that this node got them. The hash never
/// decides, because anyone with the key can make many operations until one
/// has a small hash.
///
/// `did:plc` lets a key with a higher priority take the place of an
/// operation only for 72 hours. There is no directory here to give a time
/// that all nodes trust, so there is no such limit.
///
/// # Errors
///
/// When no valid first operation makes `did`.
pub fn resolve(did: &str, ops: &[Op]) -> Result<Resolved, Error> {
    let steps = line(did, ops)?;
    Ok(Resolved {
        did: did.to_string(),
        state: steps.last().and_then(|s| s.state.clone()),
        line: steps.iter().map(|s| s.hash).collect(),
    })
}

/// The line that wins, step by step, with the state after each operation.
///
/// # Errors
///
/// When no valid first operation makes `did`.
pub fn line(did: &str, ops: &[Op]) -> Result<Vec<LineStep>, Error> {
    let genesis = ops
        .iter()
        .find(|op| op.did() == did && valid_genesis(op))
        .ok_or_else(|| Error::invalid(format!("no valid first operation for {did}")))?;
    let mut children: BTreeMap<Hash, Vec<&Op>> = BTreeMap::new();
    for op in ops {
        if let Some(prev) = op.prev {
            children.entry(prev).or_default().push(op);
        }
    }
    let Change::Update(first) = &genesis.change else {
        return Err(Error::invalid(
            "the first operation is not an update".into(),
        ));
    };
    let mut state = first.clone();
    let mut head = genesis.hash();
    let mut steps = vec![LineStep {
        hash: head,
        key: genesis.key,
        state: Some(state.clone()),
    }];
    while let Ok(keys) = state.rotation_keys() {
        let next = children
            .get(&head)
            .into_iter()
            .flatten()
            .filter(|op| op.verify_sig())
            .filter(|op| match &op.change {
                Change::Update(s) => s.check().is_ok(),
                Change::Tombstone => true,
            })
            .enumerate()
            .filter_map(|(seen, op)| Some((keys.iter().position(|k| *k == op.key)?, seen, *op)))
            .min_by_key(|(priority, seen, _)| (*priority, *seen));
        let Some((_, _, op)) = next else {
            break;
        };
        let hash = op.hash();
        head = hash;
        match &op.change {
            Change::Update(s) => {
                state = s.clone();
                steps.push(LineStep {
                    hash,
                    key: op.key,
                    state: Some(state.clone()),
                });
            }
            Change::Tombstone => {
                steps.push(LineStep {
                    hash,
                    key: op.key,
                    state: None,
                });
                break;
            }
        }
    }
    Ok(steps)
}

/// A new operation of `did`, signed by the rotation key `key`, that gives
/// the state that `change` makes from the state before it.
///
/// It comes after the last operation of the line that wins whose state has
/// `key` as a rotation key. Most of the time that is the last operation.
/// When a key with a lower priority took `key` out, the new operation forks
/// from before that, and wins, because `key` has the higher priority there:
/// this is how a recovery key takes back the identity. When that new
/// operation would not win, earlier states on the line with `key` are
/// tried.
///
/// # Errors
///
/// When `key` is not a rotation key at any point of the line, when the new
/// state is not valid, or when the new operation would not win (for
/// example because `key` itself took itself out).
pub fn next_op(
    did: &str,
    ops: &[Op],
    key: &SecretKey,
    change: &dyn Fn(&mut State) -> Result<(), Error>,
) -> Result<Op, Error> {
    let steps = line(did, ops)?;
    let public = key.public();
    let has_key = |s: &Option<State>| {
        s.as_ref()
            .and_then(|s| s.rotation_keys().ok())
            .is_some_and(|keys| keys.contains(&public))
    };
    // The places to fork from: the states on the line with the key, the
    // last one first. A fork from a branch that lost cannot win, because
    // nothing new changes who won where that branch started.
    let places: Vec<(Hash, State)> = steps
        .iter()
        .rev()
        .filter(|s| has_key(&s.state))
        .filter_map(|s| Some((s.hash, s.state.clone()?)))
        .collect();
    if places.is_empty() {
        return Err(Error::denied(format!(
            "{} is not a rotation key of {did}",
            did_key(public)
        )));
    }
    let took_out = steps
        .iter()
        .rposition(|s| has_key(&s.state))
        .and_then(|at| steps.get(at + 1))
        .is_some_and(|next| next.key == public);
    for (prev, mut state) in places {
        change(&mut state)?;
        state.check()?;
        let op = Op::sign(Change::Update(state), Some(prev), key);
        if op.to_bytes().len() > MAX_OP_BYTES {
            return Err(Error::invalid(format!(
                "an operation has at most {MAX_OP_BYTES} bytes"
            )));
        }
        let mut all = ops.to_vec();
        all.push(op.clone());
        if resolve(did, &all)?.line.last() == Some(&op.hash()) {
            return Ok(op);
        }
    }
    Err(Error::denied(if took_out {
        format!("{} took itself out of {did}", did_key(public))
    } else {
        "the new operation would not win: a key with a higher priority changed the identity, \
         or another operation came first"
            .into()
    }))
}

// Node certificates

/// A statement, signed by the signing key of an identity, that a node is one
/// of its nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCert {
    pub version: u64,
    pub did: String,
    pub node: PublicKey,
    pub sig: Signature,
}

fn cert_message(version: u64, did: &str, node: PublicKey) -> Vec<u8> {
    encode(&("fileOS node certificate", version, did, node))
}

impl NodeCert {
    /// The certificate that `node` is one of the nodes of `did`, signed by
    /// the signing key of the identity.
    pub fn sign(did: &str, signing_key: &SecretKey, node: PublicKey) -> Self {
        Self {
            version: VERSION,
            did: did.to_string(),
            node,
            sig: signing_key.sign(&cert_message(VERSION, did, node)),
        }
    }

    /// Says if `signing_key` signed this certificate.
    pub fn verify(&self, signing_key: PublicKey) -> bool {
        self.version == VERSION
            && signing_key.verify(&cert_message(self.version, &self.did, self.node), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    /// # Errors
    ///
    /// When the bytes are not a certificate.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

/// A statement, signed by the signing key of an identity, that a node is no
/// longer one of its nodes.
///
/// It ends the certificate of that node for good; to take the node back, the
/// identity uses a new signing key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRevocation {
    pub version: u64,
    pub did: String,
    pub node: PublicKey,
    pub sig: Signature,
}

fn revocation_message(version: u64, did: &str, node: PublicKey) -> Vec<u8> {
    encode(&("fileOS node revocation", version, did, node))
}

impl NodeRevocation {
    /// The revocation of `node` as a node of `did`, signed by the signing
    /// key of the identity.
    pub fn sign(did: &str, signing_key: &SecretKey, node: PublicKey) -> Self {
        Self {
            version: VERSION,
            did: did.to_string(),
            node,
            sig: signing_key.sign(&revocation_message(VERSION, did, node)),
        }
    }

    /// Says if `signing_key` signed this revocation.
    pub fn verify(&self, signing_key: PublicKey) -> bool {
        self.version == VERSION
            && signing_key.verify(
                &revocation_message(self.version, &self.did, self.node),
                &self.sig,
            )
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    /// # Errors
    ///
    /// When the bytes are not a revocation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes)
    }
}

/// The directory of node revocations, in the identity space.
pub const REVOKED: &str = "/revoked";

/// The path of the revocation of `node` in the identity space.
pub fn revocation_path(node: PublicKey) -> String {
    format!("{REVOKED}/{node}")
}

// Links

/// An identity as people give it to each other: a DID URL with hints,
/// `did:fileos:…?r=<multiaddr>&r=<multiaddr>`.
///
/// The `r` values are hints: addresses of nodes of the identity, or of
/// rendezvous nodes. They may be old. A link is good without them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub did: String,
    pub hints: Vec<String>,
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.did)?;
        for (i, hint) in self.hints.iter().enumerate() {
            let sep = if i == 0 { '?' } else { '&' };
            write!(f, "{sep}r={hint}")?;
        }
        Ok(())
    }
}

impl FromStr for Link {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (did, query) = text.split_once('?').unwrap_or((text, ""));
        let id = did
            .strip_prefix("did:fileos:")
            .ok_or_else(|| Error::invalid(format!("not a did:fileos link: {text:?}")))?;
        if id.is_empty() || !id.bytes().all(|b| BASE32.contains(&b)) {
            return Err(Error::invalid(format!("not a did:fileos link: {text:?}")));
        }
        let hints = query
            .split('&')
            .filter_map(|part| part.strip_prefix("r="))
            .filter(|hint| !hint.is_empty())
            .map(str::to_string)
            .collect();
        Ok(Self {
            did: did.to_string(),
            hints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SecretKey {
        SecretKey::from_seed(&[n; 32])
    }

    fn state(rotation: &[&SecretKey], signing: &SecretKey) -> State {
        State {
            rotation_keys: rotation.iter().map(|k| did_key(k.public())).collect(),
            verification_methods: [(SIGNING_METHOD.to_string(), did_key(signing.public()))].into(),
            also_known_as: Vec::new(),
            services: BTreeMap::new(),
        }
    }

    #[test]
    fn did_key_and_base32() {
        let k = key(1).public();
        let text = did_key(k);
        // Every ed25519 did:key starts with "z6Mk".
        assert!(text.starts_with("did:key:z6Mk"));
        assert_eq!(parse_did_key(&text).unwrap(), k);
        parse_did_key("did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme").unwrap_err();
        // RFC 4648 test vectors, in lowercase and with no padding.
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32(b"f"), "my");
    }

    #[test]
    fn the_did_is_the_hash_of_the_first_operation() {
        let (r, s) = (key(1), key(2));
        let genesis = Op::genesis(state(&[&r], &s), &r).unwrap();
        let did = genesis.did();
        assert!(did.starts_with("did:fileos:"));
        assert_eq!(did.len(), "did:fileos:".len() + 52);
        assert_eq!(did_hash(&did).unwrap(), genesis.hash());
        did_hash("did:fileos:abc").unwrap_err();
        assert_eq!(
            dids(std::slice::from_ref(&genesis)),
            std::slice::from_ref(&did)
        );
        let resolved = resolve(&did, std::slice::from_ref(&genesis)).unwrap();
        assert_eq!(resolved.state.unwrap().signing_key(), Some(s.public()));
        // A first operation signed by a key that is not one of its rotation keys.
        Op::genesis(state(&[&r], &s), &s).unwrap_err();
        let forged = Op::sign(Change::Update(state(&[&r], &s)), None, &s);
        resolve(&forged.did(), &[forged]).unwrap_err();
        let back = Op::from_bytes(&genesis.to_bytes()).unwrap();
        assert_eq!(back, genesis);
    }

    #[test]
    fn rotation_keys_change_the_state() {
        let (r1, r2, s1, s2) = (key(1), key(2), key(3), key(4));
        let genesis = Op::genesis(state(&[&r1], &s1), &r1).unwrap();
        let did = genesis.did();
        // r1 adds r2 and changes the signing key; then r2 (now a rotation
        // key) changes it again.
        let a = Op::sign(
            Change::Update(state(&[&r1, &r2], &s2)),
            Some(genesis.hash()),
            &r1,
        );
        let b = Op::sign(Change::Update(state(&[&r1, &r2], &s1)), Some(a.hash()), &r2);
        // An operation by a key that is not a rotation key is not used.
        let bad = Op::sign(Change::Update(state(&[&s2], &s2)), Some(b.hash()), &s2);
        let ops = vec![bad, b.clone(), genesis, a];
        let resolved = resolve(&did, &ops).unwrap();
        assert_eq!(resolved.line.len(), 3);
        assert_eq!(resolved.state.unwrap().signing_key(), Some(s1.public()));

        let mut ops = ops;
        ops.push(Op::sign(Change::Tombstone, Some(b.hash()), &r1));
        assert_eq!(resolve(&did, &ops).unwrap().state, None);
    }

    #[test]
    fn at_a_fork_the_key_with_the_higher_priority_wins() {
        let (recovery, daily, s1, thief) = (key(1), key(2), key(3), key(9));
        let genesis = Op::genesis(state(&[&recovery, &daily], &s1), &recovery).unwrap();
        let did = genesis.did();
        // Someone who has the daily key puts their own key in.
        let stolen = Op::sign(
            Change::Update(state(&[&thief], &thief)),
            Some(genesis.hash()),
            &daily,
        );
        let more = Op::sign(
            Change::Update(state(&[&thief], &thief)),
            Some(stolen.hash()),
            &thief,
        );
        let ops = vec![genesis.clone(), stolen, more];
        let resolved = resolve(&did, &ops).unwrap();
        assert_eq!(resolved.state.unwrap().signing_key(), Some(thief.public()));
        // The recovery key, which has a higher priority, forks from before
        // the theft, and its line wins, though it is shorter.
        let fix = Op::sign(
            Change::Update(state(&[&recovery], &s1)),
            Some(genesis.hash()),
            &recovery,
        );
        let mut ops = ops;
        ops.push(fix.clone());
        let resolved = resolve(&did, &ops).unwrap();
        assert_eq!(resolved.line.last(), Some(&fix.hash()));
        assert_eq!(resolved.state.unwrap().signing_key(), Some(s1.public()));
    }

    #[test]
    fn next_op_comes_after_the_last_state_with_the_key() {
        let (recovery, daily, s1, s2, thief) = (key(1), key(2), key(3), key(4), key(9));
        let genesis = Op::genesis(state(&[&daily], &s1), &daily).unwrap();
        let did = genesis.did();
        let mut ops = vec![genesis];
        // The daily key adds a recovery key with the highest priority.
        let add = next_op(&did, &ops, &daily, &|s| {
            s.rotation_keys.insert(0, did_key(recovery.public()));
            Ok(())
        })
        .unwrap();
        ops.push(add.clone());
        // Someone with the daily key takes the recovery key out.
        let stolen = next_op(&did, &ops, &daily, &|s| {
            *s = state(&[&thief], &thief);
            Ok(())
        })
        .unwrap();
        ops.push(stolen);
        assert_eq!(
            resolve(&did, &ops).unwrap().state.unwrap().signing_key(),
            Some(thief.public())
        );
        // The recovery key forks from before that, and wins.
        let back = next_op(&did, &ops, &recovery, &|s| {
            s.set_signing_key(s2.public());
            Ok(())
        })
        .unwrap();
        assert_eq!(back.prev, Some(add.hash()));
        ops.push(back);
        let state = resolve(&did, &ops).unwrap().state.unwrap();
        assert_eq!(state.signing_key(), Some(s2.public()));
        // The daily key can no longer win over it, and a key that was never
        // a rotation key can do nothing.
        next_op(&did, &ops, &thief, &|_| Ok(())).unwrap_err();
        next_op(&did, &ops, &s2, &|_| Ok(())).unwrap_err();
        // A state that is not valid is refused.
        next_op(&did, &ops, &recovery, &|s| {
            s.rotation_keys.clear();
            Ok(())
        })
        .unwrap_err();
    }

    #[test]
    fn a_thief_with_the_same_key_cannot_win_with_a_small_hash() {
        let (recovery, daily, s1, s2, thief) = (key(1), key(2), key(3), key(4), key(9));
        let genesis = Op::genesis(state(&[&daily], &s1), &daily).unwrap();
        let did = genesis.did();
        let mut ops = vec![genesis.clone()];
        let add = next_op(&did, &ops, &daily, &|s| {
            s.rotation_keys.insert(0, did_key(recovery.public()));
            Ok(())
        })
        .unwrap();
        ops.push(add.clone());
        // The thief has the daily key. It forks from the first operation, and
        // makes operations until one has a smaller hash than the real one.
        let early = (0u32..1000)
            .map(|i| {
                let mut s = state(&[&thief], &thief);
                s.also_known_as.push(format!("at://{i}"));
                Op::sign(Change::Update(s), Some(genesis.hash()), &daily)
            })
            .find(|op| op.hash() < add.hash())
            .unwrap();
        // The operation seen first stands: the hash does not decide.
        let mut seen = ops.clone();
        seen.push(early.clone());
        assert_eq!(resolve(&did, &seen).unwrap().line.last(), Some(&add.hash()));
        let other_way = vec![genesis.clone(), early.clone(), add.clone()];
        assert_eq!(
            resolve(&did, &other_way).unwrap().line.last(),
            Some(&early.hash())
        );
        // Later, the thief takes the recovery key out with the daily key.
        let later = next_op(&did, &seen, &daily, &|s| {
            *s = state(&[&thief], &thief);
            Ok(())
        })
        .unwrap();
        seen.push(later);
        assert_eq!(
            resolve(&did, &seen).unwrap().state.unwrap().signing_key(),
            Some(thief.public())
        );
        // The recovery key still wins, from before the later fork.
        let back = next_op(&did, &seen, &recovery, &|s| {
            s.rotation_keys = vec![did_key(recovery.public())];
            s.set_signing_key(s2.public());
            Ok(())
        })
        .unwrap();
        assert_eq!(back.prev, Some(add.hash()));
        seen.push(back.clone());
        assert_eq!(
            resolve(&did, &seen).unwrap().line.last(),
            Some(&back.hash())
        );
        // The daily key cannot fork again where it already signed.
        next_op(&did, &seen, &daily, &|_| Ok(())).unwrap_err();
    }

    #[test]
    fn a_key_only_on_a_branch_that_lost_can_do_nothing() {
        let (a, b, c, s1) = (key(1), key(2), key(3), key(4));
        // [b, c]: c adds a, then b (higher priority) forks without a.
        let genesis = Op::genesis(state(&[&b, &c], &s1), &c).unwrap();
        let did = genesis.did();
        let mut ops = vec![genesis.clone()];
        let with_a = next_op(&did, &ops, &c, &|s| {
            s.rotation_keys.push(did_key(a.public()));
            Ok(())
        })
        .unwrap();
        ops.push(with_a.clone());
        let without = Op::sign(
            Change::Update(state(&[&b, &c], &s1)),
            Some(genesis.hash()),
            &b,
        );
        ops.push(without.clone());
        assert_eq!(
            resolve(&did, &ops).unwrap().line.last(),
            Some(&without.hash())
        );
        // a is only on the branch that lost. A fork from there could not
        // win, so there is no place for it.
        let err = next_op(&did, &ops, &a, &|_| Ok(())).unwrap_err();
        assert!(err.to_string().contains("not a rotation key"), "{err}");
    }

    #[test]
    fn a_node_certificate_is_signed_by_the_signing_key() {
        let (r, s) = (key(1), key(2));
        let did = Op::genesis(state(&[&r], &s), &r).unwrap().did();
        let node = key(5).public();
        let cert = NodeCert::sign(&did, &s, node);
        let back = NodeCert::from_bytes(&cert.to_bytes()).unwrap();
        assert!(back.verify(s.public()));
        assert!(!back.verify(r.public()));
    }

    #[test]
    fn links_go_to_text_and_back() {
        let did = Op::genesis(state(&[&key(1)], &key(2)), &key(1))
            .unwrap()
            .did();
        let bare = Link {
            did: did.clone(),
            hints: Vec::new(),
        };
        assert_eq!(bare.to_string(), did);
        assert_eq!(bare.to_string().parse::<Link>().unwrap(), bare);
        let link = Link {
            did,
            hints: vec!["/ip4/192.0.2.1/tcp/4001/p2p/12D3KooW".into()],
        };
        assert_eq!(link.to_string().parse::<Link>().unwrap(), link);
        "did:plc:abc".parse::<Link>().unwrap_err();
        "did:fileos:ABC".parse::<Link>().unwrap_err();
    }
}
