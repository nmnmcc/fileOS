// SPDX-License-Identifier: AGPL-3.0-only

//! Keeps the identity log and the certificates of its nodes.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use fileos_core::{Error, Hash, PublicKey, SecretKey};
use fileos_dir::{Act, Id, Principal};
use fileos_id::{Link, NodeCert, Op as DidOp, Service, State};

use super::{APP_SEED, Changed, Inner, MOUNTS, Node, READ, clean};
use crate::space::{Space, Spaces as _};

/// Where the identity space is mounted in the home space.
pub const IDENTITY_AT: &str = "/identity";

/// How long the address record of a node is good for: a day.
const ADDRESS_LIFETIME: u64 = 24 * 60 * 60 * 1000;

/// A node signs its addresses again after this time, before the record
/// ends: an hour.
const ADDRESS_REFRESH: u64 = 60 * 60 * 1000;

/// The identity of a node.
#[derive(Clone, Debug)]
pub struct Identity {
    /// The DID of the identity. `None` while the node waits for the
    /// identity space from another node, or when its log is not valid.
    pub did: Option<String>,
    /// The identity space.
    pub space: Hash,
    /// The rotation keys, as `did:key`, the first one with the highest priority.
    pub rotation_keys: Vec<String>,
    /// The signing key, as `did:key`.
    pub signing_key: Option<String>,
    /// Other names of the identity.
    pub also_known_as: Vec<String>,
    /// This node holds a rotation key of the identity.
    pub holds_rotation_key: bool,
    /// This node holds the signing key of the identity, so it can add nodes.
    pub holds_signing_key: bool,
    /// The nodes of the identity: the ones with a good certificate.
    pub nodes: Vec<PublicKey>,
    /// The rendezvous nodes of the identity.
    pub rendezvous: Vec<String>,
    /// Where the nodes of the identity are, as their address records say:
    /// this node's own, and the ones the other nodes sent.
    pub addresses: Vec<(PublicKey, Vec<String>)>,
    /// The link that people give to others, with the addresses of this node
    /// as hints.
    pub link: Option<String>,
}

impl Node {
    /// Makes a new identity. This node holds its rotation key and its
    /// signing key, and is its first node. Gives the DID.
    ///
    /// # Errors
    ///
    /// When this node already has an identity, or the keys cannot be kept.
    pub fn identity_new(&self) -> Result<String, Error> {
        let mut inner = self.inner();
        if let Some(space) = inner.identity_space() {
            return Err(Error::invalid(format!(
                "this node already has an identity, with the space {space}"
            )));
        }
        // Keys from an earlier try that did not end are used again.
        let rotation = inner.identity_key("rotation")?;
        let signing = inner.identity_key("signing")?;
        let now = (inner.clock)();
        let (space, step) = inner.node.create_as(&signing, now);
        inner.process(step, &self.shared.changed)?;
        inner.mount(space, IDENTITY_AT, &self.shared.changed)?;
        let state = State {
            rotation_keys: vec![fileos_id::did_key(rotation.public())],
            verification_methods: [(
                fileos_id::SIGNING_METHOD.to_string(),
                fileos_id::did_key(signing.public()),
            )]
            .into(),
            also_known_as: Vec::new(),
            services: [(
                fileos_id::SPACE_SERVICE.to_string(),
                Service {
                    kind: fileos_id::SPACE_SERVICE_TYPE.to_string(),
                    endpoint: space.to_string(),
                },
            )]
            .into(),
        };
        let genesis = DidOp::genesis(state, &rotation)?;
        let did = genesis.did();
        let path = format!("{IDENTITY_AT}{}", fileos_id::op_path(&genesis));
        inner.put(
            Some(&signing),
            &path,
            &genesis.to_bytes(),
            &self.shared.changed,
        )?;
        inner.add_node(&did, &signing, self.key(), &self.shared.changed)?;
        // The home space of the identity, owned by the identity: every node
        // of the person may write in it. It has the seed of app keys, which
        // gives the apps of this node the keys they had.
        let owner = Principal::Identity(fileos_id::did_hash(&did)?);
        let now = (inner.clock)();
        let (home, step) = inner.node.create_owned(owner, now);
        inner.process(step, &self.shared.changed)?;
        let seed = inner.key.derive("apps").seed();
        let path = format!("{IDENTITY_AT}{}", fileos_id::HOME);
        inner.put(
            Some(&signing),
            &path,
            home.to_string().as_bytes(),
            &self.shared.changed,
        )?;
        inner.update_proof(&self.shared.changed)?;
        if inner.home == home && inner.read_name(home, APP_SEED).is_none() {
            inner.put_name(None, home, APP_SEED, &seed, &self.shared.changed)?;
            // The apps this node had move now that the seed is here.
            inner.move_apps(&self.shared.changed);
        }
        drop(inner);
        self.start_new_apps();
        self.pump();
        Ok(did)
    }

    /// Adds a node to the identity: puts its certificate into the identity
    /// space, and lets it read and keep the space. Only the node that holds
    /// the signing key of the identity can do this. Gives the ID of the
    /// identity space, which the other node joins.
    ///
    /// # Errors
    ///
    /// When this node does not hold the signing key of the identity.
    pub fn identity_add_node(&self, node: PublicKey) -> Result<Hash, Error> {
        let mut inner = self.inner();
        let (did, signing, space) = inner.held_identity()?;
        inner.add_node(&did, &signing, node, &self.shared.changed)?;
        drop(inner);
        self.pump();
        Ok(space)
    }

    /// Takes a node away from the identity: deletes its certificate and
    /// takes back its grant on the identity space.
    ///
    /// # Errors
    ///
    /// When this node does not hold the signing key of the identity, or the
    /// node is not one of its nodes.
    pub fn identity_remove_node(&self, node: PublicKey) -> Result<(), Error> {
        let mut inner = self.inner();
        let (did, signing, space) = inner.held_identity()?;
        let path = format!("{IDENTITY_AT}{}", fileos_id::node_path(node));
        inner.delete(Some(&signing), &path, &self.shared.changed)?;
        // The revocation ends the node in every space that counted it as a
        // node of the identity.
        let revocation = fileos_id::NodeRevocation::sign(&did, &signing, node);
        let path = format!("{IDENTITY_AT}{}", fileos_id::revocation_path(node));
        inner.put(
            Some(&signing),
            &path,
            &revocation.to_bytes(),
            &self.shared.changed,
        )?;
        let grants: Vec<Id> = inner
            .node
            .space(space)
            .map(|s| {
                s.grants()
                    .into_iter()
                    .filter(|g| g.given.to == Principal::Key(node))
                    .map(|g| g.given.id)
                    .collect()
            })
            .unwrap_or_default();
        for grant in grants {
            inner.write(
                Some(&signing),
                space,
                vec![Act::Take { grant }],
                &self.shared.changed,
            )?;
        }
        drop(inner);
        self.pump();
        Ok(())
    }

    /// Makes this node one of the nodes of an identity, by the ID of its
    /// space. The node that holds the signing key must add this node first
    /// ([`Node::identity_add_node`]), or the space does not come.
    ///
    /// # Errors
    ///
    /// When this node already has an identity.
    pub fn identity_join(&self, space: Hash) -> Result<(), Error> {
        if let Some(have) = self.inner().identity_space() {
            return Err(Error::invalid(format!(
                "this node already has an identity, with the space {have}"
            )));
        }
        self.mount(space, IDENTITY_AT)
    }

    /// The identity of this node, if it has one.
    pub fn identity(&self) -> Option<Identity> {
        self.inner().identity(self.key())
    }

    /// Writes a new operation of the DID log, signed by the rotation key
    /// that this node holds, with the state that `change` makes. This node
    /// must hold the signing key too, to write into the identity space.
    fn identity_update(
        &self,
        change: &dyn Fn(&mut State) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut inner = self.inner();
        let rotation = inner.rotation_key.clone().ok_or_else(|| {
            Error::denied("this node does not hold a rotation key of the identity".into())
        })?;
        let (did, signing, space) = inner.held_identity()?;
        let ops = inner.did_ops(space, &did);
        let op = fileos_id::next_op(&did, &ops, &rotation, change)?;
        let name = fileos_id::op_path(&op);
        inner.put_name(
            Some(&signing),
            space,
            name.trim_start_matches('/'),
            &op.to_bytes(),
            &self.shared.changed,
        )?;
        inner.update_proof(&self.shared.changed)?;
        drop(inner);
        self.pump();
        Ok(())
    }

    /// Adds a rotation key (a `did:key`, for example of another device) to
    /// the identity: first, with the highest priority, or last.
    ///
    /// # Errors
    ///
    /// When this node does not hold a rotation key and the signing key, the
    /// key is there already, or the identity has 5 rotation keys.
    pub fn identity_add_rotation_key(&self, key: PublicKey, first: bool) -> Result<(), Error> {
        let text = fileos_id::did_key(key);
        self.identity_update(&|s| {
            if s.rotation_keys.contains(&text) {
                return Err(Error::invalid(format!("{text} is a rotation key already")));
            }
            if first {
                s.rotation_keys.insert(0, text.clone());
            } else {
                s.rotation_keys.push(text.clone());
            }
            Ok(())
        })
    }

    /// Takes a rotation key out of the identity.
    ///
    /// # Errors
    ///
    /// When this node does not hold a rotation key and the signing key, the
    /// key is not a rotation key, or it is the last one.
    pub fn identity_remove_rotation_key(&self, key: PublicKey) -> Result<(), Error> {
        let text = fileos_id::did_key(key);
        self.identity_update(&|s| {
            if !s.rotation_keys.contains(&text) {
                return Err(Error::not_found(format!("{text} is not a rotation key")));
            }
            s.rotation_keys.retain(|k| *k != text);
            Ok(())
        })
    }

    /// Makes a recovery key, to keep on paper, and adds it to the identity
    /// as the rotation key with the highest priority. Gives its 24 words.
    /// No device keeps the key: with the words, it can take back the
    /// identity from any key with a lower priority (see
    /// [`Node::identity_recover`]).
    ///
    /// # Errors
    ///
    /// When this node does not hold a rotation key and the signing key, or
    /// the identity has 5 rotation keys.
    pub fn identity_new_recovery_key(&self) -> Result<String, Error> {
        let words = fileos_id::recovery::words_of(&fileos_store::random_seed()?);
        let key = fileos_id::did_key(fileos_id::recovery::key_of(&words)?.public());
        self.identity_update(&|s| {
            s.rotation_keys.insert(0, key.clone());
            Ok(())
        })?;
        Ok(words)
    }

    /// Gives the identity a domain name: puts `fileos://<domain>` into
    /// `alsoKnownAs`. The name is good once the domain points back (see
    /// [`Node::identity_check_name`]). Gives the domain, in lowercase.
    ///
    /// # Errors
    ///
    /// When the domain is not good, or this node does not hold a rotation
    /// key and the signing key.
    pub fn identity_add_name(&self, domain: &str) -> Result<String, Error> {
        let domain = fileos_id::name::domain(domain)?;
        let aka = fileos_id::name::aka(&domain);
        self.identity_update(&|s| {
            if s.also_known_as.contains(&aka) {
                return Err(Error::invalid(format!("{domain} is a name already")));
            }
            s.also_known_as.push(aka.clone());
            Ok(())
        })?;
        Ok(domain)
    }

    /// Checks a domain name: asks DNS and the web where it points, and, when
    /// it points to the identity of this node, if the DID log points back.
    /// A name is good only when both point to each other.
    ///
    /// # Errors
    ///
    /// When it is not a domain name.
    pub fn identity_check_name(&self, domain: &str) -> Result<NameCheck, Error> {
        let lookup = crate::names::lookup(domain)?;
        let aka = fileos_id::name::aka(&lookup.domain);
        let back = lookup.did().and_then(|did| {
            let id = self.identity()?;
            (id.did.as_deref() == Some(did)).then(|| id.also_known_as.contains(&aka))
        });
        Ok(NameCheck { lookup, back })
    }

    /// Takes a domain name away from the identity.
    ///
    /// # Errors
    ///
    /// When it is not a name of the identity, or this node does not hold a
    /// rotation key and the signing key.
    pub fn identity_remove_name(&self, domain: &str) -> Result<(), Error> {
        let aka = fileos_id::name::aka(&fileos_id::name::domain(domain)?);
        self.identity_update(&|s| {
            if !s.also_known_as.contains(&aka) {
                return Err(Error::not_found(format!("{aka} is not a name")));
            }
            s.also_known_as.retain(|a| *a != aka);
            Ok(())
        })
    }

    /// Makes a new signing key on this node, with the rotation key that this
    /// node holds. The new key owns a new identity space, with the DID log, a
    /// new certificate for each node, and the other files; the new operation
    /// names it, and every node of the identity moves to it. Every
    /// certificate of the old key ends. Gives the ID of the new space.
    ///
    /// # Errors
    ///
    /// When this node does not hold a rotation key of the identity.
    pub fn identity_new_signing_key(&self) -> Result<Hash, Error> {
        let mut inner = self.inner();
        let rotation = inner.rotation_key.clone().ok_or_else(|| {
            Error::denied("this node does not hold a rotation key of the identity".into())
        })?;
        let space =
            inner.move_identity(self.key(), &rotation, &|_| Ok(()), &self.shared.changed)?;
        drop(inner);
        self.pump();
        Ok(space)
    }

    /// Takes back the identity with the recovery key of the 24 `words`: the
    /// rotation keys become the recovery key and a rotation key of this
    /// node, and this node gets a new signing key (as
    /// [`Node::identity_new_signing_key`] does). When a key with a lower
    /// priority changed the identity, this forks from before that and wins.
    /// This node must have a copy of the identity space. Gives the ID of
    /// the new identity space.
    ///
    /// # Errors
    ///
    /// When the words are not good, or are not of a recovery key of the
    /// identity.
    pub fn identity_recover(&self, words: &str) -> Result<Hash, Error> {
        let recovery = fileos_id::recovery::key_of(words)?;
        let mut inner = self.inner();
        if inner.identity_space().is_none() {
            return Err(Error::invalid(
                "this node has no identity: join it first, or recover on a node that has it".into(),
            ));
        }
        let rotation = inner.identity_key("rotation")?;
        let keys = vec![
            fileos_id::did_key(recovery.public()),
            fileos_id::did_key(rotation.public()),
        ];
        let space = inner.move_identity(
            self.key(),
            &recovery,
            &|s| {
                s.rotation_keys.clone_from(&keys);
                Ok(())
            },
            &self.shared.changed,
        )?;
        drop(inner);
        self.pump();
        Ok(space)
    }
}

impl Inner {
    /// The identity space: the one mounted at [`IDENTITY_AT`], or the one
    /// that the identity moved to from there, once it is here.
    pub(super) fn identity_space(&self) -> Option<Hash> {
        let mounted = self.mounted_identity_space()?;
        match self.identity_moved {
            Some((from, to)) if from == mounted && self.node.space(to).is_some() => Some(to),
            _ => Some(mounted),
        }
    }

    fn mounted_identity_space(&self) -> Option<Hash> {
        self.mounts()
            .into_iter()
            .find(|(at, _)| *at == clean(IDENTITY_AT))
            .map(|(_, id)| id)
    }

    /// A secret key of the identity on this node, by its use. It is made
    /// and kept when this node does not have it yet.
    fn identity_key(&mut self, usage: &str) -> Result<SecretKey, Error> {
        let held = match usage {
            "rotation" => &mut self.rotation_key,
            _ => &mut self.signing_key,
        };
        if let Some(key) = held {
            return Ok(key.clone());
        }
        let key = SecretKey::from_seed(&fileos_store::random_seed()?);
        self.store.set_identity_key(usage, &key)?;
        *held = Some(key.clone());
        if usage == "signing" {
            self.node.add_key(key.clone());
        }
        Ok(key)
    }

    /// The bytes of the files under `dir` in a space, by the rest of their
    /// name.
    pub(super) fn files_in(&self, space: Hash, dir: &str) -> Vec<(String, Vec<u8>)> {
        let Some(s) = self.node.space(space) else {
            return Vec::new();
        };
        let prefix = format!("{}/", dir.trim_matches('/'));
        s.files()
            .iter()
            .filter_map(|f| {
                let name = f.versions.first()?.name.strip_prefix(&prefix)?.to_string();
                let bytes = self.bytes(space, f)?;
                Some((name, bytes))
            })
            .collect()
    }

    /// The operations of the DID log in the identity space, in the order
    /// they were written: at a fork between operations of the same
    /// priority, the one seen first stands.
    fn identity_ops(&self, space: Hash) -> Vec<DidOp> {
        let Some(s) = self.node.space(space) else {
            return Vec::new();
        };
        let prefix = format!("{}/", fileos_id::OPS.trim_matches('/'));
        let mut ops: Vec<(u64, DidOp)> = s
            .files()
            .iter()
            .filter_map(|f| {
                let version = f.versions.first()?;
                let name = version.name.strip_prefix(&prefix)?;
                let op = DidOp::from_bytes(&self.bytes(space, f)?).ok()?;
                (op.hash().to_string() == name).then_some((version.time, op))
            })
            .collect();
        ops.sort_by_key(|(time, _)| *time);
        ops.into_iter().map(|(_, op)| op).collect()
    }

    /// The operations of the DID log of `did`: the ones in `space`, and
    /// the ones that peers showed.
    pub(super) fn did_ops(&self, space: Hash, did: &str) -> Vec<DidOp> {
        let mut ops = self.identity_ops(space);
        if let Ok(hash) = fileos_id::did_hash(did) {
            for bytes in self.node.peer_ops(hash) {
                if let Ok(op) = DidOp::from_bytes(&bytes.0)
                    && !ops.contains(&op)
                {
                    ops.push(op);
                }
            }
        }
        ops
    }

    /// The DID and the state now of the identity whose log is in `space`:
    /// the one whose state named this space at some point, when its signing
    /// key owned it. The state now may name another space, when the
    /// identity moved to a new signing key.
    fn resolve_identity(&self, space: Hash) -> Option<(String, State)> {
        let owner = self.node.space(space)?.owner();
        let ops = self.identity_ops(space);
        fileos_id::dids(&ops).into_iter().find_map(|did| {
            let ops = self.did_ops(space, &did);
            let line = fileos_id::line(&did, &ops).ok()?;
            let named = line.iter().any(|step| {
                step.state.as_ref().is_some_and(|s| {
                    s.space() == Some(space) && s.signing_key().map(Principal::Key) == Some(owner)
                })
            });
            let state = line.last()?.state.clone()?;
            named.then_some((did, state))
        })
    }

    /// The DID, the signing key and the space of the identity, when this
    /// node holds the signing key.
    pub(super) fn held_identity(&self) -> Result<(String, SecretKey, Hash), Error> {
        let none =
            || Error::denied("this node does not hold the signing key of an identity".into());
        let signing = self.signing_key.clone().ok_or_else(none)?;
        let space = self.identity_space().ok_or_else(none)?;
        let (did, state) = self.resolve_identity(space).ok_or_else(none)?;
        if state.signing_key() != Some(signing.public()) || state.space() != Some(space) {
            return Err(if self.rotation_key.is_some() {
                Error::denied(
                    "this node does not hold the signing key of the identity: make a new one \
                     here with `fileos identity new-signing-key`"
                        .into(),
                )
            } else {
                none()
            });
        }
        Ok((did, signing, space))
    }

    /// Moves the identity to a new signing key, held by this node (`me`),
    /// and a new identity space that it owns. `signer` is a rotation key;
    /// `change` makes more changes to the state. Gives the new space.
    fn move_identity(
        &mut self,
        me: PublicKey,
        signer: &SecretKey,
        change: &dyn Fn(&mut State) -> Result<(), Error>,
        changed: &Changed,
    ) -> Result<Hash, Error> {
        let none = || Error::invalid("this node has no identity".into());
        let space = self.identity_space().ok_or_else(none)?;
        let (did, _) = self.resolve_identity(space).ok_or_else(none)?;
        let ops = self.did_ops(space, &did);
        // Check first, so that nothing is made when the key may not do this.
        fileos_id::next_op(&did, &ops, signer, &|s: &mut State| {
            change(s)?;
            s.set_signing_key(signer.public());
            Ok(())
        })?;
        let mut nodes = self.identity(me).map(|i| i.nodes).unwrap_or_default();
        if !nodes.contains(&me) {
            nodes.push(me);
        }
        let old_signing = self.signing_key.clone();
        let signing = SecretKey::from_seed(&fileos_store::random_seed()?);
        self.signing_key = Some(signing.clone());
        self.node.add_key(signing.clone());
        // The new key is kept on disk only when the new space is ready, so
        // that a failure here does not lose the old key.
        let fill = || -> Result<(Hash, Vec<DidOp>, Option<NodeCert>), Error> {
            let (new, step) = self.node.create_as(&signing, (self.clock)());
            self.process(step, changed)?;
            let op = fileos_id::next_op(&did, &ops, signer, &|s: &mut State| {
                change(s)?;
                s.set_signing_key(signing.public());
                s.set_space(new);
                Ok(())
            })?;
            // Only the line that wins goes into the new space. An operation that
            // lost never wins later, and leaving it out keeps a thief's
            // operation from coming before the real one there.
            let line = fileos_id::line(&did, &ops)?;
            let mut all: Vec<DidOp> = line
                .iter()
                .filter_map(|step| ops.iter().find(|o| o.hash() == step.hash).cloned())
                .collect();
            all.push(op.clone());
            for o in &all {
                let name = fileos_id::op_path(o);
                self.put_name(
                    Some(&signing),
                    new,
                    name.trim_start_matches('/'),
                    &o.to_bytes(),
                    changed,
                )?;
            }
            let mut my_cert = None;
            for node in nodes {
                let cert = NodeCert::sign(&did, &signing, node);
                let name = fileos_id::node_path(node);
                self.put_name(
                    Some(&signing),
                    new,
                    name.trim_start_matches('/'),
                    &cert.to_bytes(),
                    changed,
                )?;
                if node == me {
                    my_cert = Some(cert);
                }
                if node != signing.public() {
                    self.write(
                        Some(&signing),
                        new,
                        vec![Act::Give {
                            to: Principal::Key(node),
                            effect: fileos_dir::Effect::Allow,
                            permissions: READ.to_vec(),
                            on: fileos_dir::Resource::Node(Id {
                                entry: new,
                                index: 0,
                            }),
                        }],
                        changed,
                    )?;
                }
            }
            let mut more = self.files_in(space, fileos_id::REVOKED);
            for (name, _) in &mut more {
                *name = format!("{}/{name}", fileos_id::REVOKED.trim_start_matches('/'));
            }
            for file in [fileos_id::HOME, crate::RENDEZVOUS_FILE] {
                let name = file.trim_start_matches('/');
                if let Some(bytes) = self.read_name(space, name) {
                    more.push((name.to_string(), bytes));
                }
            }
            for (name, bytes) in more {
                self.put_name(Some(&signing), new, &name, &bytes, changed)?;
            }
            // The nodes that still read the old space learn of the move there,
            // when this node held the old key. Others learn of it from peers.
            if let Some(old) = &old_signing
                && self.node.space(space).map(|s| s.owner()) == Some(Principal::Key(old.public()))
            {
                let name = fileos_id::op_path(&op);
                let _ = self.put_name(
                    Some(old),
                    space,
                    name.trim_start_matches('/'),
                    &op.to_bytes(),
                    changed,
                );
            }
            Ok((new, all, my_cert))
        };
        let (new, all, my_cert) = match fill() {
            Ok(done) => done,
            Err(e) => {
                self.signing_key = old_signing;
                return Err(e);
            }
        };
        self.store.replace_identity_key("signing", &signing)?;
        // This node shows its new certificate first, so that it may write
        // into the home space of the identity, then it mounts the new space.
        if let Some(cert) = my_cert {
            let ops = all
                .iter()
                .map(|o| fileos_core::Bytes(o.to_bytes()))
                .collect();
            let step = self
                .node
                .set_identity(ops, fileos_core::Bytes(cert.to_bytes()))?;
            self.process(step, changed)?;
        }
        let home = self.home;
        self.put_name(
            None,
            home,
            &format!("{MOUNTS}{}", clean(IDENTITY_AT)),
            new.to_string().as_bytes(),
            changed,
        )?;
        self.identity_moved = None;
        self.update_proof(changed)?;
        self.log(format!(
            "the identity moved to a new signing key and space {new}"
        ));
        Ok(new)
    }

    /// When the DID log names another identity space than the one that is
    /// mounted (the identity has a new signing key), gets that space and,
    /// once it is here, mounts it in place of the old one.
    pub(super) fn follow_identity_move(&mut self, changed: &Changed) -> Result<(), Error> {
        let Some(mounted) = self.mounted_identity_space() else {
            return Ok(());
        };
        let Some((_, state)) = self.resolve_identity(mounted) else {
            return Ok(());
        };
        let Some(new) = state.space().filter(|new| *new != mounted) else {
            return Ok(());
        };
        if self.identity_moved != Some((mounted, new)) {
            self.identity_moved = Some((mounted, new));
            self.log(format!("the identity moved to the space {new}"));
        }
        if self.node.space(new).is_none() {
            if !self.node.wanted().any(|w| *w == new) {
                let step = self.node.follow(new);
                self.process(step, changed)?;
            }
            return Ok(());
        }
        let home = self.home;
        let name = format!("{MOUNTS}{}", clean(IDENTITY_AT));
        if let Err(e) = self.put_name(None, home, &name, new.to_string().as_bytes(), changed) {
            // Not a node of the identity with the new key yet: try later.
            tracing::debug!("cannot mount the new identity space yet: {e}");
        }
        Ok(())
    }

    /// Puts the certificate of `node` into the identity space, and lets the
    /// node read and keep the space.
    fn add_node(
        &mut self,
        did: &str,
        signing: &SecretKey,
        node: PublicKey,
        changed: &Changed,
    ) -> Result<(), Error> {
        let cert = NodeCert::sign(did, signing, node);
        let path = format!("{IDENTITY_AT}{}", fileos_id::node_path(node));
        self.put(Some(signing), &path, &cert.to_bytes(), changed)?;
        if node == signing.public() {
            return Ok(());
        }
        self.grant(
            Some(signing),
            IDENTITY_AT,
            Principal::Key(node),
            &READ,
            changed,
        )
        .map(drop)
    }

    /// The identity of this node. Which nodes belong to it is a fact: the
    /// kernel checks the DID log and the certificates.
    pub(super) fn identity(&self, me: PublicKey) -> Option<Identity> {
        let space = self.identity_space()?;
        let holds = |key: &Option<SecretKey>, keys: &[PublicKey]| {
            key.as_ref().is_some_and(|k| keys.contains(&k.public()))
        };
        let Some((did, state)) = self.resolve_identity(space) else {
            return Some(Identity {
                did: None,
                space,
                rotation_keys: Vec::new(),
                signing_key: None,
                also_known_as: Vec::new(),
                holds_rotation_key: false,
                holds_signing_key: false,
                nodes: Vec::new(),
                rendezvous: Vec::new(),
                addresses: Vec::new(),
                link: None,
            });
        };
        let signing = state.signing_key();
        let nodes = self
            .files_in(space, fileos_id::NODES)
            .into_iter()
            .filter_map(|(name, bytes)| {
                let cert = NodeCert::from_bytes(&bytes).ok()?;
                (cert.did == did
                    && signing.is_some_and(|key| cert.verify(key))
                    && cert.node.to_string() == name)
                    .then_some(cert.node)
            })
            .collect::<Vec<_>>();
        // Other nodes find this one by its addresses only if it is one of
        // the nodes of the identity.
        let hints = if nodes.contains(&me) {
            let mut hints = self.own_addresses();
            hints.extend(self.rendezvous_list());
            hints
        } else {
            Vec::new()
        };
        Some(Identity {
            link: Some(
                Link {
                    did: did.clone(),
                    hints,
                }
                .to_string(),
            ),
            did: Some(did),
            space,
            holds_rotation_key: holds(
                &self.rotation_key,
                &state.rotation_keys().unwrap_or_default(),
            ),
            holds_signing_key: holds(&self.signing_key, &signing.into_iter().collect::<Vec<_>>()),
            signing_key: signing.map(fileos_id::did_key),
            rotation_keys: state.rotation_keys,
            also_known_as: state.also_known_as,
            addresses: self
                .node
                .addresses()
                .into_iter()
                .filter(|(n, _, _)| nodes.contains(n))
                .map(|(n, addrs, _)| (n, addrs))
                .collect(),
            rendezvous: self.rendezvous_list(),
            nodes,
        })
    }

    /// Signs the addresses of this node and sends them to the other nodes
    /// of its identity: when they changed, or when the last record is an
    /// hour old (a record is good for a day).
    pub(super) fn publish_addresses(&mut self, changed: &Changed) {
        let now = (self.clock)();
        let addrs = self.own_addresses();
        if addrs.is_empty()
            || self.addresses_sent.as_ref().is_some_and(|(sent, at)| {
                *sent == addrs && now.saturating_sub(*at) < ADDRESS_REFRESH
            })
        {
            return;
        }
        let record = match fileos_id::address::AddressRecord::sign(
            &self.key,
            addrs.clone(),
            now,
            now + ADDRESS_LIFETIME,
        ) {
            Ok(record) => record,
            Err(e) => {
                tracing::warn!("could not sign the addresses of this node: {e}");
                return;
            }
        };
        match self
            .node
            .set_addresses(fileos_core::Bytes(record.to_bytes()), now)
        {
            Ok(step) => {
                // Only a node of an identity keeps its own record.
                if self
                    .node
                    .addresses()
                    .iter()
                    .any(|(n, _, _)| *n == self.key.public())
                {
                    self.addresses_sent = Some((addrs, now));
                    self.own_record = Some(record);
                }
                if let Err(e) = self.process(step, changed) {
                    tracing::warn!("could not send the addresses of this node: {e}");
                }
            }
            Err(e) => tracing::warn!("could not keep the addresses of this node: {e}"),
        }
    }

    /// The addresses to put in this node's address record, the best
    /// first: addresses that other machines can reach before the ones of
    /// this machine only.
    pub(super) fn own_addresses(&self) -> Vec<String> {
        let local = |a: &String| a.starts_with("/ip4/127.") || a.starts_with("/ip6/::1/");
        let mut addrs: Vec<String> = self
            .listening
            .iter()
            .filter(|a| !local(a))
            .cloned()
            .collect();
        addrs.extend(self.listening.iter().filter(|a| local(a)).cloned());
        addrs.truncate(fileos_id::address::MAX_ADDRS);
        addrs
    }

    /// When this node is a node of its identity, tells the kernel, so that a
    /// grant to the identity is a grant to this node too.
    pub(super) fn update_proof(&mut self, changed: &Changed) -> Result<(), Error> {
        self.follow_identity_move(changed)?;
        let Some(space) = self.identity_space() else {
            return Ok(());
        };
        let revocations: Vec<fileos_core::Bytes> = self
            .files_in(space, fileos_id::REVOKED)
            .into_iter()
            .map(|(_, bytes)| fileos_core::Bytes(bytes))
            .collect();
        if !revocations.is_empty() {
            let step = self.node.add_revocations(revocations);
            self.process(step, changed)?;
        }
        let me = self.key.public().to_string();
        let ops: Vec<fileos_core::Bytes> = self
            .identity_ops(space)
            .iter()
            .map(|op| fileos_core::Bytes(op.to_bytes()))
            .collect();
        let Some(cert) = self
            .files_in(space, fileos_id::NODES)
            .into_iter()
            .find(|(name, _)| *name == me)
            .map(|(_, bytes)| fileos_core::Bytes(bytes))
        else {
            return Ok(());
        };
        match self.node.set_identity(ops, cert) {
            Ok(step) => self.process(step, changed)?,
            // Not a good certificate (yet, or any more): nothing to show.
            Err(_) => return Ok(()),
        }
        self.use_identity_home(changed)
    }

    /// The bytes of the file `name` in a space, if this node can read it.
    pub(super) fn read_name(&self, space: Hash, name: &str) -> Option<Vec<u8>> {
        let s = self.node.space(space)?;
        let file = s.find(name).into_iter().next()?;
        self.bytes(space, &file)
    }

    /// The home space of the identity, as its identity space names it.
    pub(super) fn identity_home(&self) -> Option<Hash> {
        let space = self.identity_space()?;
        let name = fileos_id::HOME.trim_start_matches('/');
        String::from_utf8(self.read_name(space, name)?)
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// The identity of this node, as a principal.
    pub(super) fn identity_principal(&self) -> Option<Principal> {
        let did = self.identity(self.key.public())?.did?;
        fileos_id::did_hash(&did).ok().map(Principal::Identity)
    }

    /// Uses the home space of the identity as this node's home, once it is
    /// here: the mounts, views and apps of this node that it does not have
    /// yet go into it, and the node follows what it mounts.
    pub(super) fn use_identity_home(&mut self, changed: &Changed) -> Result<(), Error> {
        let Some(target) = self.identity_home() else {
            return Ok(());
        };
        if target == self.home {
            // Apps of this node that did not move yet, such as when the seed
            // of app keys was not here.
            self.move_apps(changed);
            return Ok(());
        }
        if self.node.space(target).is_none() {
            let step = self.node.follow(target);
            return self.process(step, changed);
        }
        let old = self.home;
        let ours: Vec<(String, Vec<u8>)> = self
            .node
            .space(old)
            .map(Space::files)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| Some((f.versions.first()?.name.clone(), self.bytes(old, f)?)))
            // What belongs to apps moves with the apps (see `move_apps`).
            .filter(|(name, _)| !app_file(name))
            .collect();
        // The names in the home space of the identity, and if this node can
        // read them yet.
        let theirs: BTreeMap<String, bool> = self
            .node
            .space(target)
            .map(Space::files)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| {
                let name = f.versions.first()?.name.clone();
                Some((name, self.bytes(target, f).is_some()))
            })
            .collect();
        // What this node has must not go away for a while: when the home
        // space of the identity has a name too (such as the mount of the
        // identity space) but its content or key is not here yet, wait.
        if let Some((name, _)) = ours.iter().find(|(n, _)| theirs.get(n) == Some(&false)) {
            tracing::debug!("the home space of the identity cannot read {name} yet");
            return Ok(());
        }
        self.home = target;
        for (name, bytes) in ours {
            if theirs.contains_key(&name) {
                continue;
            }
            if let Err(e) = self.put_name(None, target, &name, &bytes, changed) {
                // Not a node of the identity in that space yet: try later.
                self.home = old;
                tracing::debug!("the home space of the identity is not ready: {e}");
                return Ok(());
            }
        }
        // The apps of this node move over with their data and grants.
        self.move_apps(changed);
        self.follow_mounts(changed)?;
        self.log("this node now uses the home space of its identity".into());
        Ok(())
    }

    /// Follows the mounts of the home space that are not here: mounts that
    /// another node of the person made, or that could not be read before
    /// their keys or content came.
    pub(super) fn follow_mounts(&mut self, changed: &Changed) -> Result<(), Error> {
        let missing: Vec<Hash> = self
            .mounts()
            .into_iter()
            .map(|(_, id)| id)
            .filter(|id| self.node.space(*id).is_none() && !self.node.wanted().any(|w| w == id))
            .collect();
        for id in missing {
            let step = self.node.follow(id);
            self.process(step, changed)?;
        }
        Ok(())
    }

    /// The key all app keys come from: a seed in the home space of the
    /// identity, so an app has the same key on every node of the person;
    /// or, with no identity, one that comes from the node key.
    pub(super) fn apps_root(&self) -> SecretKey {
        if self.home != self.node_home
            && let Some(seed) = self.read_name(self.home, APP_SEED)
            && let Ok(seed) = <[u8; 32]>::try_from(seed)
        {
            return SecretKey::from_seed(&seed);
        }
        self.key.derive("apps")
    }
}

/// What a check of a domain name found.
#[derive(Clone, Debug)]
pub struct NameCheck {
    pub lookup: crate::names::NameLookup,
    /// The DID log of the DID that the domain points to has the name: `None`
    /// when this node does not have that log.
    pub back: Option<bool>,
}

impl NameCheck {
    /// Both point to each other.
    pub fn good(&self) -> bool {
        self.lookup.did().is_some() && self.back == Some(true)
    }
}

impl fmt::Display for NameCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let l = &self.lookup;
        let none = "(none)".to_string();
        writeln!(f, "name     {}", l.domain)?;
        writeln!(
            f,
            "dns      {} (TXT at {})",
            l.dns.as_ref().unwrap_or(&none),
            fileos_id::name::txt_name(&l.domain)
        )?;
        writeln!(
            f,
            "web      {} (https://{}{})",
            l.web.as_ref().unwrap_or(&none),
            l.domain,
            fileos_id::name::WELL_KNOWN
        )?;
        match (l.did(), self.back) {
            (None, _) if l.dns.is_some() && l.web.is_some() => {
                writeln!(f, "did      (DNS and the web name different DIDs)")?;
            }
            (None, _) => writeln!(f, "did      (the name points to no DID)")?,
            (Some(did), back) => {
                writeln!(f, "did      {did}")?;
                let back = match back {
                    Some(true) => "yes".to_string(),
                    Some(false) => {
                        format!("no: the DID log has no {}", fileos_id::name::aka(&l.domain))
                    }
                    None => "unknown: this node does not have the DID log of that DID".into(),
                };
                writeln!(f, "back     {back}")?;
            }
        }
        for e in &l.errors {
            writeln!(f, "error    {e}")?;
        }
        writeln!(f, "good     {}", if self.good() { "yes" } else { "no" })
    }
}

/// Reads a public key: a `did:key`, or a node key in hex.
///
/// # Errors
///
/// When the text is neither.
pub fn parse_key(text: &str) -> Result<PublicKey, Error> {
    if text.starts_with("did:key:") {
        return fileos_id::parse_did_key(text);
    }
    text.parse()
}

/// Says if a file of the home space belongs to an app: the mount of its
/// files or its data, or a mount in its view.
fn app_file(name: &str) -> bool {
    [".mounts/apps/", ".mounts/.appdata/", ".views/"]
        .iter()
        .any(|p| name.starts_with(p))
}

/// Reads a principal: a node or app key in hex, or a `did:fileos` DID for a
/// person and all their nodes.
///
/// # Errors
///
/// When the text is neither.
pub fn parse_principal(text: &str) -> Result<Principal, Error> {
    if text.starts_with("did:") {
        return fileos_id::did_hash(text).map(Principal::Identity);
    }
    text.parse().map(Principal::Key)
}
impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        match &self.did {
            Some(did) => {
                let _ = writeln!(out, "did      {did}");
            }
            None => {
                let _ = writeln!(
                    out,
                    "did      (waiting for the identity space: the node that holds the \
                     signing key must add this node, and be connected)"
                );
            }
        }
        let _ = writeln!(out, "space    {}", self.space);
        if let Some(link) = &self.link {
            let _ = writeln!(out, "link     {link}");
        }
        for name in &self.also_known_as {
            let _ = writeln!(out, "aka      {name}");
        }
        for (i, key) in self.rotation_keys.iter().enumerate() {
            let _ = writeln!(out, "rotation {key} (priority {})", i + 1);
        }
        if let Some(key) = &self.signing_key {
            let _ = writeln!(out, "signing  {key}");
        }
        if self.holds_rotation_key {
            let _ = writeln!(out, "         this node holds a rotation key");
        }
        if self.holds_signing_key {
            let _ = writeln!(out, "         this node holds the signing key");
        }
        for node in &self.nodes {
            let _ = writeln!(out, "node     {node}");
            for (_, addrs) in self.addresses.iter().filter(|(n, _)| n == node) {
                for addr in addrs {
                    let _ = writeln!(out, "         at {addr}");
                }
            }
        }
        for addr in &self.rendezvous {
            let _ = writeln!(out, "meet     {addr}");
        }
        f.write_str(&out)
    }
}
