// SPDX-License-Identifier: AGPL-3.0-only

//! The roles of a node in a tree: the authority, a device and a copy.
//!
//! Each one is sans-IO: it gets messages, time and content
//! from the host, and gives back a [`Step`] of what to send, what to write
//! to the journal, and what happened.
//!
//! Built now: the constructors and what a role holds. The work of each
//! role panics with "not built yet" until its package builds it: the
//! authority in D3, the client in D4, the replica in D7.

use fileos_content::Contents;
use fileos_core::{Hash, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::entry::{Act, Change, Pos, Principal, Retention};
use crate::journal::Record;
use crate::msg::{Msg, Peer};
use crate::not_built;
use crate::outcome::{Effects, Refusal};
use crate::state::State;

/// What a role gives back from one call.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Step {
    /// Messages to send.
    pub out: Vec<(Peer, Msg)>,
    /// Records to write to the journal. The authority sends answers and
    /// feeds only after the host says they are on disk
    /// ([`Authority::persisted`]).
    pub persist: Vec<Record>,
    pub events: Vec<Event>,
}

/// Something that happened, for the host.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// A change was taken.
    Taken { pos: Pos, effects: Effects },
    /// A change of this device was refused. The client keeps it with its
    /// reason.
    Refused { change: Change, reason: Refusal },
    /// The authority's chain does not follow what this node had: a fork or
    /// a rollback.
    Fork { at: Pos },
    /// The offline queue of a device is large.
    QueueLarge { changes: usize, bytes: u64 },
}

/// The limits of the authority (a policy, with defaults).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuthorityPolicy {
    /// Outcomes kept for each device, so a change sent again gets the same
    /// answer.
    pub outcomes_kept: usize,
    /// Bytes of chunks kept for changes that wait for more content.
    pub staging_bytes: u64,
    /// How long such chunks are kept, in milliseconds.
    pub staging_ms: u64,
    /// A feed can go back this far in time (ms) or in bytes of journal;
    /// past it, a reader gets a listing.
    pub feed_window_ms: u64,
    pub feed_window_bytes: u64,
}

impl Default for AuthorityPolicy {
    fn default() -> Self {
        Self {
            outcomes_kept: 1024,
            staging_bytes: 1 << 30,
            staging_ms: 60 * 60 * 1000,
            feed_window_ms: 30 * 24 * 60 * 60 * 1000,
            feed_window_bytes: 1 << 30,
        }
    }
}

/// The authority: it judges changes, keeps the journal and sends feeds.
#[derive(Debug)]
pub struct Authority {
    state: State,
    tail: Vec<Record>,
    key: SecretKey,
    policy: AuthorityPolicy,
}

impl Authority {
    /// The authority with the state of its newest snapshot and the records
    /// after it.
    pub fn new(state: State, tail: Vec<Record>, key: SecretKey, policy: AuthorityPolicy) -> Self {
        Self {
            state,
            tail,
            key,
            policy,
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The node key of the authority, which signs batch heads.
    pub fn public(&self) -> PublicKey {
        self.key.public()
    }

    pub fn policy(&self) -> &AuthorityPolicy {
        &self.policy
    }

    /// The records after the snapshot, which are not cut yet.
    pub fn tail(&self) -> &[Record] {
        &self.tail
    }

    /// Changes from a device on the line `from`.
    ///
    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn submit(
        &mut self,
        from: Peer,
        changes: Vec<Change>,
        now: u64,
        contents: &dyn Contents,
    ) -> Step {
        let _ = (from, changes, now, contents);
        not_built("Authority::submit (D3)")
    }

    /// The host wrote the records up to `upto` to disk: answers and feeds
    /// for them can go out.
    ///
    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn persisted(&mut self, upto: Pos) -> Step {
        let _ = upto;
        not_built("Authority::persisted (D3)")
    }

    /// A line is open to `peer`, who proved to be `who`.
    ///
    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn connected(&mut self, peer: Peer, who: Principal) {
        let _ = (peer, who);
        not_built("Authority::connected (D3)");
    }

    /// The line to `peer` is closed.
    ///
    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn gone(&mut self, peer: Peer) {
        let _ = peer;
        not_built("Authority::gone (D3)");
    }

    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn receive(&mut self, from: Peer, msg: Msg, now: u64, contents: &dyn Contents) -> Step {
        let _ = (from, msg, now, contents);
        not_built("Authority::receive (D3)")
    }

    /// Time goes on: retention, limits and the journal cut.
    ///
    /// # Panics
    ///
    /// Always, until package D3 builds it.
    pub fn tick(&mut self, now: u64) -> Step {
        let _ = now;
        not_built("Authority::tick (D3)")
    }
}

/// What a device keeps of its client over a restart: in the store of a
/// node, or in `IndexedDB` in a browser.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct ClientSave {
    /// The newest number this device used.
    pub number: u64,
    /// Changes that wait for the authority, in number order.
    pub pending: Vec<Change>,
    /// Changes the authority refused, with the reason.
    pub refused: Vec<(Change, Refusal)>,
}

/// A device: it shows its own changes at once, keeps them in a line while
/// offline, and sends them to the authority.
#[derive(Debug)]
pub struct Client {
    key: SecretKey,
    tree: Hash,
    saved: ClientSave,
    shown: State,
}

impl Client {
    pub fn new(key: SecretKey, tree: Hash, saved: Option<ClientSave>) -> Self {
        Self {
            key,
            tree,
            saved: saved.unwrap_or_default(),
            shown: State::new(),
        }
    }

    pub fn tree(&self) -> Hash {
        self.tree
    }

    pub fn public(&self) -> PublicKey {
        self.key.public()
    }

    /// Signs a change with the next number, and shows it at once.
    ///
    /// # Panics
    ///
    /// Always, until package D4 builds it.
    pub fn write(&mut self, acts: Vec<Act>, now: u64) -> (Change, Step) {
        let _ = (acts, now);
        not_built("Client::write (D4)")
    }

    /// # Panics
    ///
    /// Always, until package D4 builds it.
    pub fn receive(&mut self, msg: Msg, now: u64) -> Step {
        let _ = (msg, now);
        not_built("Client::receive (D4)")
    }

    /// What the device shows: the state from the authority, with its own
    /// changes that wait.
    pub fn shown(&self) -> &State {
        &self.shown
    }

    pub fn pending(&self) -> &[Change] {
        &self.saved.pending
    }

    pub fn refused(&self) -> &[(Change, Refusal)] {
        &self.saved.refused
    }

    pub fn save(&self) -> ClientSave {
        self.saved.clone()
    }
}

/// A copy: it follows the journal of the authority, checks the chain, and
/// keeps history by its own retention. A copy that is not trusted gets only
/// sealed data.
#[derive(Debug)]
pub struct Replica {
    tree: Hash,
    authority: PublicKey,
    keep: Retention,
    sealed: bool,
}

impl Replica {
    pub fn new(tree: Hash, authority: PublicKey, keep: Retention, sealed: bool) -> Self {
        Self {
            tree,
            authority,
            keep,
            sealed,
        }
    }

    pub fn tree(&self) -> Hash {
        self.tree
    }

    pub fn authority(&self) -> PublicKey {
        self.authority
    }

    pub fn keep(&self) -> Retention {
        self.keep
    }

    pub fn sealed(&self) -> bool {
        self.sealed
    }

    /// # Panics
    ///
    /// Always, until package D7 builds it.
    pub fn receive(&mut self, msg: Msg, now: u64) -> Step {
        let _ = (msg, now);
        not_built("Replica::receive (D7)")
    }

    /// # Panics
    ///
    /// Always, until package D7 builds it.
    pub fn tick(&mut self, now: u64) -> Step {
        let _ = now;
        not_built("Replica::tick (D7)")
    }
}
