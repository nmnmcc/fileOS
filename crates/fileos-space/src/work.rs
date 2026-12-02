// SPDX-License-Identifier: AGPL-3.0-only

//! Where the events of apps are handled, with no I/O.
//!
//! Each event of an app has an ordered list of nodes that may handle it.
//! The first node in the list that is online handles the event. The k-th
//! node waits k × T after it sees the event, and takes it over when it sees
//! no "done" mark in that time. A node that works on a long job sends
//! heartbeats, so that the others wait longer. When no node in the list is
//! online, the event waits: a node of the list handles it when it comes
//! back and sees the event.
//!
//! The host gives the time, the nodes that are online and the "done" marks
//! that it has; [`Work`] says what to run and when. Every node works out the
//! same ID for the same event ([`change_id`], [`schedule_id`]), so a "done"
//! mark from one node stops the others.

use std::collections::{BTreeMap, BTreeSet};

use fileos_core::{Error, Hash, PublicKey};
use serde::{Deserialize, Serialize};

use crate::Id;

/// The kinds of event, each with its own list of nodes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    /// An HTTP request for the app's origin.
    Fetch,
    /// A change to a file that the app watches.
    Change,
    /// A time in the app's schedules.
    Schedule,
}

impl Kind {
    /// Every kind, in order.
    pub const ALL: [Kind; 3] = [Kind::Fetch, Kind::Change, Kind::Schedule];

    /// The name of the kind, as people write it.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Fetch => "fetch",
            Kind::Change => "change",
            Kind::Schedule => "schedule",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Kind {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Kind::ALL
            .into_iter()
            .find(|k| k.name() == text)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "{text:?} is not a kind of event: give fetch, change or schedule"
                ))
            })
    }
}

/// The ID of a change event.
///
/// It is made from the app, the path it is told of, and the newest versions
/// of the file ([`crate::Space::heads_of`]). It does not have the kind of
/// change: a node that gets two changes in one batch sees only
/// the second, and must work out the same ID for it as a node that saw both.
pub fn change_id(app: &str, space: Hash, path: &str, heads: &[Id]) -> Hash {
    let mut heads = heads.to_vec();
    heads.sort();
    heads.dedup();
    Hash::of_value(&("fileos/change", app, space, path, heads))
}

/// The ID of a schedule event: the app, the schedule and the time slot.
pub fn schedule_id(app: &str, schedule: &str, slot: u64) -> Hash {
    Hash::of_value(&("fileos/schedule", app, schedule, slot))
}

/// The next time slot of a schedule: slot `n` ends at `n × period`
/// milliseconds after 1970. It is always after `last`, the slot run last,
/// so a clock that goes back never runs one slot two times.
pub fn next_slot(now: u64, period: u64, last: u64) -> u64 {
    (now / period.max(1) + 1).max(last + 1)
}

/// The list of nodes for an event when the person has set none (a policy,
/// with a default):
///
/// - `fetch`: only the node that got the request, because it is fastest and
///   works offline;
/// - `change` and `schedule`: the nodes that are always on first, then the
///   others, each group in the order of their keys.
pub fn default_list(
    kind: Kind,
    here: PublicKey,
    nodes: &[PublicKey],
    always_on: &BTreeSet<PublicKey>,
) -> Vec<PublicKey> {
    if kind == Kind::Fetch {
        return vec![here];
    }
    let mut all: BTreeSet<PublicKey> = nodes.iter().copied().collect();
    all.insert(here);
    let (mut list, rest): (Vec<PublicKey>, Vec<PublicKey>) =
        all.into_iter().partition(|k| always_on.contains(k));
    list.extend(rest);
    list
}

/// Reads a list of nodes: node keys, one on each line or with commas or
/// spaces between them.
///
/// # Errors
///
/// When a part is not a node key, or a key is in the list two times.
pub fn parse_list(text: &str) -> Result<Vec<PublicKey>, Error> {
    let mut list = Vec::new();
    for part in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
    {
        let key: PublicKey = part
            .parse()
            .map_err(|e: Error| e.context(format!("{part:?} is not a node key")))?;
        if list.contains(&key) {
            return Err(Error::invalid(format!("{part} is in the list two times")));
        }
        list.push(key);
    }
    Ok(list)
}

/// A list of nodes as text: one key on each line.
pub fn list_text(list: &[PublicKey]) -> String {
    list.iter().map(|k| format!("{k}\n")).collect()
}

/// The place of `me` among the nodes of `list` that are online: 0 when no
/// online node comes before it. `None` when `me` is not in the list, so
/// this node never handles the event.
pub fn rank(list: &[PublicKey], me: PublicKey, online: &BTreeSet<PublicKey>) -> Option<usize> {
    let at = list.iter().position(|k| *k == me)?;
    Some(list[..at].iter().filter(|k| online.contains(k)).count())
}

/// Where an HTTP request goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// This node handles it.
    Here,
    /// Send it to this node, and send its answer back.
    To(PublicKey),
    /// No node in the list is online. A request cannot wait, so it fails.
    NoNode,
}

/// Where a request goes: here when this node is in the list, or else the
/// first node in the list that is online.
pub fn route(list: &[PublicKey], me: PublicKey, online: &BTreeSet<PublicKey>) -> Route {
    if list.contains(&me) {
        return Route::Here;
    }
    list.iter()
        .find(|k| online.contains(k))
        .map_or(Route::NoNode, |k| Route::To(*k))
}

/// An event, as the host gives it to [`Work`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Job {
    /// The ID that every node works out for the event.
    pub id: Hash,
    /// The app, by its ID.
    pub app: String,
    pub kind: Kind,
    /// What the event is about: the path in the app's view for a change,
    /// the name for a schedule.
    pub what: String,
    /// The nodes that may handle it, in order.
    pub list: Vec<PublicKey>,
}

/// What [`Work::seen`] says about a new event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Next {
    /// Run it now.
    Run,
    /// It waits until this time: another node comes first.
    Wait(u64),
    /// This node is not in the list, or it has the event already.
    Nothing,
}

#[derive(Clone, Debug)]
struct Waiting {
    job: Job,
    rank: usize,
    /// When this node saw the event.
    since: u64,
    until: u64,
}

/// The events that this node waits on, and the ones it works on now.
///
/// It keeps no more than [`Work::MAX_WAITING`] events: when there are
/// more, the one that waits longest goes, and other nodes of the list
/// handle it.
#[derive(Clone, Debug)]
pub struct Work {
    me: PublicKey,
    /// T: how long each node waits for the one before it, in milliseconds.
    wait: u64,
    waiting: BTreeMap<Hash, Waiting>,
    running: BTreeSet<Hash>,
    /// Heartbeats for events that this node has not seen yet, with the time
    /// until which the other node works: the node that handles an event
    /// may see it and send a heartbeat before this node sees it.
    early: BTreeMap<Hash, u64>,
}

impl Work {
    /// The most events that wait at one time.
    pub const MAX_WAITING: usize = 10_000;
    /// The most heartbeats for events not seen yet that are kept.
    pub const MAX_EARLY: usize = 1_000;

    /// `wait` is T, in milliseconds.
    pub fn new(me: PublicKey, wait: u64) -> Self {
        Self {
            me,
            wait,
            waiting: BTreeMap::new(),
            running: BTreeSet::new(),
            early: BTreeMap::new(),
        }
    }

    /// T, in milliseconds.
    pub fn wait(&self) -> u64 {
        self.wait
    }

    /// The node sees an event at `now`. `done` says that a "done" mark for
    /// it is here already.
    pub fn seen(&mut self, job: Job, online: &BTreeSet<PublicKey>, done: bool, now: u64) -> Next {
        if done || self.running.contains(&job.id) || self.waiting.contains_key(&job.id) {
            return Next::Nothing;
        }
        let Some(rank) = rank(&job.list, self.me, online) else {
            return Next::Nothing;
        };
        if rank == 0 {
            self.running.insert(job.id);
            return Next::Run;
        }
        let turn = self.wait.saturating_mul(rank as u64);
        let mut until = now.saturating_add(turn);
        // Another node said it works on this event before this node saw it.
        if let Some(busy) = self.early.remove(&job.id) {
            until = until.max(busy.saturating_add(turn));
        }
        if self.waiting.len() >= Self::MAX_WAITING
            && let Some(oldest) = self
                .waiting
                .iter()
                .min_by_key(|(_, w)| w.since)
                .map(|(id, _)| *id)
        {
            self.waiting.remove(&oldest);
        }
        self.waiting.insert(
            job.id,
            Waiting {
                job,
                rank,
                since: now,
                until,
            },
        );
        Next::Wait(until)
    }

    /// Another node says it works on `event` and is done in `ms`
    /// milliseconds: this node waits that long, plus its own turn.
    ///
    /// A heartbeat for an event that this node has not seen yet is kept for
    /// a short time ([`Work::MAX_EARLY`] at most), for when it sees it.
    pub fn heartbeat(&mut self, event: Hash, ms: u64, now: u64) {
        let busy = now.saturating_add(ms);
        if let Some(w) = self.waiting.get_mut(&event) {
            let turn = self.wait.saturating_mul(w.rank as u64);
            w.until = w.until.max(busy.saturating_add(turn));
            return;
        }
        if self.running.contains(&event) {
            return;
        }
        // Heartbeats whose time is over say nothing any more.
        self.early.retain(|_, until| *until > now);
        if self.early.len() >= Self::MAX_EARLY
            && !self.early.contains_key(&event)
            && let Some(first) = self
                .early
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(id, _)| *id)
        {
            self.early.remove(&first);
        }
        let until = self.early.entry(event).or_insert(busy);
        *until = (*until).max(busy);
    }

    /// A "done" mark for `event` came, or this node finished it.
    pub fn done(&mut self, event: Hash) {
        self.waiting.remove(&event);
        self.running.remove(&event);
        self.early.remove(&event);
    }

    /// This node stopped working on `event` with no result: it may be seen
    /// again.
    pub fn failed(&mut self, event: Hash) {
        self.running.remove(&event);
    }

    /// The events whose time came at `now` and that have no "done" mark:
    /// this node handles them now. Events with a mark are dropped.
    pub fn due(&mut self, now: u64, done: &dyn Fn(Hash) -> bool) -> Vec<Job> {
        let ids: Vec<Hash> = self.waiting.keys().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            if done(id) {
                self.waiting.remove(&id);
            } else if self.waiting.get(&id).is_some_and(|w| w.until <= now)
                && let Some(w) = self.waiting.remove(&id)
            {
                self.running.insert(id);
                out.push(w.job);
            }
        }
        out
    }

    /// The events this node works on now.
    pub fn running(&self) -> impl Iterator<Item = &Hash> {
        self.running.iter()
    }

    /// The number of events that wait.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }
}

/// A request from one node of a person to another, over the network. It is
/// not kept anywhere.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Request {
    /// "I am working on this event, and I am done in `ms` milliseconds."
    Busy { event: Hash, ms: u64 },
    /// An HTTP request for an app, sent on by a node that is not in the
    /// list for `fetch`.
    Fetch(Fetch),
}

/// An HTTP request for an app, with all of its body.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Fetch {
    /// The app, by its ID.
    pub app: String,
    pub method: String,
    /// The path and the query.
    pub path: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// The answer to a [`Request`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Answer {
    /// Heard.
    Ok,
    /// The answer of the app.
    Fetched {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    },
    /// The request could not be done.
    Failed(String),
    /// The app does not run on this node (yet): try another node.
    NoApp,
}
