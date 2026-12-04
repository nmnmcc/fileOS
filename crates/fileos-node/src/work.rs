// SPDX-License-Identifier: AGPL-3.0-only

//! Which node handles each event of an app: the nodes of the person in a
//! fixed order ([`work::default_list`]), with fallback and heartbeats.
//! People do not set the lists, and HTTP requests are not sent on to other
//! nodes: apps will run on the authority.
//!
//! - `.done/<event>`: the "done" mark of an event in the home space, with
//!   the node that did it.
//!
//! "Done" marks are kept for [`DONE_KEPT`] and then deleted.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fileos_core::{Error, Hash, PublicKey};
use fileos_dir::work::{self, Job, Kind, Next, Request};

use super::net::HEARTBEAT;
use super::{Inner, Node, lock};
use crate::space::Spaces as _;

/// Where the "done" marks of events are, in the home space.
pub(super) const DONE: &str = ".done/";

/// Says if a name in the home space is a mark of the kernel, which apps
/// never hear of.
pub(super) fn kernel_name(name: &str) -> bool {
    [DONE, super::auth::LINKS]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// T: how long each node in a list waits for the node before it (a policy,
/// with a default).
pub(super) const TAKE_OVER_AFTER: u64 = 5_000;

/// How long a "done" mark is kept (a policy, with a default). A node that
/// sees an event again after this time handles it again; the results of
/// apps can be made two times with the same result.
pub(super) const DONE_KEPT: u64 = 24 * 60 * 60 * 1000;

/// The state of the work of a node, apart from the node state.
pub(super) struct WorkState {
    pub(super) work: std::sync::Mutex<work::Work>,
    /// Apps whose name was used by another app before: their next answer
    /// on this node clears the data that the browser keeps for the origin.
    pub(super) clear: std::sync::Mutex<BTreeSet<String>>,
}

impl WorkState {
    pub(super) fn new(me: PublicKey, clear: BTreeSet<String>) -> Self {
        Self {
            work: std::sync::Mutex::new(work::Work::new(me, TAKE_OVER_AFTER)),
            clear: std::sync::Mutex::new(clear),
        }
    }
}

impl Inner {
    /// The nodes of the person: the nodes of the identity, or only this
    /// node when it has no identity.
    pub(super) fn person_nodes(&self) -> Vec<PublicKey> {
        let me = self.key.public();
        let mut nodes = self.identity(me).map(|i| i.nodes).unwrap_or_default();
        if !nodes.contains(&me) {
            nodes.push(me);
        }
        nodes
    }

    /// The list of nodes for an event of an app: the nodes of the person,
    /// in a fixed order.
    pub(super) fn event_list(&self, _app: &str, kind: Kind) -> Vec<PublicKey> {
        work::default_list(kind, self.key.public(), &self.person_nodes())
    }

    /// This node and the nodes it is connected to.
    pub(super) fn online(&self) -> BTreeSet<PublicKey> {
        let mut online: BTreeSet<PublicKey> = self.node.peers().copied().collect();
        online.insert(self.key.public());
        online
    }

    pub(super) fn is_done(&self, event: Hash) -> bool {
        self.node
            .space(self.home)
            .is_some_and(|s| !s.find(&format!("{DONE}{event}")).is_empty())
    }

    /// Writes the "done" mark of an event. It is written after the result,
    /// so a node that stops in between leaves the event to the next node.
    fn mark_done(&mut self, event: Hash, changed: &super::Changed) -> Result<(), Error> {
        let home = self.home;
        let text = format!("{}\n{}\n", self.key.public(), (self.clock)());
        self.put_name(
            None,
            home,
            &format!("{DONE}{event}"),
            text.as_bytes(),
            changed,
        )
    }

    /// Deletes the "done" marks older than [`DONE_KEPT`], and the marks
    /// that take back signed URLs that have ended.
    ///
    /// Only one node does it, so that the marks are not deleted many times:
    /// the first online node of the default list for `change`.
    fn prune_done(&mut self, changed: &super::Changed) {
        let me = self.key.public();
        let list = work::default_list(Kind::Change, me, &self.person_nodes());
        if work::rank(&list, me, &self.online()) != Some(0) {
            return;
        }
        let now = (self.clock)();
        let Some(home) = self.node.space(self.home) else {
            return;
        };
        let old: Vec<String> = home
            .files()
            .iter()
            .filter_map(|f| {
                let v = f.versions.iter().max_by_key(|v| v.time)?;
                (v.name.starts_with(DONE) && now.saturating_sub(v.time) > DONE_KEPT)
                    .then(|| v.name.clone())
            })
            .chain(self.ended_link_marks(now / 1000))
            .collect();
        for name in old {
            let home = self.home;
            if let Err(error) = self.delete_name(None, home, &name, changed) {
                tracing::debug!(name: "node.work.prune.failed", %error, "could not delete a mark");
            }
        }
    }
}

/// Stops the heartbeats of a job when dropped.
struct Heartbeats(Arc<AtomicBool>);

impl Drop for Heartbeats {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Node {
    /// Sends a heartbeat for an event to a node. Nobody waits for an
    /// answer, so it goes with the ID 0.
    fn send_busy(&self, to: PublicKey, request: &Request) -> Result<(), Error> {
        let inner = self.inner();
        let net = inner
            .net
            .as_ref()
            .ok_or_else(|| Error::unavailable("the network is not started".into()))?;
        let Some(&link) = inner.links.get(&to) else {
            // Heartbeats go only to nodes that are online, so this is rare.
            let _ = net.send(fileos_net::Command::Connect {
                node: to,
                reach: None,
            });
            return Err(Error::unavailable(format!(
                "the node {to} is not connected"
            )));
        };
        net.send(fileos_net::Command::Send {
            to: link,
            channel: HEARTBEAT,
            bytes: fileos_core::encode(&(0u64, request)),
        })
    }

    /// Bytes came on the heartbeat channel of the link to node `from`.
    pub(super) fn on_heartbeat_bytes(&self, from: PublicKey, bytes: &[u8]) {
        let request = match fileos_core::decode::<(u64, Request)>(bytes) {
            Ok((_, request)) => request,
            Err(error) => {
                tracing::debug!(name: "node.work.bad_heartbeat", %from, %error, "a heartbeat could not be read");
                return;
            }
        };
        let (person, now) = {
            let inner = self.inner();
            (inner.person_nodes().contains(&from), (inner.clock)())
        };
        // Only the nodes of the person may say they work on an event.
        if !person {
            return;
        }
        match request {
            Request::Busy { event, ms } => {
                lock(&self.shared.work.work).heartbeat(event, ms, now);
            }
        }
    }

    /// Sends heartbeats for a job to the other online nodes of its list,
    /// until the guard is dropped.
    fn heartbeats(&self, job: &Job) -> Option<Heartbeats> {
        let others: Vec<PublicKey> = job
            .list
            .iter()
            .copied()
            .filter(|k| *k != self.key())
            .collect();
        if others.is_empty() {
            return None;
        }
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let stop = Arc::new(AtomicBool::new(false));
        let node = self.clone();
        let (event, flag) = (job.id, Arc::clone(&stop));
        handle.spawn(async move {
            // Say "done in 2 T" every T / 2, from the start: the others wait
            // while this runs, also when one heartbeat is late or lost.
            let mut beat = tokio::time::interval(Duration::from_millis(TAKE_OVER_AFTER / 2));
            while !flag.load(Ordering::Relaxed) {
                beat.tick().await;
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let online = node.inner().online();
                for to in others.iter().filter(|k| online.contains(k)) {
                    let request = Request::Busy {
                        event,
                        ms: 2 * TAKE_OVER_AFTER,
                    };
                    let _ = node.send_busy(*to, &request);
                }
            }
        });
        Some(Heartbeats(stop))
    }

    /// The node sees an event. Gives the job when this node runs it now.
    pub(super) fn seen(&self, job: Job) -> Option<Job> {
        let inner = self.inner();
        // With only this node in the list, nobody else waits for a mark.
        if job.list == [self.key()] {
            return Some(job);
        }
        let done = inner.is_done(job.id);
        let online = inner.online();
        let now = (inner.clock)();
        let next = lock(&self.shared.work.work).seen(job.clone(), &online, done, now);
        drop(inner);
        (next == Next::Run).then_some(job)
    }

    /// Runs a job of this node, with heartbeats, and writes its "done" mark
    /// when it went well.
    pub(super) fn finish(&self, job: &Job, ok: bool) {
        if job.list == [self.key()] {
            return;
        }
        if !ok {
            lock(&self.shared.work.work).failed(job.id);
            return;
        }
        let result = self.inner().mark_done(job.id, &self.shared.changed);
        if let Err(error) = result {
            tracing::warn!(name: "node.work.done.failed", %error, "could not write a done mark");
        }
        lock(&self.shared.work.work).done(job.id);
    }

    /// Runs a schedule job now.
    pub(super) async fn run_schedule_job(&self, job: Job) {
        let beats = self.heartbeats(&job);
        let ok = match self.run_schedule(&job.app, &job.what).await {
            Ok(status) if status < 400 => true,
            Ok(status) => {
                tracing::warn!("schedule {} of {}: status {status}", job.what, job.app);
                false
            }
            Err(e) => {
                tracing::warn!("schedule {} of {}: {e}", job.what, job.app);
                false
            }
        };
        drop(beats);
        let node = self.clone();
        let _ = tokio::task::spawn_blocking(move || node.finish(&job, ok)).await;
    }

    /// Starts the timer that hands over events whose turn came, and deletes
    /// old "done" marks. Call it once, inside a Tokio runtime.
    pub(super) fn start_work(&self) {
        let shared = Arc::downgrade(&self.shared);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ticks: u64 = 0;
            loop {
                tick.tick().await;
                ticks += 1;
                let Some(shared) = shared.upgrade() else {
                    break;
                };
                let node = Node { shared };
                let prune = ticks % 7200 == 1;
                let jobs = tokio::task::spawn_blocking({
                    let node = node.clone();
                    move || node.due(prune)
                })
                .await
                .unwrap_or_default();
                // Only schedules wait for their turn here. Changes go to
                // the watches of apps, which the first online node of the
                // list for `change` sends.
                for job in jobs {
                    if job.kind == Kind::Schedule {
                        let node = node.clone();
                        tokio::spawn(async move { node.run_schedule_job(job).await });
                    }
                }
            }
        });
    }

    /// The jobs whose turn came on this node.
    fn due(&self, prune: bool) -> Vec<Job> {
        if !prune && lock(&self.shared.work.work).waiting() == 0 {
            return Vec::new();
        }
        let mut inner = self.inner();
        if prune {
            inner.prune_done(&self.shared.changed);
        }
        let now = (inner.clock)();
        let mut work = lock(&self.shared.work.work);
        if work.waiting() == 0 {
            return Vec::new();
        }
        work.due(now, &|id| inner.is_done(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_hear_nothing_of_the_marks_of_the_kernel() {
        assert!(kernel_name(".done/abc"));
        assert!(kernel_name(".links/photos/abc"));
        assert!(!kernel_name("photos/a.jpg"));
        assert!(!kernel_name(".donekey"));
    }
}
