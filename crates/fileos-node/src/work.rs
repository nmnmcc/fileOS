// SPDX-License-Identifier: AGPL-3.0-only

//! Which node handles each event of an app: a list of nodes for each event,
//! with fallback and heartbeats, and HTTP requests sent on to another node.
//!
//! The settings are files in the home space, so every node of the person
//! reads the same ones. The kernel follows them (mechanism); the settings of
//! the person are the policy, and [`work::default_list`] gives the default.
//!
//! - `.work/<app>/<kind>`: the list of nodes for one kind of event of an app.
//! - `.always-on/<node>`: this node is always on (a VPS, a box at home).
//! - `.done/<event>`: the "done" mark of an event, with the node that did it.
//!
//! "Done" marks are kept for [`DONE_KEPT`] and then deleted.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fileos_core::{Error, Hash, PublicKey};
use fileos_dir::work::{self, Answer, Fetch, Job, Kind, Next, Request, Route};
use fileos_net::Link;

use super::net::{WORK_ANSWER, WORK_ASK};
use super::{Inner, Node, lock};
use crate::space::Spaces as _;

/// Where the lists of nodes are, in the home space.
pub(super) const WORK: &str = ".work/";
/// Where the nodes that are always on say so, in the home space.
pub(super) const ALWAYS_ON: &str = ".always-on/";
/// Where the "done" marks of events are, in the home space.
pub(super) const DONE: &str = ".done/";

/// Says if a name in the home space is a setting or a mark of the kernel
/// for events, which apps never hear of.
pub(super) fn kernel_name(name: &str) -> bool {
    [WORK, ALWAYS_ON, DONE, super::auth::LINKS]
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

/// How long a node waits for the answer of another node to a request.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(130);

/// The most work requests from other nodes that wait for an answer at one
/// time. More are answered at once with a failure.
const MAX_WORK_IN: usize = 64;

/// A request from another node that this node is answering, counted
/// until it is dropped.
struct Answering(Node);

impl Answering {
    /// Counts a new request. `None` when there are too many already.
    fn start(node: &Node) -> Option<Self> {
        let count = &node.shared.work.answering;
        if count.fetch_add(1, Ordering::Relaxed) >= MAX_WORK_IN {
            count.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(node.clone()))
    }
}

impl Drop for Answering {
    fn drop(&mut self) {
        self.0.shared.work.answering.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Where the answer to a work request goes.
pub(super) type AnswerTo = tokio::sync::oneshot::Sender<Result<Answer, String>>;

/// The state of the work of a node, apart from the node state.
pub(super) struct WorkState {
    pub(super) work: std::sync::Mutex<work::Work>,
    /// Answers that requests sent to other nodes wait for, by ID: the link
    /// the request went on, and where the answer goes.
    pub(super) asked: std::sync::Mutex<std::collections::BTreeMap<u64, (Link, AnswerTo)>>,
    pub(super) next_ask: std::sync::atomic::AtomicU64,
    /// Requests from other nodes that this node is still answering.
    pub(super) answering: std::sync::atomic::AtomicUsize,
    /// Apps whose name was used by another app before: their next answer
    /// on this node clears the data that the browser keeps for the origin.
    pub(super) clear: std::sync::Mutex<BTreeSet<String>>,
}

impl WorkState {
    pub(super) fn new(me: PublicKey, clear: BTreeSet<String>) -> Self {
        Self {
            work: std::sync::Mutex::new(work::Work::new(me, TAKE_OVER_AFTER)),
            asked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            next_ask: std::sync::atomic::AtomicU64::new(1),
            answering: std::sync::atomic::AtomicUsize::new(0),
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

    /// The nodes that say they are always on.
    fn always_on(&self) -> BTreeSet<PublicKey> {
        let Some(home) = self.node.space(self.home) else {
            return BTreeSet::new();
        };
        home.files()
            .iter()
            .filter_map(|f| {
                let v = f.versions.first()?;
                v.name.strip_prefix(ALWAYS_ON)?.parse().ok()
            })
            .collect()
    }

    /// The list of nodes that the person set for an event of an app, if any.
    ///
    /// Only nodes that are nodes of the person now are in it: a node taken
    /// away from the identity gets no events and no requests. When none is
    /// left, the default is used.
    fn set_list(&self, app: &str, kind: Kind) -> Option<Vec<PublicKey>> {
        let bytes = self.read_name(self.home, &format!("{WORK}{app}/{kind}"))?;
        let list = work::parse_list(&String::from_utf8(bytes).ok()?).ok()?;
        let nodes = self.person_nodes();
        let list: Vec<PublicKey> = list.into_iter().filter(|k| nodes.contains(k)).collect();
        (!list.is_empty()).then_some(list)
    }

    /// The list of nodes for an event of an app: the one the person set, or
    /// the default.
    pub(super) fn event_list(&self, app: &str, kind: Kind) -> Vec<PublicKey> {
        self.set_list(app, kind).unwrap_or_else(|| {
            work::default_list(
                kind,
                self.key.public(),
                &self.person_nodes(),
                &self.always_on(),
            )
        })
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
        let list = work::default_list(Kind::Change, me, &self.person_nodes(), &self.always_on());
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
    /// The list of nodes for an event of an app, and whether the person
    /// set it (`false`: it is the default).
    pub fn event_nodes(&self, app: &str, kind: Kind) -> (Vec<PublicKey>, bool) {
        let inner = self.inner();
        match inner.set_list(app, kind) {
            Some(list) => (list, true),
            None => (inner.event_list(app, kind), false),
        }
    }

    /// Sets the list of nodes for an event of an app, for every node of the
    /// person. With `None`, the default is used again.
    ///
    /// # Errors
    ///
    /// When the list is empty, has a node that is not a node of the
    /// person, or cannot be written.
    pub fn set_event_nodes(
        &self,
        app: &str,
        kind: Kind,
        list: Option<&[PublicKey]>,
    ) -> Result<(), Error> {
        if app.is_empty() || app.contains('/') {
            return Err(Error::invalid(format!("{app:?} is not an app ID")));
        }
        let mut inner = self.inner();
        let home = inner.home;
        let name = format!("{WORK}{app}/{kind}");
        let result = match list {
            Some([]) => Err(Error::invalid(
                "give at least one node; to use the default, give none".into(),
            )),
            Some(list) => {
                let nodes = inner.person_nodes();
                if let Some(other) = list.iter().find(|k| !nodes.contains(k)) {
                    return Err(Error::invalid(format!(
                        "{other} is not a node of this person"
                    )));
                }
                let text = work::list_text(list);
                inner.put_name(None, home, &name, text.as_bytes(), &self.shared.changed)
            }
            None if inner.set_list(app, kind).is_none() => Ok(()),
            None => inner.delete_name(None, home, &name, &self.shared.changed),
        };
        drop(inner);
        self.pump();
        result
    }

    /// Says if this node is always on (a VPS, a box at home). Such nodes
    /// come first in the default lists for `change` and `schedule`.
    ///
    /// # Errors
    ///
    /// When the setting cannot be written.
    pub fn set_always_on(&self, on: bool) -> Result<(), Error> {
        let mut inner = self.inner();
        let home = inner.home;
        let name = format!("{ALWAYS_ON}{}", self.key());
        let is_on = inner.always_on().contains(&self.key());
        let result = match (on, is_on) {
            (true, false) => inner.put_name(None, home, &name, b"on\n", &self.shared.changed),
            (false, true) => inner.delete_name(None, home, &name, &self.shared.changed),
            _ => Ok(()),
        };
        drop(inner);
        self.pump();
        result
    }

    /// Where an HTTP request for an app goes.
    pub fn fetch_route(&self, app: &str) -> Route {
        let inner = self.inner();
        work::route(
            &inner.event_list(app, Kind::Fetch),
            self.key(),
            &inner.online(),
        )
    }

    /// Takes the mark that the next answer of an app on this node must
    /// clear the data of the browser for its origin: the name was used by
    /// another app before.
    ///
    /// The gateway that answers the browser takes it, also for an answer
    /// that came from another node. The mark is kept on disk until it is
    /// taken.
    pub fn take_clear_site_data(&self, app: &str) -> bool {
        if !lock(&self.shared.work.clear).remove(app) {
            return false;
        }
        let inner = self.inner();
        let mut origins = inner.store.local_load(super::app::ORIGINS);
        if origins
            .remove(&format!("{}{app}", super::app::CLEAR))
            .is_some()
            && let Err(e) = inner.store.local_save(super::app::ORIGINS, &origins)
        {
            tracing::warn!("{e}");
        }
        true
    }

    /// The online nodes of the list for `fetch` of an app, other than this
    /// one, in order: where a request goes when this node is not in the
    /// list. The next is tried when one does not run the app.
    pub fn fetch_nodes(&self, app: &str) -> Vec<PublicKey> {
        let inner = self.inner();
        let online = inner.online();
        inner
            .event_list(app, Kind::Fetch)
            .into_iter()
            .filter(|k| *k != self.key() && online.contains(k))
            .collect()
    }

    /// Sends an HTTP request for an app to another node of the person, and
    /// gives its answer.
    ///
    /// # Errors
    ///
    /// When the network is not started, or the other node does not answer.
    pub async fn forward(&self, to: PublicKey, fetch: Fetch) -> Result<Answer, Error> {
        self.ask(to, Request::Fetch(fetch)).await
    }

    /// Sends an HTTP request for an app to the online nodes of its list for
    /// `fetch`, in order, until one runs the app, and gives its answer.
    /// [`Answer::NoApp`] when none does.
    ///
    /// # Errors
    ///
    /// When the network is not started, or a node does not answer.
    pub async fn fetch_elsewhere(&self, fetch: Fetch) -> Result<Answer, Error> {
        let nodes = {
            let node = self.clone();
            let app = fetch.app.clone();
            tokio::task::spawn_blocking(move || node.fetch_nodes(&app))
                .await
                .map_err(|e| Error::internal("the node stopped".into()).with_source(e))?
        };
        for to in nodes {
            match self.forward(to, fetch.clone()).await? {
                Answer::NoApp => {}
                answer => return Ok(answer),
            }
        }
        Ok(Answer::NoApp)
    }

    async fn ask(&self, to: PublicKey, request: Request) -> Result<Answer, Error> {
        let id = self.shared.work.next_ask.fetch_add(1, Ordering::Relaxed);
        let (send, receive) = tokio::sync::oneshot::channel();
        self.send_ask(to, id, request, Some(send))?;
        let answer = tokio::time::timeout(FORWARD_TIMEOUT, receive).await;
        lock(&self.shared.work.asked).remove(&id);
        match answer {
            Ok(Ok(Ok(answer))) => Ok(answer),
            Ok(Ok(Err(error))) => Err(Error::unavailable(format!(
                "the node {to} did not answer: {error}"
            ))),
            Ok(Err(_)) | Err(_) => Err(Error::unavailable(format!(
                "the node {to} did not answer in time"
            ))),
        }
    }

    /// Sends a work request on the link to a node. With `answer`, the answer
    /// goes there.
    fn send_ask(
        &self,
        to: PublicKey,
        id: u64,
        request: Request,
        answer: Option<AnswerTo>,
    ) -> Result<(), Error> {
        let inner = self.inner();
        let net = inner
            .net
            .as_ref()
            .ok_or_else(|| Error::unavailable("the network is not started".into()))?;
        let Some(&link) = inner.links.get(&to) else {
            // Work goes only to nodes that are online, so this is rare.
            let _ = net.send(fileos_net::Command::Connect {
                node: to,
                reach: None,
            });
            return Err(Error::unavailable(format!(
                "the node {to} is not connected"
            )));
        };
        // In the map before the request goes, so the answer finds it.
        if let Some(answer) = answer {
            lock(&self.shared.work.asked).insert(id, (link, answer));
        }
        let sent = net.send(fileos_net::Command::Send {
            to: link,
            channel: WORK_ASK,
            bytes: fileos_core::encode(&(id, &request)),
        });
        if sent.is_err() {
            lock(&self.shared.work.asked).remove(&id);
        }
        sent
    }

    /// Bytes came on a work channel of the link to node `from`.
    pub(super) fn on_work_bytes(&self, from: PublicKey, link: Link, channel: u16, bytes: &[u8]) {
        if channel == WORK_ASK {
            match fileos_core::decode::<(u64, Request)>(bytes) {
                Ok((id, request)) => self.on_work(from, link, id, request),
                Err(error) => {
                    tracing::debug!(name: "node.work.bad_request", %from, %error, "a work request could not be read");
                }
            }
        } else {
            match fileos_core::decode::<(u64, Answer)>(bytes) {
                Ok((id, answer)) => self.on_answered(link, id, answer),
                Err(error) => {
                    tracing::debug!(name: "node.work.bad_answer", %from, %error, "a work answer could not be read");
                }
            }
        }
    }

    /// A work request came from another node, on `link`.
    fn on_work(&self, from: PublicKey, link: Link, id: u64, request: Request) {
        let (person, now, net) = {
            let inner = self.inner();
            (
                inner.person_nodes().contains(&from),
                (inner.clock)(),
                inner.net.clone(),
            )
        };
        let Some(net) = net else { return };
        let answer = move |answer: Answer| {
            let _ = net.send(fileos_net::Command::Send {
                to: link,
                channel: WORK_ANSWER,
                bytes: fileos_core::encode(&(id, &answer)),
            });
        };
        // Only the nodes of the person may ask for work.
        if !person {
            answer(Answer::Failed(format!(
                "{from} is not a node of this person"
            )));
            return;
        }
        match request {
            Request::Busy { event, ms } => {
                lock(&self.shared.work.work).heartbeat(event, ms, now);
                answer(Answer::Ok);
            }
            Request::Fetch(fetch) => {
                let Some(app) = self.http_app(&fetch.app) else {
                    answer(Answer::NoApp);
                    return;
                };
                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                    answer(Answer::Failed("the node is stopping".into()));
                    return;
                };
                let Some(counted) = Answering::start(self) else {
                    answer(Answer::Failed("the node is busy".into()));
                    return;
                };
                handle.spawn(async move {
                    let headers: Vec<(String, String)> = fetch
                        .headers
                        .iter()
                        .filter_map(|(n, v)| Some((n.clone(), String::from_utf8(v.clone()).ok()?)))
                        .collect();
                    let headers: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_str()))
                        .collect();
                    // The app gets the origin of this node, with the port
                    // of this node's gateway, not of the node that sent the
                    // request on. The two are the same with the default
                    // port.
                    let result = app
                        .request(&fetch.method, &fetch.path, &headers, fetch.body)
                        .await;
                    drop(counted);
                    // The browser is the one of the node that sent the
                    // request on: that node clears its data, not this one.
                    let reply = match result {
                        Ok(a) => Answer::Fetched {
                            status: a.status,
                            headers: a.headers,
                            body: a.body,
                        },
                        Err(error) => Answer::Failed(error.to_string()),
                    };
                    answer(reply);
                });
            }
        }
    }

    /// The answer to a work request that this node sent on `link`. An
    /// answer on another link is not for this request.
    fn on_answered(&self, link: Link, id: u64, answer: Answer) {
        let mut asked = lock(&self.shared.work.asked);
        if asked.get(&id).is_some_and(|(on, _)| *on == link)
            && let Some((_, send)) = asked.remove(&id)
        {
            let _ = send.send(Ok(answer));
        }
    }

    /// The link is gone, or a request on it was lost: the requests on it
    /// get no answer.
    pub(super) fn link_lost(&self, link: Link) {
        let mut asked = lock(&self.shared.work.asked);
        let lost: Vec<u64> = asked
            .iter()
            .filter(|(_, (on, _))| *on == link)
            .map(|(id, _)| *id)
            .collect();
        for id in lost {
            if let Some((_, send)) = asked.remove(&id) {
                let _ = send.send(Err("the link to the node is gone".into()));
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
                    // Nobody waits for the answer: ID 0 is never asked.
                    let _ = node.send_ask(*to, 0, request, None);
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
    fn apps_hear_nothing_of_the_settings_and_marks_of_the_kernel() {
        assert!(kernel_name(".done/abc"));
        assert!(kernel_name(".work/photos/change"));
        assert!(kernel_name(".always-on/abc"));
        assert!(kernel_name(".links/photos/abc"));
        assert!(!kernel_name("photos/a.jpg"));
        assert!(!kernel_name(".donekey"));
    }
}
