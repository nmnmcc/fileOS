// SPDX-License-Identifier: AGPL-3.0-only

//! Lists of nodes for each event, with fallback and heartbeats
//! ([`fileos_space::work`]). "Done" marks are files in a space that every
//! node keeps, as in the home space of a person; heartbeats are messages
//! between nodes that are connected, and are kept nowhere.

use fileos_space::Permission::{DataKeep, FilesChange, FilesCreate, FilesDelete, FilesRead};
use fileos_space::work::{self, Job, Kind, Next, Route, Work};

use super::*;

/// T, in milliseconds.
const T: u64 = 5_000;

/// The nodes of one person: a home space that all of them keep and write,
/// and the work of each node.
struct Person {
    world: World,
    home: Hash,
    work: Vec<Work>,
}

impl Person {
    fn new(nodes: u8) -> Self {
        let mut world = World::default();
        let first = world.add(1);
        let home = world.create(first);
        for n in 2..=nodes {
            let node = world.add(n);
            world
                .give(
                    first,
                    home,
                    node,
                    &[DataKeep, FilesRead, FilesCreate, FilesChange, FilesDelete],
                    Resource::Prefix(String::new()),
                )
                .unwrap();
        }
        for a in 0..world.nodes.len() {
            for b in a + 1..world.nodes.len() {
                world.connect(a, b);
            }
        }
        for node in 1..world.nodes.len() {
            world.follow(node, home);
        }
        let work = (0..world.nodes.len())
            .map(|n| Work::new(world.key(n), T))
            .collect();
        Self { world, home, work }
    }

    fn list(&self) -> Vec<PublicKey> {
        (0..self.world.nodes.len())
            .map(|n| self.world.key(n))
            .collect()
    }

    fn online(&self, node: usize) -> BTreeSet<PublicKey> {
        (0..self.world.nodes.len())
            .filter(|&other| other == node || self.world.linked(node, other))
            .map(|n| self.world.key(n))
            .collect()
    }

    fn done(&mut self, node: usize, event: Hash) -> bool {
        !self
            .world
            .find(node, self.home, &format!(".done/{event}"))
            .is_empty()
    }

    /// The node sees the event.
    fn see(&mut self, node: usize, job: &Job) -> Next {
        let done = self.done(node, job.id);
        let online = self.online(node);
        let now = self.world.time;
        self.work[node].seen(job.clone(), &online, done, now)
    }

    /// The node handles the event: the result, then the "done" mark.
    fn handle(&mut self, node: usize, job: &Job) {
        let home = self.home;
        self.world
            .put(node, home, &format!("out{}", job.what), b"the result")
            .unwrap();
        self.world
            .put(node, home, &format!(".done/{}", job.id), b"done")
            .unwrap();
        self.work[node].done(job.id);
    }

    /// The jobs whose turn came on the node now.
    fn due(&mut self, node: usize) -> Vec<Job> {
        let marks: BTreeSet<Hash> = self.marks(node).into_iter().collect();
        let now = self.world.time;
        self.work[node].due(now, &|id| marks.contains(&id))
    }

    /// Says if no job's turn came on the node now.
    fn none_due(&mut self, node: usize) -> bool {
        self.due(node).is_empty()
    }

    /// The "done" marks that the node has.
    fn marks(&mut self, node: usize) -> Vec<Hash> {
        let home = self.home;
        self.world
            .space(node, home)
            .map(|s| {
                s.files()
                    .iter()
                    .filter_map(|f| {
                        f.versions
                            .first()?
                            .name
                            .strip_prefix(".done/")?
                            .parse()
                            .ok()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A heartbeat from one node to the others it is connected to.
    fn heartbeat(&mut self, from: usize, event: Hash, ms: u64) {
        let now = self.world.time;
        for to in 0..self.work.len() {
            if to != from && self.world.linked(from, to) {
                self.work[to].heartbeat(event, ms, now);
            }
        }
    }

    /// How many nodes wrote a result.
    fn results(&mut self, node: usize, what: &str) -> usize {
        let home = self.home;
        self.world.find(node, home, &format!("out{what}")).len()
    }
}

fn job(person: &Person, what: &str) -> Job {
    Job {
        id: work::change_id("photos", person.home, what, &[]),
        app: "photos".into(),
        kind: Kind::Change,
        what: what.into(),
        list: person.list(),
    }
}

#[test]
fn the_first_node_handles_the_event_and_the_others_see_it_done() {
    let mut p = Person::new(3);
    let job = job(&p, "/photos/a.jpg");
    assert_eq!(p.see(0, &job), Next::Run);
    assert_eq!(p.see(1, &job), Next::Wait(p.world.time + T));
    assert_eq!(p.see(2, &job), Next::Wait(p.world.time + 2 * T));
    p.handle(0, &job);
    p.world.wait(3 * T);
    assert!(p.none_due(1));
    assert!(p.none_due(2));
    assert_eq!(p.results(2, &job.what), 1);
}

#[test]
fn the_next_node_takes_over_when_the_first_one_does_not_finish() {
    let mut p = Person::new(3);
    let job = job(&p, "/photos/b.jpg");
    // The first node sees the event and stops before it is done.
    assert_eq!(p.see(0, &job), Next::Run);
    p.see(1, &job);
    p.see(2, &job);
    p.world.wait(T - 1);
    assert!(p.none_due(1), "the second node waits T");
    p.world.wait(1);
    assert_eq!(p.due(1), std::slice::from_ref(&job));
    p.handle(1, &job);
    p.world.wait(T);
    assert!(p.none_due(2), "the third node sees the done mark");
    assert_eq!(p.results(0, &job.what), 1);
}

#[test]
fn heartbeats_keep_the_others_waiting() {
    let mut p = Person::new(2);
    let job = job(&p, "/photos/long.jpg");
    assert_eq!(p.see(0, &job), Next::Run);
    p.see(1, &job);
    // A long job: a heartbeat every T, each saying "done in 2 T".
    for _ in 0..10 {
        p.world.wait(T);
        p.heartbeat(0, job.id, 2 * T);
        assert!(p.none_due(1), "the second node waits");
    }
    p.handle(0, &job);
    p.world.wait(10 * T);
    assert!(p.none_due(1));
    assert_eq!(p.results(1, &job.what), 1);

    // When the heartbeats stop, the second node takes over.
    let job = super::work_tests::job(&p, "/photos/stopped.jpg");
    p.see(0, &job);
    p.see(1, &job);
    p.world.wait(T);
    p.heartbeat(0, job.id, 2 * T);
    p.world.wait(2 * T);
    assert!(p.none_due(1));
    p.world.wait(T);
    assert_eq!(p.due(1), [job]);
}

#[test]
fn a_node_that_is_offline_is_skipped() {
    let mut p = Person::new(3);
    p.world.disconnect(0, 1);
    p.world.disconnect(0, 2);
    let job = job(&p, "/photos/c.jpg");
    // The second node is now the first online node in the list.
    assert_eq!(p.see(1, &job), Next::Run);
    assert_eq!(p.see(2, &job), Next::Wait(p.world.time + T));
    p.handle(1, &job);
    p.world.wait(T);
    assert!(p.none_due(2));
}

#[test]
fn an_event_waits_when_no_node_in_its_list_is_online() {
    let mut p = Person::new(2);
    p.world.disconnect(0, 1);
    let mut job = job(&p, "/photos/d.jpg");
    job.list = vec![p.world.key(0)];
    // The second node is not in the list: it never handles the event.
    assert_eq!(p.see(1, &job), Next::Nothing);
    p.world.wait(100 * T);
    assert!(p.none_due(1));
    // When the first node is back and sees the event, it handles it.
    p.world.connect(0, 1);
    assert_eq!(p.see(0, &job), Next::Run);
    p.handle(0, &job);
    assert_eq!(p.results(1, &job.what), 1);
}

#[test]
fn when_the_network_splits_both_nodes_handle_the_event_and_the_results_merge() {
    let mut p = Person::new(2);
    p.world.disconnect(0, 1);
    let job = job(&p, "/photos/e.jpg");
    assert_eq!(p.see(0, &job), Next::Run);
    assert_eq!(p.see(1, &job), Next::Run);
    p.handle(0, &job);
    p.handle(1, &job);
    p.world.connect(0, 1);
    // Two versions, side by side, with the same bytes: only computing was
    // wasted.
    let home = p.home;
    let out = p.world.read(0, home, &format!("out{}", job.what));
    assert!(out.iter().all(|bytes| bytes == b"the result"));
    assert_eq!(out, p.world.read(1, home, &format!("out{}", job.what)));
}

#[test]
fn a_node_does_not_handle_an_event_with_a_done_mark() {
    let mut p = Person::new(2);
    let job = job(&p, "/photos/f.jpg");
    assert_eq!(p.see(0, &job), Next::Run);
    p.handle(0, &job);
    // The node sees the same event again, such as after a restart.
    let mut fresh = Work::new(p.world.key(0), T);
    let done = p.done(0, job.id);
    assert!(done);
    let online = p.online(0);
    assert_eq!(fresh.seen(job, &online, done, 0), Next::Nothing);
}

#[test]
fn every_node_works_out_the_same_event_ids() {
    let space = Hash::of(b"space");
    let a = Id {
        entry: Hash::of(b"a"),
        index: 0,
    };
    let b = Id {
        entry: Hash::of(b"b"),
        index: 1,
    };
    assert_eq!(
        work::change_id("photos", space, "/x", &[a, b]),
        work::change_id("photos", space, "/x", &[b, a])
    );
    assert_ne!(
        work::change_id("photos", space, "/x", &[a]),
        work::change_id("photos", space, "/x", &[a, b])
    );
    assert_ne!(
        work::change_id("photos", space, "/x", &[a]),
        work::change_id("chat", space, "/x", &[a])
    );
    assert_eq!(
        work::schedule_id("photos", "reindex", 7),
        work::schedule_id("photos", "reindex", 7)
    );
    assert_ne!(
        work::schedule_id("photos", "reindex", 7),
        work::schedule_id("photos", "reindex", 8)
    );
}

#[test]
fn default_lists_put_nodes_that_are_always_on_first() {
    let keys: Vec<PublicKey> = (1..=3u8)
        .map(|n| SecretKey::from_seed(&[n; 32]).public())
        .collect();
    let (laptop, vps, phone) = (keys[0], keys[1], keys[2]);
    let always_on: BTreeSet<PublicKey> = [vps].into();
    assert_eq!(
        work::default_list(Kind::Fetch, phone, &keys, &always_on),
        [phone]
    );
    for kind in [Kind::Change, Kind::Schedule] {
        let list = work::default_list(kind, phone, &keys, &always_on);
        assert_eq!(list[0], vps);
        assert_eq!(list.len(), 3);
        assert!(list.contains(&laptop) && list.contains(&phone));
        // Every node works out the same default.
        assert_eq!(list, work::default_list(kind, laptop, &keys, &always_on));
    }
}

#[test]
fn a_request_goes_to_the_first_online_node_in_the_list() {
    let keys: Vec<PublicKey> = (1..=3u8)
        .map(|n| SecretKey::from_seed(&[n; 32]).public())
        .collect();
    let (laptop, home_box, vps) = (keys[0], keys[1], keys[2]);
    let list = [home_box, vps];
    let all: BTreeSet<PublicKey> = keys.iter().copied().collect();
    assert_eq!(work::route(&list, home_box, &all), Route::Here);
    assert_eq!(work::route(&list, laptop, &all), Route::To(home_box));
    let no_box: BTreeSet<PublicKey> = [laptop, vps].into();
    assert_eq!(work::route(&list, laptop, &no_box), Route::To(vps));
    assert_eq!(work::route(&list, laptop, &[laptop].into()), Route::NoNode);
}

#[test]
fn lists_are_read_from_text() {
    let keys: Vec<PublicKey> = (1..=2u8)
        .map(|n| SecretKey::from_seed(&[n; 32]).public())
        .collect();
    let text = work::list_text(&keys);
    assert_eq!(work::parse_list(&text).unwrap(), keys);
    assert_eq!(
        work::parse_list(&format!("{}, {}", keys[0], keys[1])).unwrap(),
        keys
    );
    work::parse_list(&format!("{0}\n{0}", keys[0])).unwrap_err();
    work::parse_list("not-a-key").unwrap_err();
    assert_eq!("change".parse::<Kind>().unwrap(), Kind::Change);
    "watch".parse::<Kind>().unwrap_err();
}
