// SPDX-License-Identifier: AGPL-3.0-only

//! A model of network lines, for tests of congestion control.
//!
//! A [`Net`] is a [`Sched`] with a tick of one microsecond, plus one-way
//! [`Path`]s and the [`Bottleneck`]s they go through. Two paths may go
//! through one bottleneck: then their packets wait in one queue, as two
//! flows on one home uplink do.
//!
//! [`Net::send`] works out what happens to a packet on a path, in this
//! order:
//!
//! 1. In an `outage`, every packet is lost.
//! 2. Random loss: a share `loss` of packets is lost.
//! 3. Burst loss ([`Burst`]): the path goes bad and good again by chance,
//!    and while it is bad, packets are lost with the chance `Burst::loss`.
//! 4. At a bottleneck, the packet waits behind the packets before it. When
//!    that wait would be longer than the queue, the queue is full and the
//!    packet is dropped (tail drop). If not, it is on the line from the time
//!    its last bit is sent at the bottleneck's rate.
//! 5. Then it takes `delay` microseconds, plus from 0 to `jitter` more. A
//!    share `reorder` of packets is held back for `reorder_delay` more, so
//!    packets sent after it may get there first.
//!
//! Every random choice comes from the seed of the [`Sched`], so the same
//! seed and the same packets give the same run every time.

use std::ops::Range;
use std::time::Duration;

use crate::sched::{Random, Sched};

/// One microsecond: the tick of the [`Sched`] in a [`Net`].
pub const TICK: Duration = Duration::from_micros(1);

/// Bytes on the line for each packet on top of its payload.
///
/// IPv4 (20) and UDP (8), and DTLS 1.2 with AES-GCM (13 for the record
/// header, 8 for the explicit nonce and 16 for the tag).
pub const OVERHEAD: u64 = 20 + 8 + 13 + 8 + 16;

/// A line with a top rate and a queue in front of it, such as the uplink
/// of a home connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bottleneck {
    /// The top rate, in bits per second.
    pub rate: u64,
    /// The longest wait in the queue, in microseconds. A packet that would
    /// wait longer is dropped (tail drop).
    pub queue: u64,
    /// Bytes on the line for each packet on top of its payload.
    pub overhead: u64,
}

impl Bottleneck {
    /// A line of `mbit` megabits per second, with a queue of `queue_ms`
    /// milliseconds and the [`OVERHEAD`] of UDP with DTLS.
    pub fn mbit(mbit: u64, queue_ms: u64) -> Self {
        Self {
            rate: mbit * 1_000_000,
            queue: queue_ms * 1000,
            overhead: OVERHEAD,
        }
    }

    /// Nanoseconds to send `len` bytes of payload at the top rate.
    fn send_nanos(&self, len: u64) -> u64 {
        let bits = u128::from(len + self.overhead) * 8;
        let nanos = (bits * 1_000_000_000).div_ceil(u128::from(self.rate.max(1)));
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }
}

/// Burst loss (a Gilbert-Elliott model).
///
/// For each packet, a good path goes bad with the chance `start`, and a bad
/// path goes good with the chance `stop`. While the path is bad, packets
/// are lost with the chance `loss`.
///
/// A burst is `1 / stop` packets long on average, and the path is bad for
/// the share `start / (start + stop)` of packets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Burst {
    /// The chance that a good path goes bad, for each packet.
    pub start: f64,
    /// The chance that a bad path goes good again, for each packet.
    pub stop: f64,
    /// The chance that a packet is lost while the path is bad.
    pub loss: f64,
}

impl Burst {
    /// Bursts of `length` packets on average that lose every packet, with
    /// about the share `share` of all packets lost.
    pub fn of(length: f64, share: f64) -> Self {
        let stop = 1.0 / length.max(1.0);
        let share = share.clamp(0.0, 0.99);
        Self {
            start: stop * share / (1.0 - share),
            stop,
            loss: 1.0,
        }
    }
}

/// One way of a simulated network path. Times are in microseconds.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Path {
    /// Microseconds a packet takes after the bottleneck, at the least.
    pub delay: u64,
    /// Most microseconds a packet may take on top of `delay`.
    pub jitter: u64,
    /// The share of packets lost at random, from 0 to 1.
    pub loss: f64,
    /// Burst loss, if any.
    pub burst: Option<Burst>,
    /// The share of packets held back, from 0 to 1.
    pub reorder: f64,
    /// Microseconds a held-back packet takes on top of the rest.
    pub reorder_delay: u64,
    /// A time (in microseconds) when every packet is lost.
    pub outage: Option<Range<u64>>,
    /// The bottleneck the packets go through, if any.
    pub bottleneck: Option<BottleneckId>,
}

impl Path {
    /// A path with this delay in microseconds, and nothing else.
    pub fn with_delay(delay: u64) -> Self {
        Self {
            delay,
            ..Self::default()
        }
    }
}

/// A path in a [`Net`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathId(usize);

/// A bottleneck in a [`Net`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BottleneckId(usize);

/// What happened to the packets sent on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathStats {
    /// Packets given to [`Net::send`].
    pub sent: u64,
    /// Their payload bytes.
    pub sent_bytes: u64,
    /// Lost in an outage.
    pub lost_outage: u64,
    /// Lost at random.
    pub lost_random: u64,
    /// Lost in a burst.
    pub lost_burst: u64,
    /// Dropped because the bottleneck queue was full.
    pub dropped_queue: u64,
    /// Held back, so later packets may get there first.
    pub held_back: u64,
    /// Put in the queue of the [`Sched`], to get to the other end.
    pub delivered: u64,
}

impl PathStats {
    /// Every packet that did not get to the other end, for any reason.
    pub fn lost(&self) -> u64 {
        self.lost_outage + self.lost_random + self.lost_burst + self.dropped_queue
    }
}

/// What happened at a bottleneck.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BottleneckStats {
    /// Packets sent on the line.
    pub packets: u64,
    /// Their payload bytes.
    pub bytes: u64,
    /// Packets dropped because the queue was full.
    pub dropped: u64,
    /// The longest wait in the queue, in nanoseconds.
    pub max_wait: u64,
    /// Nanoseconds the line was busy.
    pub busy: u64,
}

#[derive(Debug)]
struct PathState {
    path: Path,
    /// For [`Burst`]: the path is bad now.
    bad: bool,
    stats: PathStats,
}

#[derive(Debug)]
struct BottleneckState {
    spec: Bottleneck,
    /// The time (in nanoseconds) when the line is free again.
    free_at: u64,
    stats: BottleneckStats,
}

/// Simulated network paths and bottlenecks over one [`Sched`], with time in
/// microseconds. Things of type `T` (packets, or other events of a test)
/// are in the queue of the [`Sched`].
#[derive(Debug)]
pub struct Net<T> {
    sched: Sched<T>,
    paths: Vec<PathState>,
    bottlenecks: Vec<BottleneckState>,
}

impl<T> Net<T> {
    /// A network with no paths at time 0. All random choices come from
    /// `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            sched: Sched::with_tick(seed, TICK),
            paths: Vec::new(),
            bottlenecks: Vec::new(),
        }
    }

    /// Adds a bottleneck that paths can go through.
    pub fn add_bottleneck(&mut self, spec: Bottleneck) -> BottleneckId {
        self.bottlenecks.push(BottleneckState {
            spec,
            free_at: 0,
            stats: BottleneckStats::default(),
        });
        BottleneckId(self.bottlenecks.len() - 1)
    }

    /// Adds a one-way path.
    ///
    /// # Panics
    ///
    /// When the path goes through a bottleneck of another [`Net`].
    pub fn add_path(&mut self, path: Path) -> PathId {
        if let Some(BottleneckId(b)) = path.bottleneck {
            assert!(b < self.bottlenecks.len(), "no such bottleneck");
        }
        self.paths.push(PathState {
            path,
            bad: false,
            stats: PathStats::default(),
        });
        PathId(self.paths.len() - 1)
    }

    /// Sends a packet of `len` bytes on `path`: puts `item` in the queue at
    /// the time it gets to the other end, and gives that time. Gives `None`
    /// when the packet is lost or dropped.
    pub fn send(&mut self, path: PathId, len: usize, item: T) -> Option<u64> {
        let now = self.sched.now();
        let state = &mut self.paths[path.0];
        let random = self.sched.rng();
        let len = len as u64;
        state.stats.sent += 1;
        state.stats.sent_bytes += len;

        if state.path.outage.as_ref().is_some_and(|o| o.contains(&now)) {
            state.stats.lost_outage += 1;
            return None;
        }
        if state.path.loss > 0.0 && random.chance(state.path.loss) {
            state.stats.lost_random += 1;
            return None;
        }
        if let Some(burst) = state.path.burst {
            state.bad = if state.bad {
                !random.chance(burst.stop)
            } else {
                random.chance(burst.start)
            };
            if state.bad && random.chance(burst.loss) {
                state.stats.lost_burst += 1;
                return None;
            }
        }

        let mut at = now;
        if let Some(BottleneckId(b)) = state.path.bottleneck {
            let line = &mut self.bottlenecks[b];
            let now_nanos = now.saturating_mul(1000);
            let start = line.free_at.max(now_nanos);
            let wait = start - now_nanos;
            if wait > line.spec.queue.saturating_mul(1000) {
                line.stats.dropped += 1;
                state.stats.dropped_queue += 1;
                return None;
            }
            let send = line.spec.send_nanos(len);
            line.free_at = start + send;
            line.stats.packets += 1;
            line.stats.bytes += len;
            line.stats.busy += send;
            line.stats.max_wait = line.stats.max_wait.max(wait);
            at = line.free_at.div_ceil(1000);
        }

        at += state.path.delay + below(random, state.path.jitter);
        if state.path.reorder > 0.0 && random.chance(state.path.reorder) {
            state.stats.held_back += 1;
            at += state.path.reorder_delay;
        }
        state.stats.delivered += 1;
        self.sched.at(at, item);
        Some(at)
    }

    /// What happened to the packets on `path` so far.
    pub fn stats(&self, path: PathId) -> PathStats {
        self.paths[path.0].stats
    }

    /// What happened at `bottleneck` so far.
    pub fn bottleneck_stats(&self, bottleneck: BottleneckId) -> BottleneckStats {
        self.bottlenecks[bottleneck.0].stats
    }

    /// The time now, in microseconds.
    pub fn now(&self) -> u64 {
        self.sched.now()
    }

    /// The scheduler, to put other things in the queue (such as the timers
    /// of a test) and to take them out.
    pub fn sched(&mut self) -> &mut Sched<T> {
        &mut self.sched
    }

    /// Like [`Sched::next_until`]: the first thing at `limit` or before it,
    /// or `None` with the time moved to `limit`.
    pub fn next_until(&mut self, limit: u64) -> Option<(u64, T)> {
        self.sched.next_until(limit)
    }
}

/// A number from 0 to `n` (both in).
fn below(random: &mut Random, n: u64) -> u64 {
    random.below(n.saturating_add(1))
}

#[cfg(test)]
mod congestion_tests;
#[cfg(test)]
mod rack_tests;
#[cfg(test)]
mod tests;
