// SPDX-License-Identifier: AGPL-3.0-only

//! One deterministic scheduler for every simulated world.
//!
//! [`Sched`] keeps the time (in virtual milliseconds), a queue of things
//! that happen at a time, and a random number maker from a seed. The same
//! seed and the same calls give the same order every time. Things at the
//! same time come out in the order they were put in.
//!
//! [`Link`] says how a simulated network path works: its delay, jitter,
//! loss and reorder. [`Sched::send`] uses it to put a packet in the queue
//! at the time it gets to the other end, or not at all when it is lost.
//!
//! Code that wants an [`Instant`] (as WebRTC code does) gets one from
//! [`Sched::instant`]: a fixed base plus the virtual time. No real clock is
//! read after the base is made.
//!
//! [`seed_thread`] and [`thread_fill`] give random bytes from a seed for
//! code that takes a plain `fn(&mut [u8])` for its random numbers, such as
//! the random fill of a WebRTC library. Every thread has its own seed, so
//! tests that run at the same time do not change each other's runs.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// A small random number maker (`SplitMix64`). It is fast and gives the
/// same numbers from the same seed. It is not for keys or secrets.
#[derive(Debug, Clone)]
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next random number.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Fills all of `buf` with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    /// A number from 0 up to `n` (but not `n`). Gives 0 when `n` is 0.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// A number from 0 up to 1 (but not 1), from the top 53 bits.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1_u64 << 53) as f64
    }

    /// `true` with the chance `p` (0 is never, 1 is always).
    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }
}

/// How a simulated network path works.
///
/// A packet takes `delay` milliseconds, plus from 0 to `jitter` more. Jitter
/// alone can change the order of packets sent close together. Of all
/// packets, the share `loss` is lost, and the share `reorder` is held back
/// for one more `delay + jitter`, so packets sent after it may get there
/// first.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Link {
    /// Milliseconds a packet takes, at the least.
    pub delay: u64,
    /// Most milliseconds a packet may take on top of `delay`.
    pub jitter: u64,
    /// The share of packets that are lost, from 0 to 1.
    pub loss: f64,
    /// The share of packets that are held back, from 0 to 1.
    pub reorder: f64,
}

impl Link {
    /// A path with this delay, no jitter, and no loss or reorder.
    pub fn with_delay(delay: u64) -> Self {
        Self {
            delay,
            ..Self::default()
        }
    }

    /// How many milliseconds after it is sent a packet gets to the other
    /// end, or `None` when it is lost. Random choices come from `random`.
    pub fn transit(&self, random: &mut Random) -> Option<u64> {
        if self.loss > 0.0 && random.chance(self.loss) {
            return None;
        }
        let one = self.delay + random.below(self.jitter.saturating_add(1));
        if self.reorder > 0.0 && random.chance(self.reorder) {
            Some(one + self.delay + self.jitter)
        } else {
            Some(one)
        }
    }
}

/// The base of every [`Sched::instant`]. It is made once for the process,
/// the first time it is needed.
pub fn base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// The virtual time of `instant`, in milliseconds: the other way from
/// [`Sched::instant`]. A part of a millisecond counts as a whole one, so a
/// timer is never early. An instant before [`base`] is time 0.
pub fn ms(instant: Instant) -> u64 {
    let d = instant.saturating_duration_since(base());
    let ms = d.as_millis() + u128::from(!d.subsec_nanos().is_multiple_of(1_000_000));
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// A queue of things of type `T` that happen at a virtual time, with a
/// seeded random number maker.
///
/// It is an [`Iterator`]: `next` takes out the first thing, with its time,
/// and moves the time on to it.
#[derive(Debug)]
pub struct Sched<T> {
    now: u64,
    /// Things by time, then by the order they were put in.
    queue: BTreeMap<(u64, u64), T>,
    /// How many things were put in, for the order of things at one time.
    count: u64,
    random: Random,
}

impl<T> Sched<T> {
    /// An empty queue at time 0. All random choices come from `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            now: 0,
            queue: BTreeMap::new(),
            count: 0,
            random: Random::new(seed),
        }
    }

    /// The virtual time now, in milliseconds.
    pub fn now(&self) -> u64 {
        self.now
    }

    /// The virtual time now as an [`Instant`]: [`base`] plus [`Self::now`].
    pub fn instant(&self) -> Instant {
        base() + Duration::from_millis(self.now)
    }

    /// Puts `item` in the queue at the time `ms`. A time before now is
    /// taken as now, as nothing can happen in the past.
    pub fn at(&mut self, ms: u64, item: T) {
        let time = ms.max(self.now);
        self.queue.insert((time, self.count), item);
        self.count += 1;
    }

    /// Puts `item` in the queue `delay` milliseconds from now.
    pub fn after(&mut self, delay: u64, item: T) {
        self.at(self.now.saturating_add(delay), item);
    }

    /// Sends `item` over `link`: puts it in the queue at the time it gets
    /// to the other end. Gives `false` when it is lost.
    pub fn send(&mut self, link: &Link, item: T) -> bool {
        match link.transit(&mut self.random) {
            Some(delay) => {
                self.after(delay, item);
                true
            }
            None => false,
        }
    }

    /// Like [`Iterator::next`], but only for things at `limit` or before it.
    /// When there are none, the time moves to `limit` (if it is later than
    /// now) and this gives `None`.
    pub fn next_until(&mut self, limit: u64) -> Option<(u64, T)> {
        match self.queue.first_key_value() {
            Some((&(time, _), _)) if time <= limit => self.next(),
            _ => {
                self.now = self.now.max(limit);
                None
            }
        }
    }

    /// The time of the first thing in the queue.
    pub fn peek(&self) -> Option<u64> {
        self.queue.first_key_value().map(|(&(time, _), _)| time)
    }

    /// How many things are in the queue.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// A random number from the seed.
    pub fn random(&mut self) -> u64 {
        self.random.next_u64()
    }

    /// Fills all of `buf` with random bytes from the seed.
    pub fn fill(&mut self, buf: &mut [u8]) {
        self.random.fill(buf);
    }

    /// The random number maker, for other random choices.
    pub fn rng(&mut self) -> &mut Random {
        &mut self.random
    }
}

impl<T> Iterator for Sched<T> {
    type Item = (u64, T);

    /// Takes the first thing out of the queue and moves the time to its
    /// time. `None` when the queue is empty.
    fn next(&mut self) -> Option<(u64, T)> {
        let ((time, _), item) = self.queue.pop_first()?;
        self.now = time;
        Some((time, item))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        // More things may be put in while it runs.
        (self.queue.len(), None)
    }
}

thread_local! {
    static THREAD: RefCell<Option<Random>> = const { RefCell::new(None) };
}

/// Gives this thread its own random bytes from `seed`, for [`thread_fill`].
/// Call it again to start again from a new seed.
pub fn seed_thread(seed: u64) {
    THREAD.with(|t| *t.borrow_mut() = Some(Random::new(seed)));
}

/// Fills all of `buf` with random bytes from the seed of this thread. It is
/// a plain `fn(&mut [u8])`, so it can be given to code that takes one for
/// its random numbers.
///
/// # Panics
///
/// When [`seed_thread`] was not called on this thread. Random bytes that
/// do not come from a seed would make a run different every time, so this
/// stops the test in place of that.
pub fn thread_fill(buf: &mut [u8]) {
    THREAD.with(|t| {
        t.borrow_mut()
            .as_mut()
            .expect("seed_thread was not called on this thread")
            .fill(buf);
    });
}

#[cfg(test)]
mod tests;
