// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// What happens in [`run`].
#[derive(Debug, Clone, Copy)]
enum Event {
    /// Time to send packet `n`.
    Send(u32),
    /// Packet `n` gets to the other end.
    Arrive(u32),
}

/// Sends 100 packets over a link with jitter, loss and reorder, one every
/// millisecond, and gives the packets that get there, with their times, in
/// the order they get there.
fn run(seed: u64) -> Vec<(u64, u32)> {
    let link = Link {
        delay: 20,
        jitter: 10,
        loss: 0.1,
        reorder: 0.1,
    };
    let mut sched = Sched::new(seed);
    for n in 0..100 {
        sched.at(n.into(), Event::Send(n));
    }
    let mut out = Vec::new();
    while let Some((time, event)) = sched.next() {
        match event {
            Event::Send(n) => {
                let _ = sched.send(&link, Event::Arrive(n));
            }
            Event::Arrive(n) => out.push((time, n)),
        }
    }
    out
}

#[test]
fn the_same_seed_gives_the_same_order() {
    let a = run(7);
    assert!(a.is_sorted_by_key(|&(time, _)| time));
    assert!(a.len() < 100, "some are lost");
    assert!(
        a.windows(2).any(|w| w[0].1 > w[1].1),
        "some get there out of order"
    );
    assert_eq!(a, run(7));
    assert_ne!(a, run(8), "another seed gives another run");

    let mut x = Sched::<()>::new(1);
    let mut y = Sched::<()>::new(1);
    let (mut bx, mut by) = ([0; 13], [0; 13]);
    x.fill(&mut bx);
    y.fill(&mut by);
    assert_eq!(bx, by);
    assert_eq!(x.random(), y.random());
}

#[test]
fn items_come_in_time_order() {
    let mut sched = Sched::new(0);
    sched.at(30, "c");
    sched.at(10, "a");
    sched.after(20, "b1");
    sched.at(20, "b2");
    assert_eq!(sched.peek(), Some(10));
    assert_eq!(sched.len(), 4);
    assert_eq!(sched.next(), Some((10, "a")));
    assert_eq!(sched.now(), 10);
    // In the past: taken as now, and after what is already at now.
    sched.at(5, "now");
    // At one time, in the order they were put in.
    assert_eq!(sched.next(), Some((10, "now")));
    assert_eq!(sched.next(), Some((20, "b1")));
    assert_eq!(sched.next(), Some((20, "b2")));
    // Nothing until 25: the time moves to 25.
    assert_eq!(sched.next_until(25), None);
    assert_eq!(sched.now(), 25);
    assert_eq!(sched.next_until(30), Some((30, "c")));
    assert_eq!(sched.next(), None);
    assert!(sched.is_empty());
    assert_eq!(sched.now(), 30, "an empty queue does not move the time");
    // A limit in the past does not move the time back.
    assert_eq!(sched.next_until(1), None);
    assert_eq!(sched.now(), 30);
}

#[test]
fn a_lossy_link_drops_about_its_share() {
    let link = Link {
        delay: 50,
        jitter: 0,
        loss: 0.25,
        reorder: 0.0,
    };
    let mut sched = Sched::new(3);
    let sent = 10_000;
    let mut kept = 0;
    for n in 0..sent {
        if sched.send(&link, n) {
            kept += 1;
        }
    }
    assert_eq!(sched.len(), kept);
    let lost = f64::from(sent - u32::try_from(kept).expect("small")) / f64::from(sent);
    assert!((0.23..0.27).contains(&lost), "lost {lost}");
    // With no jitter and no reorder, every packet takes the delay, and the
    // order stays.
    let mut last = None;
    for (time, n) in sched {
        assert_eq!(time, 50);
        assert!(last < Some(n));
        last = Some(n);
    }

    // A perfect link loses nothing.
    let mut sched = Sched::new(3);
    assert!((0..1000).all(|n| sched.send(&Link::with_delay(1), n)));
    // A link that loses all loses all.
    let all = Link {
        loss: 1.0,
        ..Link::default()
    };
    assert!((0..1000).all(|n| !sched.send(&all, n)));
}

#[test]
fn jitter_and_reorder_stay_in_their_bounds() {
    let link = Link {
        delay: 10,
        jitter: 5,
        loss: 0.0,
        reorder: 0.5,
    };
    let mut random = Random::new(9);
    let (mut held, mut plain) = (0, 0);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..10_000 {
        let t = link.transit(&mut random).expect("no loss");
        seen.insert(t);
        if t > 15 {
            assert!((25..=30).contains(&t), "{t}");
            held += 1;
        } else {
            assert!((10..=15).contains(&t), "{t}");
            plain += 1;
        }
    }
    assert_eq!(seen.len(), 12, "every time in the bounds comes up");
    assert!((4_500..5_500).contains(&held), "{held} of {plain}");
}

#[test]
fn instant_moves_with_virtual_time() {
    let mut sched = Sched::new(0);
    let start = sched.instant();
    assert_eq!(start, base());
    assert_eq!(ms(start), 0);
    sched.at(1_500, "x");
    let _ = sched.next();
    assert_eq!(sched.instant() - start, Duration::from_millis(1_500));
    assert_eq!(ms(sched.instant()), 1_500);
    // A part of a millisecond counts as a whole one: a timer is never early.
    assert_eq!(ms(start + Duration::from_micros(1_500_001)), 1_501);
    assert_eq!(
        ms(start.checked_sub(Duration::from_secs(1)).unwrap_or(start)),
        0
    );
    // The base is the same for every scheduler.
    assert_eq!(Sched::<()>::new(5).instant(), start);
}

/// The bytes the first draws from `seed` give, cut at `cuts`.
fn want(seed: u64, cuts: &[usize]) -> [u8; 32] {
    let mut want = [0; 32];
    let mut r = Random::new(seed);
    let mut from = 0;
    for &to in cuts.iter().chain([&32]) {
        r.fill(&mut want[from..to]);
        from = to;
    }
    want
}

#[test]
fn two_threads_with_different_seeds_do_not_share_randomness() {
    use std::sync::{Arc, Barrier};

    // Both threads are given their seeds before either one draws, and then
    // they draw in turn. With one fill for the whole process, the second
    // seed would take the place of the first, and the draws of one thread
    // would move the other on.
    const CUTS: [usize; 3] = [7, 8, 20];
    let barrier = Arc::new(Barrier::new(2));
    let thread = |seed: u64, turn: usize| {
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            seed_thread(seed);
            barrier.wait();
            let mut got = [0; 32];
            let mut from = 0;
            for to in CUTS.iter().copied().chain([32]) {
                for t in 0..2 {
                    if t == turn {
                        thread_fill(&mut got[from..to]);
                    }
                    barrier.wait();
                }
                from = to;
            }
            got
        })
    };
    let one = thread(1, 0);
    let two = thread(2, 1);
    let (one, two) = (
        one.join().expect("thread one"),
        two.join().expect("thread two"),
    );
    assert_eq!(one, want(1, &CUTS), "thread one gets the bytes of seed 1");
    assert_eq!(two, want(2, &CUTS), "thread two gets the bytes of seed 2");
    assert_ne!(one, two);

    // A seed and draws on another thread do not change the place of this
    // thread in its own bytes.
    seed_thread(3);
    let mut first = [0; 7];
    thread_fill(&mut first);
    std::thread::spawn(|| {
        seed_thread(4);
        let mut b = [0; 32];
        thread_fill(&mut b);
        assert_eq!(b, want(4, &[]));
    })
    .join()
    .expect("other thread");
    let mut got = [0; 32];
    got[..7].copy_from_slice(&first);
    thread_fill(&mut got[7..]);
    assert_eq!(got, want(3, &[7]), "this thread goes on from its own seed");

    // A seed again starts again.
    seed_thread(4);
    let mut a = [0; 8];
    thread_fill(&mut a);
    seed_thread(4);
    let mut b = [0; 8];
    thread_fill(&mut b);
    assert_eq!(a, b);

    // The fill is a plain `fn(&mut [u8])`.
    let _: fn(&mut [u8]) = thread_fill;
}

#[test]
fn a_thread_with_no_seed_stops() {
    let result = std::thread::spawn(|| thread_fill(&mut [0; 4])).join();
    assert!(result.is_err(), "a fill with no seed panics");
}

#[test]
fn a_tick_can_be_a_microsecond() {
    let mut sched = Sched::with_tick(0, Duration::from_micros(1));
    assert_eq!(sched.tick(), Duration::from_micros(1));
    sched.at(1_500_001, "x");
    let _ = sched.next();
    assert_eq!(sched.elapsed(), Duration::from_micros(1_500_001));
    assert_eq!(sched.instant() - base(), Duration::from_micros(1_500_001));
    assert_eq!(ms(sched.instant()), 1_501);
    assert_eq!(Sched::<()>::new(0).tick(), Duration::from_millis(1));
}

#[test]
fn the_seed_of_a_thread_also_seeds_fastrand() {
    let draw = |seed| {
        seed_thread(seed);
        (0..4).map(|_| fastrand::u64(..)).collect::<Vec<_>>()
    };
    let a = draw(11);
    assert_eq!(a, draw(11));
    assert_ne!(a, draw(12));
    // Another thread with the same seed draws the same numbers.
    assert_eq!(Some(a), std::thread::spawn(move || draw(11)).join().ok());
}
