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

#[test]
fn two_threads_with_different_seeds_do_not_share_randomness() {
    fn draw(seed: u64) -> [u8; 32] {
        seed_thread(seed);
        let mut a = [0; 32];
        thread_fill(&mut a[..7]);
        thread_fill(&mut a[7..]);
        a
    }
    let one = std::thread::spawn(|| draw(1));
    let two = std::thread::spawn(|| draw(2));
    let again = std::thread::spawn(|| draw(1));
    let (one, two, again) = (
        one.join().expect("thread one"),
        two.join().expect("thread two"),
        again.join().expect("thread again"),
    );
    assert_ne!(one, two);
    assert_eq!(one, again, "draws on one thread do not change another");

    // The bytes are the ones a `Random` with the seed gives.
    let mut want = [0; 32];
    let mut r = Random::new(1);
    r.fill(&mut want[..7]);
    r.fill(&mut want[7..]);
    assert_eq!(one, want);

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
