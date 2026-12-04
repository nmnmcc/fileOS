// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// Sends `count` packets of `len` bytes on `path`, one every `gap`
/// microseconds, and gives the packet numbers with the times they get
/// there, in the order they get there.
fn run(net: &mut Net<u32>, path: PathId, count: u32, len: usize, gap: u64) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    for n in 0..count {
        let at = u64::from(n) * gap;
        while let Some(got) = net.next_until(at) {
            out.push(got);
        }
        let _ = net.send(path, len, n);
    }
    out.extend(std::iter::from_fn(|| net.sched().next()));
    out
}

#[test]
fn a_bottleneck_sends_at_its_rate() {
    let mut net = Net::new(1);
    let line = net.add_bottleneck(Bottleneck::mbit(10, 1000));
    let path = net.add_path(Path {
        bottleneck: Some(line),
        ..Path::with_delay(15_000)
    });
    // 1000 B of payload and 65 B of overhead are 8520 bits: 852 µs at
    // 10 Mbit/s. All 100 are sent at time 0, so they leave one by one.
    let got = run(&mut net, path, 100, 1000, 0);
    assert_eq!(got.len(), 100);
    assert_eq!(got[0], (15_000 + 852, 0));
    assert_eq!(got[99], (15_000 + 85_200, 99));
    assert!(
        got.iter().map(|&(_, n)| n).is_sorted(),
        "one queue keeps the order"
    );
    let stats = net.bottleneck_stats(line);
    assert_eq!(stats.packets, 100);
    assert_eq!(stats.busy, 85_200_000);
    assert_eq!(stats.max_wait, 99 * 852_000);
}

#[test]
fn a_full_queue_drops_the_packets_at_its_tail() {
    let mut net = Net::new(1);
    // 852 µs for each packet and a 10 ms queue: the 13th packet would wait
    // 10.224 ms, so it and every packet after it in the burst is dropped.
    let line = net.add_bottleneck(Bottleneck::mbit(10, 10));
    let path = net.add_path(Path {
        bottleneck: Some(line),
        ..Path::default()
    });
    let got = run(&mut net, path, 40, 1000, 0);
    let numbers: Vec<u32> = got.iter().map(|&(_, n)| n).collect();
    assert_eq!(numbers, (0..12).collect::<Vec<_>>());
    assert_eq!(net.stats(path).dropped_queue, 28);
    assert_eq!(net.bottleneck_stats(line).dropped, 28);

    // Sent slower than the line, nothing waits and nothing is dropped.
    let mut net = Net::new(1);
    let line = net.add_bottleneck(Bottleneck::mbit(10, 0));
    let path = net.add_path(Path {
        bottleneck: Some(line),
        ..Path::default()
    });
    assert_eq!(run(&mut net, path, 40, 1000, 900).len(), 40);
    assert_eq!(net.bottleneck_stats(line).max_wait, 0);
}

#[test]
fn two_paths_share_one_bottleneck_queue() {
    let mut net = Net::new(1);
    let line = net.add_bottleneck(Bottleneck::mbit(10, 1000));
    let a = net.add_path(Path {
        bottleneck: Some(line),
        ..Path::with_delay(1000)
    });
    let b = net.add_path(Path {
        bottleneck: Some(line),
        ..Path::with_delay(5000)
    });
    // a and b send at the same time; together they take the line twice as
    // long as one of them alone.
    for n in 0..10 {
        net.send(a, 1000, n);
        net.send(b, 1000, 100 + n);
    }
    let got: Vec<(u64, u32)> = std::iter::from_fn(|| net.sched().next()).collect();
    let last_a = got.iter().filter(|g| g.1 < 100).map(|g| g.0).max();
    let last_b = got.iter().filter(|g| g.1 >= 100).map(|g| g.0).max();
    assert_eq!(last_a, Some(1000 + 19 * 852));
    assert_eq!(last_b, Some(5000 + 20 * 852));
    assert_eq!(net.bottleneck_stats(line).packets, 20);
}

#[test]
fn random_loss_takes_about_its_share() {
    let mut net = Net::new(3);
    let path = net.add_path(Path {
        loss: 0.05,
        ..Path::with_delay(10)
    });
    let got = run(&mut net, path, 20_000, 100, 10);
    let stats = net.stats(path);
    assert_eq!(stats.lost_random as usize, 20_000 - got.len());
    assert!((800..1200).contains(&stats.lost_random), "{stats:?}");
}

#[test]
fn burst_loss_comes_in_runs() {
    let mut net = Net::new(4);
    let path = net.add_path(Path {
        burst: Some(Burst::of(8.0, 0.02)),
        ..Path::with_delay(10)
    });
    let got = run(&mut net, path, 50_000, 100, 10);
    let stats = net.stats(path);
    assert!((600..1500).contains(&stats.lost_burst), "{stats:?}");
    // Count the runs of lost packets: about 1 for each 8 lost.
    let mut seen = vec![false; 50_000];
    for &(_, n) in &got {
        seen[n as usize] = true;
    }
    let runs = seen.windows(2).filter(|w| w[0] && !w[1]).count() as u64;
    let mean = stats.lost_burst as f64 / runs as f64;
    assert!((5.0..12.0).contains(&mean), "mean run {mean}");
}

#[test]
fn an_outage_loses_every_packet_in_it() {
    let mut net = Net::new(1);
    let path = net.add_path(Path {
        outage: Some(1000..2000),
        ..Path::with_delay(10)
    });
    let got = run(&mut net, path, 300, 100, 10);
    assert_eq!(got.len(), 200);
    assert!(got.iter().all(|&(_, n)| !(100..200).contains(&n)));
    assert_eq!(net.stats(path).lost_outage, 100);
}

#[test]
fn reorder_holds_some_packets_back() {
    let mut net = Net::new(5);
    let path = net.add_path(Path {
        reorder: 0.01,
        reorder_delay: 2000,
        ..Path::with_delay(15_000)
    });
    let got = run(&mut net, path, 10_000, 100, 100);
    assert_eq!(got.len(), 10_000);
    let held = net.stats(path).held_back;
    assert!((60..150).contains(&held), "{held}");
    // A held-back packet comes 2 ms late, after the next 20 packets.
    let late = got.windows(2).filter(|w| w[0].1 > w[1].1).count() as u64;
    assert_eq!(late, held);
}

#[test]
fn jitter_stays_in_its_bounds() {
    let mut net = Net::new(6);
    let path = net.add_path(Path {
        jitter: 500,
        ..Path::with_delay(1000)
    });
    let got = run(&mut net, path, 1000, 100, 1000);
    for &(time, n) in &got {
        let wait = time - u64::from(n) * 1000;
        assert!((1000..=1500).contains(&wait), "{wait}");
    }
}

/// A run with every part of the model at once.
fn everything(seed: u64) -> (Vec<(u64, u32)>, PathStats, PathStats) {
    let mut net = Net::new(seed);
    let line = net.add_bottleneck(Bottleneck::mbit(20, 5));
    let a = net.add_path(Path {
        delay: 15_000,
        jitter: 200,
        loss: 0.01,
        burst: Some(Burst::of(4.0, 0.01)),
        reorder: 0.01,
        reorder_delay: 2000,
        outage: Some(30_000..31_000),
        bottleneck: Some(line),
    });
    let b = net.add_path(Path {
        loss: 0.01,
        bottleneck: Some(line),
        ..Path::with_delay(5000)
    });
    let mut out = Vec::new();
    for n in 0..5000 {
        let at = u64::from(n) * 300;
        while let Some(got) = net.next_until(at) {
            out.push(got);
        }
        let _ = net.send(if n % 3 == 0 { b } else { a }, 1100, n);
    }
    out.extend(std::iter::from_fn(|| net.sched().next()));
    (out, net.stats(a), net.stats(b))
}

#[test]
fn the_same_seed_gives_the_same_run() {
    let (got, a, b) = everything(9);
    assert!(a.lost_random > 0 && a.lost_burst > 0 && a.lost_outage > 0);
    assert!(
        a.dropped_queue + b.dropped_queue > 0,
        "the line is full at times"
    );
    assert!(a.held_back > 0);
    let other = std::thread::spawn(|| everything(9)).join();
    assert_eq!(Some((got.clone(), a, b)), other.ok());
    assert_ne!(got, everything(10).0, "another seed gives another run");
}
