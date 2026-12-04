// SPDX-License-Identifier: Apache-2.0
//
// fileOS fork: two sockets on a simulated line, with no DTLS. The line has a one-way delay,
// random loss, and a bottleneck with a tail-drop queue. Socket A sends bulk data on stream 1
// (64 KiB messages) and, if asked, a small message on stream 0 every 100 ms. Socket B receives.
//
// All time is simulated, so a run gives the same result for the same seed on any machine.

// The loops below drop each event before they get the next one, in Edition 2021 and 2024 alike.
#![allow(tail_expr_drop_order)]

use bytes::Bytes;
use dcsctp::api::Message;
use dcsctp::api::Options;
use dcsctp::api::PpId;
use dcsctp::api::SendOptions;
use dcsctp::api::SocketEvent;
use dcsctp::api::SocketTime;
use dcsctp::api::StreamId;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::Hash;
use std::hash::Hasher;
use std::time::Duration;

/// IPv4, UDP and DTLS headers that the line also carries for each packet.
const OVERHEAD: usize = 28 + 37;

#[derive(Clone, Copy)]
struct Line {
    rtt_ms: u64,
    /// Random loss in each direction, from 0 to 1.
    loss: f64,
    /// The bottleneck from A to B, in bits per second. 0 for none.
    rate_bps: u64,
    /// The longest time that a packet may wait in the queue of the bottleneck.
    queue_ms: u64,
    /// Every packet that gets through is sent twice.
    duplicate: bool,
    /// From 2.0 s to 2.3 s, the line drops every second packet from A to B. That makes many
    /// holes in one window, so the SACKs of B have more gap blocks than they can report.
    holes: bool,
}

#[derive(Clone, Copy)]
struct Run {
    line: Line,
    seed: u64,
    /// How long the run goes, in simulated time.
    secs: u64,
    /// How much bulk data A keeps in its send buffer.
    buffer: usize,
    mtu: usize,
    pings: bool,
}

impl Run {
    fn new(line: Line) -> Self {
        Self { line, seed: 1, secs: 10, buffer: 1 << 20, mtu: Options::default().mtu, pings: false }
    }
}

#[derive(Debug)]
struct Outcome {
    /// Bulk bytes that B got, per second, from the time A was connected.
    mb_per_s: f64,
    bulk_bytes: u64,
    pings: usize,
    max_packet_a: usize,
    max_packet_b: usize,
    /// The most gap ack blocks and duplicate TSNs in one SACK from B.
    max_gap_blocks: usize,
    max_duplicate_tsns: usize,
    drops: u64,
    errors: Vec<String>,
    /// A hash of every packet and when it was sent.
    trace: u64,
}

struct Direction {
    delay_us: u64,
    loss: f64,
    rate_bps: u64,
    queue_us: u64,
    busy_until: u64,
    drops: u64,
}

impl Direction {
    /// When the packet gets to the other end, or `None` if the line drops it.
    fn arrival(&mut self, now: u64, len: usize, rng: &mut fastrand::Rng) -> Option<u64> {
        if rng.f64() < self.loss {
            self.drops += 1;
            return None;
        }
        let mut sent = now;
        // The time to send the packet through the bottleneck, if there is one.
        if let Some(send_us) = ((len + OVERHEAD) as u64 * 8 * 1_000_000).checked_div(self.rate_bps)
        {
            let start = self.busy_until.max(now);
            if start - now > self.queue_us {
                self.drops += 1;
                return None;
            }
            self.busy_until = start + send_us;
            sent = self.busy_until;
        }
        Some(sent + self.delay_us)
    }
}

/// The number of gap ack blocks and duplicate TSNs of each SACK chunk in a packet (RFC 9260
/// sections 3.1 and 3.3.4).
fn sacks(packet: &[u8]) -> Vec<(usize, usize)> {
    let mut found = vec![];
    let mut at = 12;
    while at + 4 <= packet.len() {
        let kind = packet[at];
        let length = usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
        if kind == 3 && at + 16 <= packet.len() {
            let gaps = u16::from_be_bytes([packet[at + 12], packet[at + 13]]);
            let duplicates = u16::from_be_bytes([packet[at + 14], packet[at + 15]]);
            found.push((usize::from(gaps), usize::from(duplicates)));
        }
        if length < 4 {
            break;
        }
        at += length.div_ceil(4) * 4;
    }
    found
}

fn at(us: u64) -> SocketTime {
    SocketTime::zero() + Duration::from_micros(us)
}

fn micros(t: SocketTime) -> u64 {
    if t == SocketTime::infinite_future() {
        u64::MAX
    } else {
        (t - SocketTime::zero()).as_micros() as u64
    }
}

fn simulate(run: Run) -> Outcome {
    dcsctp::seed_thread_rng(run.seed);
    let mut rng = fastrand::Rng::with_seed(run.seed);
    let options = Options {
        mtu: run.mtu,
        max_receiver_window_buffer_size: 5 << 20,
        max_send_buffer_size: run.buffer * 2,
        per_stream_send_queue_limit: run.buffer * 2,
        max_message_size: 1 << 20,
        ..Options::default()
    };
    let mut a = dcsctp::new_socket("A", &options);
    let mut b = dcsctp::new_socket("B", &options);
    let one_way_us = run.line.rtt_ms * 500;
    let mut a_to_b = Direction {
        delay_us: one_way_us,
        loss: run.line.loss,
        rate_bps: run.line.rate_bps,
        queue_us: run.line.queue_ms * 1000,
        busy_until: 0,
        drops: 0,
    };
    let mut b_to_a = Direction {
        delay_us: one_way_us,
        loss: run.line.loss,
        rate_bps: 0,
        queue_us: 0,
        busy_until: 0,
        drops: 0,
    };
    // (arrival time, order, to B, packet)
    let mut wire: BinaryHeap<Reverse<(u64, u64, bool, Bytes)>> = BinaryHeap::new();
    let mut order = 0;
    let mut hole_count: u64 = 0;
    let mut trace = std::collections::hash_map::DefaultHasher::new();
    let end = run.secs * 1_000_000;
    let mut now = 0;
    let mut connected_at = None;
    let mut next_ping = 0;
    let mut ping_id: u64 = 0;
    let mut pings = 0;
    let mut bulk_bytes = 0;
    let mut max_packet = [0, 0];
    let mut max_gap_blocks = 0;
    let mut max_duplicate_tsns = 0;
    let mut errors = vec![];
    let bulk = Bytes::from(vec![7u8; 65536]);

    a.connect();
    loop {
        a.advance_time(at(now));
        b.advance_time(at(now));
        // Run both sockets until neither has more to say at this time.
        loop {
            let mut events = 0;
            for (from_a, socket) in [(true, &mut a), (false, &mut b)] {
                while let Some(event) = socket.poll_event() {
                    events += 1;
                    match event {
                        SocketEvent::SendPacket(packet) => {
                            let side = usize::from(!from_a);
                            max_packet[side] = max_packet[side].max(packet.len());
                            if !from_a {
                                for (gaps, duplicates) in sacks(&packet) {
                                    max_gap_blocks = max_gap_blocks.max(gaps);
                                    max_duplicate_tsns = max_duplicate_tsns.max(duplicates);
                                }
                            }
                            (now, from_a, &packet[..]).hash(&mut trace);
                            let direction = if from_a { &mut a_to_b } else { &mut b_to_a };
                            let in_holes =
                                run.line.holes && from_a && (2_000_000..2_300_000).contains(&now);
                            if in_holes {
                                hole_count += 1;
                            }
                            if in_holes && hole_count.is_multiple_of(2) {
                                direction.drops += 1;
                            } else if let Some(t) = direction.arrival(now, packet.len(), &mut rng) {
                                let copies = if run.line.duplicate { 2 } else { 1 };
                                for _ in 0..copies {
                                    order += 1;
                                    wire.push(Reverse((t, order, from_a, packet.clone())));
                                }
                            }
                        }
                        SocketEvent::OnConnected() if from_a => connected_at = Some(now),
                        SocketEvent::OnAborted(kind, reason)
                        | SocketEvent::OnError(kind, reason) => {
                            errors.push(format!(
                                "{}: {kind:?} {reason}",
                                if from_a { "A" } else { "B" }
                            ));
                        }
                        _ => {}
                    }
                }
            }
            while let Some(message) = b.get_next_message() {
                (now, message.stream_id.0, message.payload.len()).hash(&mut trace);
                match message.stream_id {
                    StreamId(0) => pings += 1,
                    _ => bulk_bytes += message.payload.len() as u64,
                }
            }
            while a.get_next_message().is_some() {}
            if connected_at.is_some() {
                if run.pings && now >= next_ping {
                    let ping = Bytes::copy_from_slice(&ping_id.to_le_bytes());
                    let _ =
                        a.send(Message::new(StreamId(0), PpId(53), ping), &SendOptions::default());
                    ping_id += 1;
                    next_ping = now + 100_000;
                }
                while a.buffered_amount(StreamId(1)) + bulk.len() <= run.buffer {
                    let message = Message::new(StreamId(1), PpId(53), bulk.clone());
                    if a.send(message, &SendOptions::default()).is_err() {
                        break;
                    }
                }
            }
            if events == 0 {
                break;
            }
        }

        // Go to the next thing that happens: a packet arrives, a timer, or a ping.
        let mut next = micros(a.poll_timeout()).min(micros(b.poll_timeout()));
        if let Some(Reverse((t, ..))) = wire.peek() {
            next = next.min(*t);
        }
        if run.pings && connected_at.is_some() {
            next = next.min(next_ping);
        }
        if next > end {
            now = end;
            break;
        }
        now = next.max(now);
        a.advance_time(at(now));
        b.advance_time(at(now));
        while let Some(Reverse((t, ..))) = wire.peek() {
            if *t > now {
                break;
            }
            let Reverse((_, _, to_b, packet)) = wire.pop().unwrap();
            if to_b {
                b.handle_input(packet);
            } else {
                a.handle_input(packet);
            }
        }
    }

    let connected_at = connected_at.expect("A connected");
    let secs = (now - connected_at) as f64 / 1e6;
    Outcome {
        mb_per_s: bulk_bytes as f64 / secs / 1e6,
        bulk_bytes,
        pings,
        max_packet_a: max_packet[0],
        max_packet_b: max_packet[1],
        max_gap_blocks,
        max_duplicate_tsns,
        drops: a_to_b.drops + b_to_a.drops,
        errors,
        trace: trace.finish(),
    }
}

/// The stall that the T3 fix (FORK.md, change 3) takes away. A bulk sender fills the 50 ms
/// queue of a 100 Mbit bottleneck at 30 ms, so the queue drops packets, and a T3-rtx expires
/// during Fast Recovery. Upstream 0.1.18 then keeps cwnd at one MTU and moves 0.22 MB/s.
#[test]
fn a_full_queue_at_30ms_and_100_mbit_moves_at_least_10_mb_per_s() {
    let line = Line {
        rtt_ms: 30,
        loss: 0.0,
        rate_bps: 100_000_000,
        queue_ms: 50,
        duplicate: false,
        holes: false,
    };
    let outcome = simulate(Run { secs: 20, ..Run::new(line) });
    println!("{outcome:?}");
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert!(outcome.drops > 0, "the queue of the bottleneck must overflow in this test");
    assert!(outcome.mb_per_s >= 10.0, "{} MB/s", outcome.mb_per_s);
}

/// A SACK reports at most 20 gap blocks and 20 duplicate TSNs, so it always fits in one packet,
/// even when the line drops every second packet of a large window and sends the rest twice. A SACK that did not
/// fit made sctp-proto (in str0m) stop with an error on a full bottleneck.
#[test]
fn sack_always_fits_the_mtu() {
    for mtu in [Options::default().mtu, 1200, 512] {
        let line =
            Line { rtt_ms: 30, loss: 0.0, rate_bps: 0, queue_ms: 0, duplicate: true, holes: true };
        let outcome = simulate(Run { secs: 4, mtu, ..Run::new(line) });
        println!("mtu {mtu}: {outcome:?}");
        assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
        // There were more holes than a SACK reports, and B reported as many as it may. B sends a
        // SACK for each packet here, so it has few duplicates to report at a time. The limit of
        // 20 for those has a unit test in src/rx/data_tracker.rs.
        assert_eq!(outcome.max_gap_blocks, 20, "mtu {mtu}");
        assert!((1..=20).contains(&outcome.max_duplicate_tsns), "mtu {mtu}");
        // B sends only control chunks: SACKs, and some HEARTBEATs.
        assert!(outcome.max_packet_b <= mtu, "mtu {mtu}: B sent {}", outcome.max_packet_b);
        assert!(outcome.max_packet_a <= mtu, "mtu {mtu}: A sent {}", outcome.max_packet_a);
        assert!(outcome.bulk_bytes > 0, "mtu {mtu}: no data got through");
    }
}

/// With the same seed, a run gives the same packets at the same times, also with two streams
/// and loss. This is what fileos-sim needs. It comes from the seed for the thread (FORK.md,
/// change 5) and from the ordered maps of streams.
#[test]
fn the_same_seed_gives_the_same_run() {
    let line = Line {
        rtt_ms: 30,
        loss: 0.02,
        rate_bps: 50_000_000,
        queue_ms: 20,
        duplicate: false,
        holes: false,
    };
    let run = Run { secs: 2, pings: true, ..Run::new(line) };
    let first = simulate(Run { seed: 5, ..run });
    let again = simulate(Run { seed: 5, ..run });
    let other = simulate(Run { seed: 6, ..run });
    assert!(first.pings > 0 && first.bulk_bytes > 0, "{first:?}");
    assert_eq!(first.trace, again.trace);
    assert_eq!(first.bulk_bytes, again.bulk_bytes);
    assert_ne!(first.trace, other.trace);
}
