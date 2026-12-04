// SPDX-License-Identifier: Apache-2.0

//! fileOS fork: congestion control as a policy that can be replaced.

#[cfg(test)]
// The loops below drop each event before they get the next one, in Edition 2021 and 2024 alike.
#[allow(tail_expr_drop_order)]
pub(crate) mod sim {
    //! Two sockets on a simulated line, for the tests of the congestion code. All time is
    //! simulated, and every random choice comes from the seed, so a run gives the same packets
    //! at the same times on any machine.

    use crate::api::Message;
    use crate::api::Options;
    use crate::api::PpId;
    use crate::api::SendOptions;
    use crate::api::SocketEvent;
    use crate::api::SocketTime;
    use crate::api::StreamId;
    use bytes::Bytes;
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    use std::time::Duration;

    /// What the line from A to B is like. B to A has the same delay and loss, and nothing else.
    #[derive(Clone, Debug)]
    pub(crate) struct Line {
        pub rtt_ms: u64,
        /// Random loss in each direction, from 0 to 1.
        pub loss: f64,
        /// The share of packets from A to B held back by `reorder_us`.
        pub reorder: f64,
        pub reorder_us: u64,
        /// The bottleneck from A to B, in bits per second. 0 for none.
        pub rate_bps: u64,
        /// The longest wait in the queue of the bottleneck.
        pub queue_ms: u64,
        /// Packets from A to B sent in this time (in microseconds) are lost.
        pub outage: Option<(u64, u64)>,
    }

    impl Line {
        pub fn new(rtt_ms: u64) -> Self {
            Self {
                rtt_ms,
                loss: 0.0,
                reorder: 0.0,
                reorder_us: 2000,
                rate_bps: 0,
                queue_ms: 50,
                outage: None,
            }
        }
    }

    #[derive(Debug, Default)]
    pub(crate) struct Outcome {
        pub bulk_bytes: u64,
        pub mb_per_s: f64,
        pub pings: usize,
        /// Packets from A to B that the line lost or dropped.
        pub drops: u64,
        pub rtx_packets: usize,
        pub errors: Vec<String>,
        /// FNV-1a of every packet, who sent it and when, and every message B got and when.
        pub trace: u64,
        /// The times (in microseconds) A asked to be woken at, and the time it was then.
        pub wakeups: Vec<(u64, u64)>,
        pub packets_a: u64,
    }

    fn fnv(hash: &mut u64, bytes: &[u8]) {
        for b in bytes {
            *hash ^= u64::from(*b);
            *hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }

    fn at(us: u64) -> SocketTime {
        SocketTime::zero() + Duration::from_micros(us)
    }

    /// The microsecond at or after `t`, so a timer is never early.
    fn micros(t: SocketTime) -> u64 {
        if t == SocketTime::infinite_future() {
            u64::MAX
        } else {
            u64::try_from((t - SocketTime::zero()).as_nanos().div_ceil(1000)).unwrap_or(u64::MAX)
        }
    }

    /// Runs A (bulk sender, with a small message every 100 ms if `pings`) and B (receiver) for
    /// `secs` simulated seconds.
    pub(crate) fn simulate(
        line: &Line,
        options: &Options,
        seed: u64,
        secs: u64,
        pings: bool,
    ) -> Outcome {
        crate::seed_thread_rng(seed);
        let mut rng = fastrand::Rng::with_seed(seed);
        let mut a = crate::new_socket("A", options);
        let mut b = crate::new_socket("B", options);
        let one_way = line.rtt_ms * 500;
        let mut busy_until = 0;
        let mut wire: BinaryHeap<Reverse<(u64, u64, bool, Bytes)>> = BinaryHeap::new();
        let mut order = 0;
        let mut out = Outcome { trace: 0xcbf2_9ce4_8422_2325, ..Outcome::default() };
        let end = secs * 1_000_000;
        let mut now: u64 = 0;
        let mut connected_at = None;
        let mut next_ping = 0;
        let buffer = 1 << 20;
        let bulk = Bytes::from(vec![7u8; 65536]);

        a.connect();
        loop {
            loop {
                let mut events = 0;
                for (from_a, socket) in [(true, &mut a), (false, &mut b)] {
                    while let Some(event) = socket.poll_event() {
                        events += 1;
                        match event {
                            SocketEvent::SendPacket(packet) => {
                                fnv(&mut out.trace, &now.to_le_bytes());
                                fnv(&mut out.trace, &[u8::from(from_a)]);
                                fnv(&mut out.trace, &packet);
                                if from_a {
                                    out.packets_a += 1;
                                }
                                let loss = rng.f64() < line.loss;
                                let mut arrival = Some(now + one_way);
                                if loss || (from_a && line.outage.is_some_and(|(s, e)| (s..e).contains(&now))) {
                                    arrival = None;
                                } else if from_a && line.rate_bps > 0 {
                                    let send = (packet.len() as u64 + 65) * 8 * 1_000_000
                                        / line.rate_bps;
                                    let start = busy_until.max(now);
                                    if start - now > line.queue_ms * 1000 {
                                        arrival = None;
                                    } else {
                                        busy_until = start + send;
                                        arrival = Some(busy_until + one_way);
                                    }
                                }
                                if let Some(mut t) = arrival {
                                    if from_a && line.reorder > 0.0 && rng.f64() < line.reorder {
                                        t += line.reorder_us;
                                    }
                                    order += 1;
                                    wire.push(Reverse((t, order, from_a, packet)));
                                } else if from_a {
                                    out.drops += 1;
                                }
                            }
                            SocketEvent::OnConnected() if from_a => connected_at = Some(now),
                            SocketEvent::OnAborted(kind, reason)
                            | SocketEvent::OnError(kind, reason) => {
                                out.errors.push(format!("{from_a} {kind:?} {reason}"));
                            }
                            _ => {}
                        }
                    }
                }
                while let Some(message) = b.get_next_message() {
                    fnv(&mut out.trace, &now.to_le_bytes());
                    fnv(&mut out.trace, &message.stream_id.0.to_le_bytes());
                    match message.stream_id {
                        StreamId(0) => out.pings += 1,
                        _ => out.bulk_bytes += message.payload.len() as u64,
                    }
                }
                while a.get_next_message().is_some() {}
                if connected_at.is_some() {
                    if pings && now >= next_ping {
                        let ping = Bytes::copy_from_slice(&now.to_le_bytes());
                        let _ = a
                            .send(Message::new(StreamId(0), PpId(53), ping), &SendOptions::default());
                        next_ping = now + 100_000;
                    }
                    while a.buffered_amount(StreamId(1)) + bulk.len() <= buffer {
                        let message = Message::new(StreamId(1), PpId(53), bulk.clone());
                        if a.send(message, &SendOptions::default()).is_err() {
                            break;
                        }
                        events += 1;
                    }
                }
                if events == 0 {
                    break;
                }
            }

            let timer_a = micros(a.poll_timeout());
            out.wakeups.push((timer_a, now));
            let mut next = timer_a.min(micros(b.poll_timeout()));
            if let Some(Reverse((t, ..))) = wire.peek() {
                next = next.min(*t);
            }
            if pings && connected_at.is_some() {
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
        out.mb_per_s = out.bulk_bytes as f64 / (now - connected_at) as f64;
        out.rtx_packets = a.get_metrics().map_or(0, |m| m.rtx_packets_count);
        out
    }

    /// The options of these tests: large buffers, as in fileos-sim.
    pub(crate) fn options() -> Options {
        Options {
            max_receiver_window_buffer_size: 5 << 20,
            max_send_buffer_size: 2 << 20,
            per_stream_send_queue_limit: 2 << 20,
            max_message_size: 1 << 20,
            ..Options::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sim::*;

    /// A run with loss, reordering, a bottleneck that drops and pings, so fast retransmit, fast
    /// recovery and T3-rtx all happen.
    fn trace_line() -> Line {
        Line { loss: 0.01, reorder: 0.02, rate_bps: 50_000_000, queue_ms: 20, ..Line::new(30) }
    }

    #[test]
    fn the_reno_policy_gives_the_same_trace_as_before() {
        let outage = Line { loss: 0.005, outage: Some((1_000_000, 1_700_000)), ..Line::new(100) };
        let mut traces = vec![];
        for (line, seed) in [(trace_line(), 7), (outage, 3)] {
            let out = simulate(&line, &options(), seed, 10, true);
            println!("{} {} {} {} {:#x}", out.bulk_bytes, out.drops, out.rtx_packets, out.pings, out.trace);
            assert!(out.errors.is_empty(), "{:?}", out.errors);
            assert!(out.drops > 0 && out.rtx_packets > 0);
            traces.push(out.trace);
        }
        assert_eq!(traces, [0xf912_cff4_3a7a_dafa, 0x0bf4_3382_d32c_bf24]);
    }
}
