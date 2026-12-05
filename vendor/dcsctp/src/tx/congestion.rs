// SPDX-License-Identifier: Apache-2.0

//! fileOS fork: congestion control as a policy that can be replaced.
//!
//! The retransmission queue finds out what happened to the data (acks, losses, T3-rtx expiry,
//! spurious losses) and asks a [`CongestionControl`] how much may be in flight. The queue keeps
//! loss detection (the 3-dupack rule or RACK-TLP), Fast Recovery and pacing. The policy keeps
//! cwnd, ssthresh and how they change. [`Reno`] is the policy of RFC 9260, as upstream dcsctp has
//! it. A rate-based policy can come in place of it without a change to the queue: every ack
//! gives it the bytes acked, an RTT sample, the bytes in flight, the bytes delivered so far and
//! when, and if the sender was limited by the application.

use crate::api::SocketTime;
use std::cmp::max;
use std::cmp::min;
use std::fmt;
use std::time::Duration;

/// What a new [`CongestionControl`] starts with, for one association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionStart {
    /// The largest SCTP packet, in bytes (`Options::mtu`).
    pub mtu: usize,
    /// The first congestion window, in bytes (`Options::cwnd_mtus_initial` MTUs).
    pub initial_cwnd: usize,
    /// The smallest congestion window after a loss found by SACKs, in bytes
    /// (`Options::cwnd_mtus_min` MTUs).
    pub min_cwnd: usize,
    /// The receiver window the peer announced (the first ssthresh of RFC 9260).
    pub peer_rwnd: usize,
}

/// What one SACK says, for the policy. All byte counts include DATA chunk headers and padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckSample {
    pub now: SocketTime,
    /// Bytes newly acked by this SACK: by the cumulative TSN ack and by gap ack blocks.
    pub bytes_acked: usize,
    /// The cumulative TSN ack went up.
    pub cumulative_ack_advanced: bool,
    /// Bytes in flight before this SACK.
    pub in_flight_before: usize,
    /// Bytes in flight after this SACK.
    pub in_flight: usize,
    /// The window limited the sender before this SACK: the bytes in flight were within one MTU of
    /// cwnd (RFC 9260 "fully utilized"), or, with pacing, the pacer held data back that the
    /// window allowed. A window that did not limit the sender does not grow.
    pub cwnd_limited: bool,
    /// The round trip time of the most recently sent chunk that this SACK newly acks, if it was
    /// never sent again (Karn's rule). Only when RACK or pacing is on.
    pub rtt: Option<Duration>,
    /// The smallest RTT sample seen, and the smoothed RTT, when there are samples.
    pub min_rtt: Option<Duration>,
    pub srtt: Option<Duration>,
    /// All bytes ever acked on this association, and the time of the last ack that added to it.
    pub delivered: u64,
    pub delivered_time: SocketTime,
    /// The last time the queue could send, it had less data than the window allowed.
    pub app_limited: bool,
    /// The sender is in Fast Recovery (after this SACK left it, if it did).
    pub in_recovery: bool,
}

/// Loss found by SACKs (the 3-dupack rule, RACK, or a tail loss probe that repaired a loss).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LossEvent {
    pub now: SocketTime,
    /// Bytes in flight now, without the chunks found lost.
    pub in_flight: usize,
    /// The sender was not in Fast Recovery, and now is: this is a new congestion event. RFC 9260
    /// section 7.2.4 changes cwnd only then.
    pub new_recovery: bool,
}

/// T3-rtx expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutEvent {
    pub now: SocketTime,
    /// Bytes in flight before the expiry.
    pub in_flight: usize,
    /// The first expiry for this TSN since the last loss. A later expiry for the same TSN only
    /// backs off: the state to put back on a spurious expiry is the one before the first.
    pub first: bool,
}

/// The state that a handover keeps (RFC 9260 names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionState {
    pub cwnd: usize,
    pub ssthresh: usize,
    pub partial_bytes_acked: usize,
}

/// A congestion control policy for one association.
///
/// The queue calls it; it never calls the queue. All of its inputs come from the queue, so a
/// policy has no clock and no IO of its own.
pub trait CongestionControl: Send + Sync + fmt::Debug {
    /// A valid SACK came. It is called before [`Self::on_loss`] for the same SACK.
    fn on_ack(&mut self, ack: &AckSample);

    /// Loss was found.
    fn on_loss(&mut self, loss: &LossEvent);

    /// T3-rtx expired.
    fn on_timeout(&mut self, timeout: &TimeoutEvent);

    /// The last cut of the window (by [`Self::on_loss`] or [`Self::on_timeout`]) was for nothing:
    /// every chunk sent again also arrived the first time. Put the window back.
    fn on_spurious(&mut self);

    /// Packet bytes that were sent now (new data and retransmissions).
    fn on_sent(&mut self, _now: SocketTime, _bytes: usize) {}

    /// The congestion window: how many bytes may be in flight.
    fn cwnd(&self) -> usize;

    /// The sender grows the window fast (slow start). Pacing uses a larger gain then.
    fn in_slow_start(&self) -> bool;

    /// How many more bytes may be sent now, with `in_flight` bytes in flight.
    fn send_allowance(&self, in_flight: usize) -> usize {
        self.cwnd().saturating_sub(in_flight)
    }

    /// The rate to pace at, in bytes per second, if the policy has one. `None` paces at
    /// `cwnd / srtt` times the gain of the pacing settings.
    fn pacing_rate(&self) -> Option<f64> {
        None
    }

    /// The state for a handover.
    fn state(&self) -> CongestionState;

    /// Takes the state of a handover (or a test).
    fn restore(&mut self, state: CongestionState);
}

/// Makes a [`CongestionControl`] for each new association. Set it in
/// `Options::congestion.policy`; with none, the socket uses [`Reno`].
pub trait CongestionPolicy: Send + Sync + fmt::Debug {
    fn start(&self, start: &CongestionStart) -> Box<dyn CongestionControl + Send + Sync>;
}

/// The policy of RFC 9260 section 7.2: slow start, congestion avoidance with
/// `partial_bytes_acked`, half the window on loss and one MTU on T3-rtx. It is the code of
/// upstream dcsctp, moved here as it was, so it gives the same packets at the same times.
#[derive(Debug, Clone)]
pub struct Reno {
    mtu: usize,
    min_cwnd: usize,
    cwnd: usize,
    ssthresh: usize,
    partial_bytes_acked: usize,
    /// cwnd and ssthresh before the last cut, for [`CongestionControl::on_spurious`].
    before_cut: Option<(usize, usize)>,
}

impl Reno {
    pub fn new(start: &CongestionStart) -> Self {
        Self {
            mtu: start.mtu,
            min_cwnd: start.min_cwnd,
            cwnd: start.initial_cwnd,
            ssthresh: start.peer_rwnd,
            partial_bytes_acked: 0,
            before_cut: None,
        }
    }
}

/// Makes [`Reno`] policies.
#[derive(Debug, Clone, Copy, Default)]
pub struct RenoPolicy;

impl CongestionPolicy for RenoPolicy {
    fn start(&self, start: &CongestionStart) -> Box<dyn CongestionControl + Send + Sync> {
        Box::new(Reno::new(start))
    }
}

impl CongestionControl for Reno {
    fn on_ack(&mut self, ack: &AckSample) {
        if !ack.cumulative_ack_advanced {
            return;
        }
        // fileOS fork: the queue works out if the window was fully utilized (`cwnd_limited`).
        // Without pacing it is upstream's test: allow some margin for classifying as fully
        // utilized, due to e.g. that too small packets are not sent + overhead.
        let is_fully_utilized = ack.cwnd_limited;
        let old_cwnd = self.cwnd;

        // TODO: Make the implementation compliant with RFC 9260.
        if self.in_slow_start() {
            if is_fully_utilized && !ack.in_recovery {
                // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.1>:
                //
                //   When cwnd is less than or equal to ssthresh, an SCTP endpoint MUST use the
                //   slow-start algorithm to increase cwnd only if the current congestion window
                //   is being fully utilized and the data sender is not in Fast Recovery. Only
                //   when these two conditions are met can the cwnd be increased; otherwise, the
                //   cwnd MUST NOT be increased. If these conditions are met, then cwnd MUST be
                //   increased by, at most, the lesser of
                //
                //   1. the total size of the previously outstanding DATA chunk(s) acknowledged
                //      and
                //
                //   2. L times the destination's PMDCS.
                self.cwnd += min(ack.bytes_acked, self.mtu);
                log::debug!("SS increase cwnd={} ({})", self.cwnd, old_cwnd);
            }
        } else {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.2>:
            //
            //   Whenever cwnd is greater than ssthresh, upon each SACK chunk arrival, increase
            //   partial_bytes_acked by the total number of bytes (including the chunk header
            //   and the padding) of all new DATA chunks acknowledged in that SACK chunk,
            //   including chunks acknowledged by the new Cumulative TSN Ack, by Gap Ack Blocks,
            //   and by the number of bytes of duplicated chunks reported in Duplicate TSNs.
            let old_pba = self.partial_bytes_acked;
            self.partial_bytes_acked += ack.bytes_acked;
            if self.partial_bytes_acked >= self.cwnd && is_fully_utilized {
                // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.2>:
                //
                //   When (1) partial_bytes_acked is equal to or greater than cwnd and (2)
                //   before the arrival of the SACK chunk the sender had cwnd or more bytes of
                //   data outstanding (i.e., before the arrival of the SACK chunk, flightsize
                //   was greater than or equal to cwnd), partial_bytes_acked is reset to
                //   (partial_bytes_acked - cwnd). Next, cwnd is increased by PMDCS.
                //
                // Errata: <https://datatracker.ietf.org/doc/html/rfc8540#section-3.12>
                self.partial_bytes_acked -= self.cwnd;
                self.cwnd += self.mtu;
                log::debug!(
                    "CA increase cwnd={} ({}), ssthresh={}, pba={} ({})",
                    self.cwnd,
                    old_cwnd,
                    self.ssthresh,
                    self.partial_bytes_acked,
                    old_pba
                );
            } else {
                log::debug!(
                    "CA unchanged cwnd={} ({}), ssthresh={}, pba={} ({})",
                    self.cwnd,
                    old_cwnd,
                    self.ssthresh,
                    self.partial_bytes_acked,
                    old_pba
                );
            }
        }
    }

    fn on_loss(&mut self, loss: &LossEvent) {
        if loss.new_recovery {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.4-5.2.1>:
            //
            //   If not in Fast Recovery, adjust the ssthresh and cwnd of the destination
            //   address(es) to which the missing DATA chunks were last sent, according to the
            //   formula described in Section 7.2.3.
            let old_cwnd = self.cwnd;
            let old_pba = self.partial_bytes_acked;
            self.before_cut = Some((self.cwnd, self.ssthresh));
            self.ssthresh = max(self.cwnd / 2, self.min_cwnd);
            self.cwnd = self.ssthresh;
            self.partial_bytes_acked = 0;
            log::debug!(
                "packet loss detected (not fast recovery). cwnd={} ({}), ssthresh={}, pba={} ({})",
                self.cwnd,
                old_cwnd,
                self.ssthresh,
                self.partial_bytes_acked,
                old_pba
            );
        } else {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.4-5.6.1>:
            //
            //   While in Fast Recovery, the ssthresh and cwnd SHOULD NOT change for any
            //   destinations due to a subsequent Fast Recovery event (i.e., one SHOULD NOT reduce
            //   the cwnd further due to a subsequent Fast Retransmit).
            log::debug!("packet loss detected (fast recovery). No changes.");
        }
    }

    fn on_timeout(&mut self, timeout: &TimeoutEvent) {
        if timeout.first {
            self.before_cut = Some((self.cwnd, self.ssthresh));
        }
        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.3>:
        //
        //   E1)  For the destination address for which the timer expires, adjust its ssthresh with
        //        rules defined in Section 7.2.3 and set cwnd = PMDCS.
        self.ssthresh = max(self.cwnd / 2, 4 * self.mtu);
        self.cwnd = self.mtu;
        // Errata: <https://datatracker.ietf.org/doc/html/rfc8540#section-3.11>
        self.partial_bytes_acked = 0;
    }

    fn on_spurious(&mut self) {
        if let Some((cwnd, ssthresh)) = self.before_cut.take() {
            let old_cwnd = self.cwnd;
            self.cwnd = max(self.cwnd, cwnd);
            self.ssthresh = max(self.ssthresh, ssthresh);
            log::debug!(
                "the last cut was spurious. cwnd={} ({}), ssthresh={}",
                self.cwnd,
                old_cwnd,
                self.ssthresh
            );
        }
    }

    fn cwnd(&self) -> usize {
        self.cwnd
    }

    fn in_slow_start(&self) -> bool {
        self.cwnd <= self.ssthresh
    }

    fn state(&self) -> CongestionState {
        CongestionState {
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
            partial_bytes_acked: self.partial_bytes_acked,
        }
    }

    fn restore(&mut self, state: CongestionState) {
        self.cwnd = state.cwnd;
        self.ssthresh = state.ssthresh;
        self.partial_bytes_acked = state.partial_bytes_acked;
    }
}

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
        /// The packets A sent in the outage, after its first second.
        pub late_outage_packets_a: u64,
        /// The bulk bytes B got before the end of the outage.
        pub bulk_bytes_in_outage: u64,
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
                                    if line.outage.is_some_and(|(s, e)| (s..e).contains(&now)) {
                                        // The packets of the first second are the flight of
                                        // before the outage, and the first expiries of T3-rtx.
                                        if line.outage.is_some_and(|(s, _)| now >= s + 1_000_000) {
                                            out.late_outage_packets_a += 1;
                                        }
                                    }
                                }
                                let loss = rng.f64() < line.loss;
                                let mut arrival = Some(now + one_way);
                                if loss
                                    || (from_a
                                        && line.outage.is_some_and(|(s, e)| (s..e).contains(&now)))
                                {
                                    arrival = None;
                                } else if from_a && line.rate_bps > 0 {
                                    let send =
                                        (packet.len() as u64 + 65) * 8 * 1_000_000 / line.rate_bps;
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
                    if line.outage.is_some_and(|(_, e)| now < e) {
                        out.bulk_bytes_in_outage = out.bulk_bytes;
                    }
                }
                while a.get_next_message().is_some() {}
                if connected_at.is_some() {
                    if pings && now >= next_ping {
                        let ping = Bytes::copy_from_slice(&now.to_le_bytes());
                        let _ = a.send(
                            Message::new(StreamId(0), PpId(53), ping),
                            &SendOptions::default(),
                        );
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
    use crate::api::Congestion;
    use crate::api::Options;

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
            println!(
                "{} {} {} {} {:#x}",
                out.bulk_bytes, out.drops, out.rtx_packets, out.pings, out.trace
            );
            assert!(out.errors.is_empty(), "{:?}", out.errors);
            assert!(out.drops > 0 && out.rtx_packets > 0);
            traces.push(out.trace);
        }
        assert_eq!(traces, [0xf912_cff4_3a7a_dafa, 0x0bf4_3382_d32c_bf24]);
    }

    /// With pacing (and RACK-TLP), a socket asks to be woken at a time after now, every time:
    /// the caller never spins. Lines with loss, reordering, a bottleneck and an outage.
    #[test]
    fn pacing_never_busy_loops() {
        let lines = [
            Line { loss: 0.01, ..Line::new(30) },
            Line { reorder: 0.01, ..Line::new(30) },
            Line { rate_bps: 100_000_000, queue_ms: 50, ..Line::new(30) },
            Line { loss: 0.005, outage: Some((1_000_000, 1_700_000)), ..Line::new(100) },
        ];
        for (i, line) in lines.iter().enumerate() {
            for congestion in [Congestion::default(), Congestion::fileos()] {
                let options = Options { congestion: congestion.clone(), ..options() };
                let out = simulate(line, &options, 1, 3, true);
                assert!(out.errors.is_empty(), "{:?}", out.errors);
                assert!(out.bulk_bytes > 0);
                let early = out.wakeups.iter().filter(|(at, now)| at <= now).count();
                assert_eq!(early, 0, "line {i} {congestion:?}: {early} of {}", out.wakeups.len());
            }
        }
    }

    /// A long outage with the default `max_retransmissions` (10) does not end the association,
    /// with RACK-TLP on too: T3-rtx backs off (RFC 9260, rule E2), and a tail loss probe does not
    /// take the backoff away. Before the fix, each probe started T3-rtx again at the base RTO,
    /// and every outage of 10 s or more ended in "Too many retransmissions". After the outage,
    /// data goes again within `rto_max` (60 s).
    #[test]
    fn a_long_outage_keeps_the_t3_backoff() {
        for secs in [5, 10, 20, 30, 59] {
            let line = Line {
                rate_bps: 10_000_000,
                outage: Some((1_000_000, (1 + secs) * 1_000_000)),
                ..Line::new(30)
            };
            let mut late = vec![];
            for congestion in [Congestion::default(), Congestion::fileos()] {
                let options = Options { congestion: congestion.clone(), ..options() };
                let out = simulate(&line, &options, 1, 1 + secs + 65, true);
                println!(
                    "{secs} s {congestion:?}: {} late packets in the outage, {} then {} bytes",
                    out.late_outage_packets_a, out.bulk_bytes_in_outage, out.bulk_bytes
                );
                assert!(out.errors.is_empty(), "{secs} s {congestion:?}: {:?}", out.errors);
                assert!(out.bulk_bytes > out.bulk_bytes_in_outage, "{secs} s {congestion:?}");
                late.push(out.late_outage_packets_a);
            }
            // With backoff, the packets grow with the log of the length of the outage. RACK-TLP
            // sends one probe after each expiry of T3-rtx, so at most twice as many.
            assert!(late[1] <= 2 * late[0] + 2, "{secs} s: {late:?}");
        }
    }
}
