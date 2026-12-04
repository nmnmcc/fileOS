// Copyright 2025 The dcSCTP Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
use crate::EventSink;
use crate::api::LossDetection;
use crate::api::Options;
use crate::api::SocketEvent;
use crate::api::SocketTime;
use crate::api::StreamId;
use crate::api::handover::HandoverReadiness;
use crate::api::handover::SocketHandoverState;
use crate::math::is_divisible_by_4;
use crate::math::round_down_to_4;
use crate::math::round_up_to_4;
use crate::packet::chunk::Chunk;
use crate::packet::data::Data;
use crate::packet::data_chunk;
use crate::packet::idata_chunk;
use crate::packet::sack_chunk::SackChunk;
use crate::timer::Timer;
use crate::timer::{self};
use crate::tx::congestion::AckSample;
use crate::tx::congestion::CongestionControl;
use crate::tx::congestion::CongestionStart;
use crate::tx::congestion::CongestionState;
use crate::tx::congestion::LossEvent;
use crate::tx::congestion::Reno;
use crate::tx::congestion::TimeoutEvent;
use crate::tx::outstanding_data::ChunkState;
use crate::tx::outstanding_data::OutstandingData;
use crate::tx::pacing::Pacer;
use crate::tx::rack::Rack;
use crate::tx::rack::RttSamples;
use crate::tx::send_queue::DataToSend;
use crate::types::OutgoingMessageId;
use crate::types::SerialNumber;
use crate::types::Tsn;
use std::cmp::min;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, PartialEq)]
pub enum HandleSackResult {
    Invalid,
    Valid { rtt: Option<Duration>, reset_error_counter: bool },
}

/// fileOS fork: the most gap ack blocks that dcsctp (Rust and C++, so Chrome too) reports in one
/// SACK. A SACK with this many may leave out chunks that the peer has.
const MAX_GAP_ACK_BLOCKS: usize = 20;

/// fileOS fork: the smallest probe timeout of TLP.
const MIN_PTO: Duration = Duration::from_millis(2);

pub struct RetransmissionQueue {
    mtu: usize,

    avoid_fragmentation_cwnd_mtus: usize,

    /// If the peer supports RFC 3758 - SCTP Partial Reliability Extension.
    partial_reliability: bool,

    /// The size of the data chunk (DATA/I-DATA) header that is used.
    data_chunk_header_size: usize,

    /// If RFC 8260 message interleaving is active.
    use_message_interleaving: bool,

    /// fileOS fork: the congestion control policy. It has cwnd, ssthresh and partial_bytes_acked
    /// (RFC 9260), and how they change.
    cc: Box<dyn CongestionControl + Send + Sync>,

    /// The peer's last "Advertised Receiver Window", as indicated in inbound SACKs.
    a_rwnd: usize,

    /// See [`crate::api::Metrics::rtx_packets_count`].
    rtx_packets_count: usize,

    /// See [`crate::api::Metrics::rtx_bytes_count`].
    rtx_bytes_count: u64,

    /// If set, fast recovery is enabled until this TSN has been cumulative acked.
    fast_recovery_exit_tsn: Option<Tsn>,

    /// fileOS fork: what to put back if the last T3-rtx expiry was spurious.
    rto_undo: Option<RtoUndo>,

    /// fileOS fork: RACK-TLP, when `Options::congestion.loss_detection` is `Rack`.
    rack: Option<Rack>,

    /// fileOS fork: with RACK, after T3-rtx expired, the highest TSN sent then. Until it is
    /// acked, the sender is in loss recovery (as TCP after an RTO): RACK sends lost chunks again,
    /// and cwnd keeps growing from one MTU, with no more cuts (RFC 8985, section 6.2 step 5 and
    /// RFC 5681 section 3.1).
    rto_recovery_tsn: Option<Tsn>,

    /// fileOS fork: the highest TSN that the last SACK said something about, when the SACK had
    /// as many gap ack blocks as a peer may report. Above it, the peer may have chunks it did not
    /// report, so RACK does not take them as lost.
    rack_limit: Option<Tsn>,

    /// fileOS fork: the tail loss probe of RACK-TLP.
    tlp: Tlp,

    /// fileOS fork: the chunks found lost in this Fast Recovery, to undo the cut of cwnd if
    /// every loss was spurious. Only with RACK.
    loss_undo: Option<Vec<LossUndo>>,

    /// fileOS fork: pacing, when `Options::congestion.pacing` is set.
    pacer: Option<Pacer>,

    /// fileOS fork: RTT samples from newly acked chunks that were sent once (for RACK and
    /// pacing).
    rtt: RttSamples,

    /// fileOS fork: all packet bytes ever acked, and when the last ones were.
    delivered: u64,
    delivered_time: SocketTime,

    /// fileOS fork: the last time chunks were asked for, the send queue had less than the window
    /// allowed.
    app_limited: bool,

    /// fileOS fork: since the last SACK, the pacer held back a packet that the window allowed.
    paced_since_ack: bool,

    /// fileOS fork: the longest time the peer may wait before it sends a SACK.
    delayed_ack_max: Duration,

    /// All the outstanding data chunks that are in-flight and that have not been cumulative acked.
    /// Note that it also contains chunks that have been acked in gap ack blocks.
    outstanding_data: OutstandingData,

    enable_handover_with_outstanding_data: bool,

    t3_rtx: Timer,

    events: Arc<Mutex<dyn EventSink>>,
}

/// fileOS fork: a spurious T3-rtx expiry, see `RetransmissionQueue::maybe_undo_rto`. The policy
/// keeps the state before the expiry.
#[derive(Debug, Clone, Copy)]
struct RtoUndo {
    /// The TSN that T3-rtx expired for.
    tsn: Tsn,
    /// How many times T3-rtx sent the TSN again.
    resends: usize,
    /// How many times the peer reported that it got the TSN again.
    duplicates: usize,
}

/// fileOS fork: a chunk that RACK found lost in this Fast Recovery. The loss was spurious when
/// the first send arrived: when the chunk is acked before it is sent again, or when the peer
/// reports it again (as a duplicate TSN) once for each time it was sent again.
#[derive(Debug, Clone, Copy)]
struct LossUndo {
    tsn: Tsn,
    resends: usize,
    duplicates: usize,
    acked_before_resend: bool,
}

impl LossUndo {
    fn spurious(&self) -> bool {
        if self.resends == 0 { self.acked_before_resend } else { self.duplicates >= self.resends }
    }
}

/// fileOS fork: the tail loss probe (RFC 8985, section 7).
#[derive(Debug, Default)]
struct Tlp {
    /// When the probe timeout (PTO) expires.
    timer: Option<SocketTime>,
    /// The PTO expired: the next packet is a probe, which cwnd and pacing do not hold back.
    pending: bool,
    /// The probe that was sent: the highest TSN sent with it, the TSN it sent again if it was a
    /// retransmission, and if the peer reported that TSN as a duplicate.
    episode: Option<(Tsn, Option<Tsn>, bool)>,
}

impl RetransmissionQueue {
    pub fn new(
        events: Arc<Mutex<dyn EventSink>>,
        my_initial_tsn: Tsn,
        a_rwnd: u32,
        options: &Options,
        supports_partial_reliability: bool,
        use_message_interleaving: bool,
    ) -> Self {
        let data_chunk_header_size = if use_message_interleaving {
            idata_chunk::HEADER_SIZE
        } else {
            data_chunk::HEADER_SIZE
        };
        let start = CongestionStart {
            mtu: options.mtu,
            initial_cwnd: options.cwnd_mtus_initial * options.mtu,
            min_cwnd: options.cwnd_mtus_min * options.mtu,
            peer_rwnd: a_rwnd as usize,
        };
        let cc = match &options.congestion.policy {
            Some(policy) => policy.start(&start),
            None => Box::new(Reno::new(&start)),
        };
        let rack = options.congestion.loss_detection == LossDetection::Rack;
        let pacer = options.congestion.pacing.map(|p| Pacer::new(p, options.mtu));
        let mut outstanding_data = OutstandingData::new(data_chunk_header_size, my_initial_tsn - 1);
        outstanding_data.set_rack(rack);
        outstanding_data.set_track_acked(rack || pacer.is_some());
        Self {
            mtu: options.mtu,
            avoid_fragmentation_cwnd_mtus: options.avoid_fragmentation_cwnd_mtus,
            partial_reliability: supports_partial_reliability,
            data_chunk_header_size,
            use_message_interleaving,
            cc,
            a_rwnd: a_rwnd as usize,
            rtx_packets_count: 0,
            rtx_bytes_count: 0,
            fast_recovery_exit_tsn: None,
            rto_undo: None,
            rack: rack.then(Rack::new),
            rack_limit: None,
            rto_recovery_tsn: None,
            tlp: Tlp::default(),
            loss_undo: None,
            pacer,
            rtt: RttSamples::default(),
            delivered: 0,
            delivered_time: SocketTime::zero(),
            app_limited: false,
            paced_since_ack: false,
            delayed_ack_max: options.delayed_ack_max_timeout,
            outstanding_data,
            enable_handover_with_outstanding_data: options.enable_handover_with_outstanding_data,
            t3_rtx: Timer::new(
                options.rto_initial,
                timer::BackoffAlgorithm::Exponential,
                None,
                options.max_timer_backoff_duration,
            ),
            events,
        }
    }

    fn start_t3_rtx_if_outstanding_data(&mut self, now: SocketTime) {
        // Note: Can't use `unacked_items` as that one doesn't count chunks to be retransmitted.
        if self.outstanding_data.is_empty() {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.2-2.2.1>:
            //
            //   Whenever all outstanding data sent to an address have been acknowledged, turn off
            //   the T3-rtx timer of that address.
        } else {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.2>:
            //
            //   Whenever a SACK chunk is received that acknowledges the DATA chunk with the
            //   earliest outstanding TSN for that address, restart the T3-rtx timer for that
            //   address with its current RTO (if there is still outstanding data on that address).
            //
            //   Whenever a SACK chunk is received missing a TSN that was previously acknowledged
            //   via a Gap Ack Block, start the T3-rtx for the destination address to which the DATA
            //   chunk was originally transmitted if it is not already running.
            if !self.t3_rtx.is_running() {
                self.t3_rtx.start(now);
            }
        }
    }

    pub fn next_timeout(&self) -> Option<SocketTime> {
        // fileOS fork: also the timers of RACK, the tail loss probe and pacing.
        [
            self.t3_rtx.next_expiry(),
            self.rack.as_ref().and_then(|r| r.timer),
            self.tlp.timer,
            self.pacer.as_ref().and_then(|p| p.timer),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn is_sack_valid(&self, sack: &SackChunk) -> bool {
        // Important not to drop SACKs with identical TSN to that previously received, as the gap
        // ACK blocks or dup TSN fields may have changed.
        if sack.cumulative_tsn_ack.less_than(self.outstanding_data.last_cumulative_acked_tsn()) {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.2.1-5.4.2.1.1>:
            //
            //   If Cumulative TSN Ack is less than the Cumulative TSN Ack Point, then drop the SACK
            //   chunk. Since Cumulative TSN Ack is monotonically increasing, a SACK chunk whose
            //   Cumulative TSN Ack is less than the Cumulative TSN Ack Point indicates an
            //   out-of-order SACK chunk.
            false
        } else {
            sack.cumulative_tsn_ack
                .less_than_or_equal(self.outstanding_data.highest_outstanding_tsn())
        }
    }

    fn maybe_exit_fast_recovery(&mut self, cumulative_tsn_ack: Tsn) {
        if let Some(fast_recovery_exit_tsn) = self.fast_recovery_exit_tsn {
            if cumulative_tsn_ack.greater_than_or_equal(fast_recovery_exit_tsn) {
                self.fast_recovery_exit_tsn = None;
                // fileOS fork: RACK makes a grown reordering window small again after some
                // recoveries.
                if let Some(rack) = &mut self.rack {
                    rack.on_recovery_end();
                }
            }
        }
    }

    fn is_in_fast_recovery(&self) -> bool {
        self.fast_recovery_exit_tsn.is_some()
    }

    // fileOS fork: the growth of cwnd on an ack (slow start and congestion avoidance) is in the
    // policy now (`Reno::on_ack` in `src/tx/congestion.rs`).

    fn handle_packet_loss(&mut self, now: SocketTime) {
        // fileOS fork: there is real loss now, so a T3-rtx reduction is not undone.
        self.rto_undo = None;
        // fileOS fork: the change of cwnd and ssthresh is in the policy (`Reno::on_loss`).
        let new_recovery = !self.is_in_fast_recovery();
        self.cc.on_loss(&LossEvent { now, in_flight: self.unacked_packet_bytes(), new_recovery });
        if new_recovery {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.4-5.6.1>:
            //
            //   If not in Fast Recovery, enter Fast Recovery and mark the highest outstanding TSN
            //   as the Fast Recovery exit point.
            self.fast_recovery_exit_tsn = Some(self.outstanding_data.highest_outstanding_tsn());
            log::debug!(
                "fast recovery initiated with exit_point={}",
                self.fast_recovery_exit_tsn.unwrap()
            );
            // fileOS fork: a new episode for the undo of RACK.
            if self.rack.is_some() {
                self.loss_undo = Some(vec![]);
            }
            // fileOS fork: this recovery is the response to the loss, also if a tail loss probe
            // is out for it. The end of that probe episode must not cut cwnd a second time (as
            // Linux, where `tcp_init_cwnd_reduction` resets `tlp_high_seq`). No probe is sent in
            // Fast Recovery (RFC 8985, section 7.2), so a pending one is dropped too.
            self.tlp = Tlp::default();
        }
    }

    /// fileOS fork: puts cwnd and ssthresh back when the last T3-rtx expiry was spurious.
    ///
    /// The peer reports a TSN each time it gets it again (RFC 9260, section 6.2). When the TSN
    /// that T3-rtx expired for is reported as many times as T3-rtx sent it again, every copy
    /// arrived, the first one too. Then nothing was lost: the SACK was only late, for example
    /// because the round trip time went up suddenly. A lost report only means no undo. This is
    /// the undo of RFC 3708 (with D-SACK in TCP) for SCTP. Without it, a jump in the round trip
    /// time puts cwnd at one MTU and ssthresh at half of cwnd, and congestion avoidance then
    /// needs a round trip for each MTU to get back.
    fn maybe_undo_rto(&mut self, duplicate_tsns: &[Tsn]) {
        let Some(undo) = &mut self.rto_undo else {
            return;
        };
        undo.duplicates += duplicate_tsns.iter().filter(|t| **t == undo.tsn).count();
        if undo.duplicates >= undo.resends {
            log::debug!("t3-rtx expiry for tsn={} was spurious", undo.tsn);
            self.cc.on_spurious();
            self.rto_undo = None;
        }
    }

    /// fileOS fork: undoes the cut of cwnd for the losses that RACK found in this Fast Recovery,
    /// when every one of them was spurious (see `LossUndo`). The line reorders more than the
    /// reordering window allowed for, so RACK grows the window.
    fn maybe_undo_loss(&mut self, duplicate_tsns: &[Tsn], newly_acked: &[(Tsn, SocketTime, bool)]) {
        let Some(undo) = &mut self.loss_undo else {
            return;
        };
        for lost in undo.iter_mut() {
            lost.duplicates += duplicate_tsns.iter().filter(|t| **t == lost.tsn).count();
            if lost.resends == 0 && newly_acked.iter().any(|(tsn, ..)| *tsn == lost.tsn) {
                lost.acked_before_resend = true;
            }
        }
        if !undo.is_empty() && undo.iter().all(LossUndo::spurious) {
            // Nothing was lost, so there is nothing to recover from: leave Fast Recovery too.
            self.fast_recovery_exit_tsn = None;
            log::debug!("the losses of this recovery were spurious: {} chunks", undo.len());
            self.loss_undo = None;
            self.cc.on_spurious();
            if let Some(rack) = &mut self.rack {
                rack.on_spurious();
            }
        }
    }

    /// fileOS fork: counts chunks sent again for the undo of RACK.
    fn count_resends(&mut self, chunks: &[(Tsn, Data)]) {
        if let Some(undo) = &mut self.loss_undo {
            for (tsn, _) in chunks {
                if let Some(lost) = undo.iter_mut().find(|l| l.tsn == *tsn) {
                    lost.resends += 1;
                }
            }
        }
    }

    /// fileOS fork: RACK loss detection. `fast` when a SACK found the loss. Gives `true` when it
    /// found a loss.
    fn rack_detect_loss(&mut self, now: SocketTime, sacked: usize, fast: bool) -> bool {
        let Some(rack) = &mut self.rack else {
            return false;
        };
        let reo_wnd = rack.reo_wnd(self.fast_recovery_exit_tsn.is_some(), sacked, &self.rtt);
        let (lost, timer) =
            self.outstanding_data.rack_detect_loss(now, rack, reo_wnd, fast, self.rack_limit);
        rack.timer = timer;
        if lost.is_empty() {
            return false;
        }
        log::debug!("rack: lost tsn {:?}, reo_wnd={:?}", lost, reo_wnd);
        if self.rto_recovery_tsn.is_some() {
            // In loss recovery after T3-rtx: send again, no new cut of cwnd.
            return true;
        }
        self.handle_packet_loss(now);
        if self.is_in_fast_recovery() {
            if let Some(undo) = &mut self.loss_undo {
                for tsn in &lost {
                    if !undo.iter().any(|l| l.tsn == *tsn) {
                        undo.push(LossUndo {
                            tsn: *tsn,
                            resends: 0,
                            duplicates: 0,
                            acked_before_resend: false,
                        });
                    }
                }
            }
        }
        true
    }

    /// fileOS fork: the end of a tail loss probe episode (RFC 8985, section 7.4). When the probe
    /// sent a chunk again, and the peer did not report it as a duplicate, the first send was
    /// lost, and the probe repaired it: that is a loss for congestion control too, with one cut
    /// "as it would any other loss". If RACK found a loss in the episode, the Fast Recovery for it
    /// already ended the episode (in `handle_packet_loss`), so the loss is not cut twice. In the
    /// recovery after T3-rtx, a repair is a part of the same loss event, so there is no cut either
    /// (as for the losses RACK finds then).
    fn tlp_process_ack(&mut self, now: SocketTime, sack: &SackChunk) {
        let Some((end, resent, duplicate)) = &mut self.tlp.episode else {
            return;
        };
        if let Some(resent) = resent {
            *duplicate |= sack.duplicate_tsns.contains(resent);
        }
        if sack.cumulative_tsn_ack.less_than(*end) {
            return;
        }
        let repaired = resent.is_some() && !*duplicate;
        self.tlp.episode = None;
        if repaired && !self.is_in_fast_recovery() && self.rto_recovery_tsn.is_none() {
            log::debug!("tlp: the probe repaired a loss");
            self.rto_undo = None;
            self.cc.on_loss(&LossEvent {
                now,
                in_flight: self.unacked_packet_bytes(),
                new_recovery: true,
            });
            // The cut is the response for all that is in flight now (Linux goes to CWR until
            // then): a loss RACK finds in it next does not cut again. It is a real loss, so there
            // is nothing to undo (no `loss_undo`), and an older undo must not put back the cwnd of
            // before this cut.
            self.loss_undo = None;
            let highest = self.outstanding_data.highest_outstanding_tsn();
            if highest.greater_than(sack.cumulative_tsn_ack) {
                self.fast_recovery_exit_tsn = Some(highest);
            }
        }
    }

    /// fileOS fork: arms the probe timeout (RFC 8985, section 7.2) if a tail loss probe may be
    /// sent: with RACK, data in flight, no probe out, and not in Fast Recovery. The PTO is two
    /// smoothed RTTs, plus the delayed ack time of the peer with one chunk in flight. If T3-rtx
    /// expires first, there is no probe.
    fn arm_tlp(&mut self, now: SocketTime) {
        self.tlp.timer = None;
        if self.rack.is_none()
            || self.tlp.episode.is_some()
            || self.is_in_fast_recovery()
            || self.outstanding_data.unacked_items() == 0
        {
            return;
        }
        let mut pto = self.rtt.srtt.map_or(Duration::from_secs(1), |srtt| srtt * 2);
        if self.outstanding_data.unacked_items() == 1 {
            pto += self.delayed_ack_max;
        }
        // Never 0, also when the RTT is very small (as Linux does, with 2 ms).
        pto = pto.max(MIN_PTO);
        let at = now + pto;
        if self.t3_rtx.next_expiry().is_some_and(|t3| at >= t3) {
            return;
        }
        self.tlp.timer = Some(at);
    }

    /// fileOS fork: the timers of RACK, the tail loss probe and pacing. Gives `true` when one
    /// expired, so the socket sends what it now may. Unlike T3-rtx, they are not errors.
    pub fn handle_send_timers(&mut self, now: SocketTime) -> bool {
        let mut expired = false;
        if let Some(pacer) = &mut self.pacer {
            if pacer.timer.is_some_and(|t| t <= now) {
                pacer.timer = None;
                expired = true;
            }
        }
        if self.rack.as_ref().and_then(|r| r.timer).is_some_and(|t| t <= now) {
            expired = true;
            self.rack_detect_loss(now, 0, false);
        }
        if self.tlp.timer.is_some_and(|t| t <= now) {
            self.tlp.timer = None;
            expired = true;
            if self.tlp.episode.is_none()
                && !self.is_in_fast_recovery()
                && self.outstanding_data.unacked_items() > 0
            {
                log::debug!("tlp: probe timeout");
                self.tlp.pending = true;
            }
        }
        expired
    }

    pub fn update_rto(&mut self, rto: Duration) {
        self.t3_rtx.set_duration(rto);
    }

    // Handles a received SACK. Returns true if the `sack` was processed and false if it was
    // discarded due to received out-of-order and not relevant.
    pub fn handle_sack(&mut self, now: SocketTime, sack: &SackChunk) -> HandleSackResult {
        if !self.is_sack_valid(sack) {
            return HandleSackResult::Invalid;
        }

        let old_last_cumulative_tsn_ack = self.outstanding_data.last_cumulative_acked_tsn();
        let old_unacked_packet_bytes = self.outstanding_data.unacked_packet_bytes();
        let old_unacked_payload_bytes = self.outstanding_data.unacked_payload_bytes();
        let old_rwnd = self.rwnd();

        let rtt = if sack.gap_ack_blocks.is_empty() {
            self.outstanding_data.measure_rtt(now, sack.cumulative_tsn_ack)
        } else {
            None
        };

        // Exit fast recovery before continuing processing, in case it needs to go into fast
        // recovery again due to new reported packet loss.
        self.maybe_exit_fast_recovery(sack.cumulative_tsn_ack);
        // fileOS fork: and the loss recovery after T3-rtx of RACK.
        if self.rto_recovery_tsn.is_some_and(|t| sack.cumulative_tsn_ack.greater_than_or_equal(t)) {
            self.rto_recovery_tsn = None;
        }

        let ack_info = self.outstanding_data.handle_sack(
            now,
            sack.cumulative_tsn_ack,
            &sack.gap_ack_blocks,
            self.is_in_fast_recovery(),
        );

        // Add lifecycle events for delivered messages. fileOS fork: by reference, as `ack_info`
        // is used below.
        for lid in &ack_info.acked_lifecycle_ids {
            self.events.lock().unwrap().add(SocketEvent::OnLifecycleMessageDelivered(*lid));
            self.events.lock().unwrap().add(SocketEvent::OnLifecycleEnd(*lid));
        }
        for lid in &ack_info.abandoned_lifecycle_ids {
            self.events.lock().unwrap().add(SocketEvent::OnLifecycleMessageMaybeExpired(*lid));
            self.events.lock().unwrap().add(SocketEvent::OnLifecycleEnd(*lid));
        }

        // Update of outstanding_data_ is now done. Congestion control remains.
        self.a_rwnd = sack.a_rwnd as usize;

        self.maybe_undo_rto(&sack.duplicate_tsns);

        // fileOS fork: RTT samples and RACK. The sample is from the highest TSN that the SACK
        // reports: the chunk whose arrival made the peer send it. Not when it was sent more than
        // once (Karn's rule), and not when the SACK has as many gap ack blocks as a peer
        // reports: then chunks the peer got long ago may only now be reported.
        let highest_reported = sack
            .gap_ack_blocks
            .last()
            .map_or(sack.cumulative_tsn_ack, |b| sack.cumulative_tsn_ack.add_to(u32::from(b.end)));
        let truncated = sack.gap_ack_blocks.len() >= MAX_GAP_ACK_BLOCKS;
        let mut rtt_sample = None;
        for (tsn, time_sent, retransmitted) in &ack_info.newly_acked {
            if !retransmitted && !truncated && *tsn == highest_reported {
                rtt_sample = Some(now - *time_sent);
            }
            if let Some(rack) = &mut self.rack {
                rack.on_acked(now, *tsn, *time_sent, *retransmitted);
            }
        }
        if let Some(sample) = rtt_sample {
            self.rtt.add(sample);
        }
        self.delivered += ack_info.packet_bytes_acked as u64;
        if ack_info.packet_bytes_acked > 0 {
            self.delivered_time = now;
        }

        log::debug!(
            "Received SACK, cum_tsn_ack={} ({}), unacked_payload_bytes={} ({}), rwnd={} ({})",
            sack.cumulative_tsn_ack,
            old_last_cumulative_tsn_ack,
            self.outstanding_data.unacked_payload_bytes(),
            old_unacked_payload_bytes,
            self.rwnd(),
            old_rwnd
        );

        let cumulative_ack_advanced =
            sack.cumulative_tsn_ack.greater_than(old_last_cumulative_tsn_ack);
        if cumulative_ack_advanced {
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.2-2.3.1>:
            //
            //   Whenever a SACK chunk is received that acknowledges the DATA chunk with the
            //   earliest outstanding TSN for that address, restart the T3-rtx timer for that
            //   address with its current RTO (if there is still outstanding data on that address).
            //
            // Note: It may be started again in a bit further down.
            self.t3_rtx.stop();
        }

        // fileOS fork: the policy grows cwnd (`Reno::on_ack` only when the cumulative TSN ack
        // went up, as upstream).
        self.cc.on_ack(&AckSample {
            now,
            bytes_acked: ack_info.packet_bytes_acked,
            cumulative_ack_advanced,
            in_flight_before: old_unacked_packet_bytes,
            in_flight: self.outstanding_data.unacked_packet_bytes(),
            // Upstream's test, and with pacing also: the pacer held back data.
            cwnd_limited: old_unacked_packet_bytes + self.mtu >= self.cc.cwnd()
                || (self.paced_since_ack && !self.app_limited),
            rtt: rtt_sample,
            min_rtt: self.rtt.min,
            srtt: self.rtt.srtt,
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            app_limited: self.app_limited,
            in_recovery: self.is_in_fast_recovery(),
        });
        self.paced_since_ack = false;

        if ack_info.has_packet_loss {
            self.handle_packet_loss(now);
        }

        // fileOS fork: RACK-TLP.
        if self.rack.is_some() {
            self.maybe_undo_loss(&sack.duplicate_tsns, &ack_info.newly_acked);
            self.tlp_process_ack(now, sack);
            let sacked: usize = sack
                .gap_ack_blocks
                .iter()
                .map(|b| usize::from(b.end).saturating_sub(usize::from(b.start)) + 1)
                .sum();
            self.rack_limit = (sack.gap_ack_blocks.len() >= MAX_GAP_ACK_BLOCKS)
                .then(|| sack.gap_ack_blocks.last())
                .flatten()
                .map(|b| sack.cumulative_tsn_ack.add_to(u32::from(b.end)));
            self.rack_detect_loss(now, sacked, true);
        }

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-8.2-3>:
        //
        //   When an outstanding TSN is acknowledged [...] the endpoint SHOULD clear the error
        //   counter [...].
        let reset_error_counter = ack_info.payload_bytes_acked > 0;

        self.start_t3_rtx_if_outstanding_data(now);
        self.arm_tlp(now);

        HandleSackResult::Valid { rtt, reset_error_counter }
    }

    /// Handles the retransmission timer.
    ///
    /// Returns `true` if the timer expired.
    pub fn handle_timeout(&mut self, now: SocketTime) -> bool {
        // TODO: Make the implementation compliant with RFC 9260.

        if !self.t3_rtx.expire(now) {
            return false;
        }

        let old_cwnd = self.cwnd();
        let old_unacked_packet_bytes = self.unacked_packet_bytes();

        // fileOS fork: keep what to put back if the expiry turns out to be spurious (see
        // `maybe_undo_rto`). The timer is for the earliest outstanding TSN, and each expiry sends
        // it one more time.
        let timed_tsn = self.outstanding_data.last_cumulative_acked_tsn() + 1;
        let first = match &mut self.rto_undo {
            Some(undo) if undo.tsn == timed_tsn => {
                undo.resends += 1;
                false
            }
            _ => {
                self.rto_undo = Some(RtoUndo { tsn: timed_tsn, resends: 1, duplicates: 0 });
                true
            }
        };

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.3>:
        //
        //   E1)  For the destination address for which the timer expires, adjust its ssthresh with
        //        rules defined in Section 7.2.3 and set cwnd = PMDCS.
        //
        // fileOS fork: the policy does it (`Reno::on_timeout`), with the errata of
        // <https://datatracker.ietf.org/doc/html/rfc8540#section-3.11>.
        self.cc.on_timeout(&TimeoutEvent { now, in_flight: old_unacked_packet_bytes, first });

        // fileOS fork: leave Fast Recovery when T3-rtx expires, as TCP does on an RTO (RFC 5681
        // section 3.1 and RFC 6582 section 4). All outstanding data is now marked for
        // retransmission, and slow start must be able to grow cwnd again. Upstream stays in Fast
        // Recovery until the old exit point is acked. With cwnd at one MTU, and no growth while
        // in Fast Recovery, that takes one round trip for each MTU that was in flight: a bulk
        // sender on a link with a full queue stalled for many seconds.
        self.fast_recovery_exit_tsn = None;

        // fileOS fork: everything is sent again now, so RACK-TLP starts over, in loss recovery
        // until all that was sent before is acked.
        self.loss_undo = None;
        if self.rack.is_some() {
            self.rto_recovery_tsn = Some(self.outstanding_data.highest_outstanding_tsn());
        }
        self.tlp = Tlp::default();
        if let Some(rack) = &mut self.rack {
            rack.timer = None;
        }

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.3>:
        //
        //   E2)  For the destination address for which the timer expires, set RTO = RTO * 2 ("back
        //        off the timer").  The maximum value discussed in rule C7 above ('RTO.Max') MAY be
        //        used to provide an upper bound to this doubling operation.
        //
        // This is already done by the timer implementation.
        //
        //   Determine how many of the earliest (i.e., lowest TSN) outstanding DATA chunks for the
        //   address for which the T3-rtx has expired will fit into a single packet [...]
        //
        //   Note: Any DATA chunks that were sent to the address for which the T3-rtx timer expired
        //   but did not fit in one MTU (rule E3 above) should be marked for retransmission and sent
        //   as soon as cwnd allows (normally, when a SACK arrives).
        self.outstanding_data.nack_all(now);

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.3>:
        //
        //   E4)  Start the retransmission timer T3-rtx on the destination address to which the
        //        retransmission is sent if rule R1 above indicates to do so.
        //
        // This is already done by the timer implementation.

        log::debug!(
            "t3-rtx expired. new cwnd={} ({}), ssthresh={}, unacked_packet_bytes {} ({})",
            self.cwnd(),
            old_cwnd,
            self.cc.state().ssthresh,
            self.unacked_packet_bytes(),
            old_unacked_packet_bytes
        );
        true
    }

    pub fn has_data_to_be_fast_retransmitted(&self) -> bool {
        self.outstanding_data.has_data_to_be_fast_retransmitted()
    }

    /// Returns a list of chunks to "fast retransmit" that would fit in one SCTP packet with
    /// `bytes_in_packet` bytes available. The current value of `cwnd` is ignored.
    pub fn get_chunks_for_fast_retransmit(
        &mut self,
        now: SocketTime,
        bytes_remaining_in_packet: usize,
    ) -> Vec<(Tsn, Data)> {
        debug_assert!(is_divisible_by_4!(bytes_remaining_in_packet));

        let old_unacked_packet_bytes = self.unacked_packet_bytes();

        let to_be_sent = self
            .outstanding_data
            .get_chunks_to_be_fast_retransmitted(now, bytes_remaining_in_packet);
        debug_assert!(!to_be_sent.is_empty());

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-7.2.4-5.4.1>:
        //
        //   Restart the T3-rtx timer only if [...] the endpoint is retransmitting the first
        //   outstanding DATA chunk sent to that address.
        if to_be_sent[0].0 == self.outstanding_data.last_cumulative_acked_tsn() + 1 {
            self.t3_rtx.stop();
        }

        // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.3.2-2.1.1>:
        //
        //   Every time a DATA chunk is sent to any address (including a retransmission), if the
        //   T3-rtx timer of that address is not running, start it running so that it will expire
        //   after the RTO of that address.
        if !self.t3_rtx.is_running() {
            self.t3_rtx.start(now);
        }

        let packet_bytes_retransmitted: usize = to_be_sent
            .iter()
            .map(|(_, data)| round_up_to_4!(self.data_chunk_header_size + data.payload.len()))
            .sum();

        self.rtx_packets_count += 1;
        self.rtx_bytes_count += packet_bytes_retransmitted as u64;
        // fileOS fork: for the undo of RACK, pacing and the policy.
        self.count_resends(&to_be_sent);
        self.on_sent(now, packet_bytes_retransmitted);

        log::debug!(
            "Fast-retransmitting TSN {} - {} bytes. unacked_packet_bytes={} ({})",
            to_be_sent.iter().map(|(tsn, _)| tsn.to_string()).collect::<Vec<_>>().join(","),
            packet_bytes_retransmitted,
            self.unacked_packet_bytes(),
            old_unacked_packet_bytes
        );

        to_be_sent
    }

    /// Returns a list of chunks to send.
    ///
    /// Note that [`Self::should_send_forward_tsn`] must be called prior to this method, to abandon
    /// expired chunks, as this method will not expire any chunks.
    ///
    /// # Parameters
    ///
    /// * `now` - The current time.
    ///
    /// * `bytes_remaining_in_packet` - The maximum total size of chunks returned. Note that this
    ///   could be further limited by the congestion control window.
    ///
    /// * `produce` - A function that will be called when it needs to backfill new data. The first
    ///   argument refers to how many payload bytes that may be produced, not including any headers,
    ///   and the second argument contains a list of messages to discard before producing any
    ///   chunks, as those have expired already.
    pub fn get_chunks_to_send(
        &mut self,
        now: SocketTime,
        bytes_remaining_in_packet: usize,
        mut produce: impl FnMut(usize, &[(StreamId, OutgoingMessageId)]) -> Option<DataToSend>,
    ) -> Vec<(Tsn, Data)> {
        debug_assert!(is_divisible_by_4!(bytes_remaining_in_packet));

        let old_unacked_packet_bytes = self.unacked_packet_bytes();
        let old_rwnd = self.rwnd();

        // fileOS fork: a tail loss probe goes out whatever cwnd and pacing say (RFC 8985, section
        // 7.3). Other packets wait for the pacer.
        let probe = std::mem::take(&mut self.tlp.pending);
        let allowed = if probe {
            if self.unacked_items() == 0 { bytes_remaining_in_packet } else { self.rwnd() }
        } else {
            self.max_bytes_to_send()
        };
        if !probe && allowed > self.data_chunk_header_size && !self.pacer_ready(now) {
            self.paced_since_ack = true;
            return vec![];
        }

        let mut max_bytes = round_down_to_4!(min(allowed, bytes_remaining_in_packet));
        let mut to_be_sent = self.outstanding_data.get_chunks_to_be_retransmitted(now, max_bytes);
        let packet_bytes_retransmitted: usize = to_be_sent
            .iter()
            .map(|(_, data)| round_up_to_4!(self.data_chunk_header_size + data.payload.len()))
            .sum();
        max_bytes -= packet_bytes_retransmitted;

        if !to_be_sent.is_empty() {
            self.rtx_packets_count += 1;
            self.rtx_bytes_count += packet_bytes_retransmitted as u64;
            self.count_resends(&to_be_sent);
        }

        let mut app_limited = false;
        while max_bytes > self.data_chunk_header_size {
            debug_assert!(is_divisible_by_4!(max_bytes));

            let chunk = produce(
                max_bytes - self.data_chunk_header_size,
                &self.outstanding_data.get_unsent_messages_to_discard(),
            );
            if let Some(chunk) = chunk {
                let chunk_size =
                    round_up_to_4!(self.data_chunk_header_size + chunk.data.payload.len());
                max_bytes -= chunk_size;

                let max_retransmissions = self.chunk_max_retransmissions(&chunk);
                let expires_at = self.chunk_expires_at(&chunk);
                if let Some(tsn) = self.outstanding_data.insert(
                    chunk.message_id,
                    &chunk.data,
                    now,
                    max_retransmissions,
                    expires_at,
                    chunk.lifecycle_id,
                ) {
                    if let Some(lid) = chunk.lifecycle_id {
                        self.events
                            .lock()
                            .unwrap()
                            .add(SocketEvent::OnLifecycleMessageFullySent(lid));
                    }
                    to_be_sent.push((tsn, chunk.data));
                }
            } else {
                app_limited = true;
                break;
            }
        }
        // fileOS fork: the window had room that the application did not fill.
        self.app_limited = app_limited && !self.outstanding_data.has_data_to_be_retransmitted();

        // fileOS fork: a probe with no new data to send sends the last chunk in flight again.
        let mut probe_resent = None;
        if probe && to_be_sent.is_empty() {
            if let Some(tsn) = self.outstanding_data.mark_tail_for_probe(now) {
                let resent = self.outstanding_data.get_chunks_to_be_retransmitted(
                    now,
                    round_down_to_4!(bytes_remaining_in_packet),
                );
                if !resent.is_empty() {
                    let bytes: usize = resent
                        .iter()
                        .map(|(_, data)| {
                            round_up_to_4!(self.data_chunk_header_size + data.payload.len())
                        })
                        .sum();
                    self.rtx_packets_count += 1;
                    self.rtx_bytes_count += bytes as u64;
                    probe_resent = Some(tsn);
                    to_be_sent = resent;
                }
            }
        }

        if !to_be_sent.is_empty() {
            if !self.t3_rtx.is_running() {
                self.t3_rtx.start(now);
            }
            let sent_bytes: usize = to_be_sent
                .iter()
                .map(|(_, data)| round_up_to_4!(self.data_chunk_header_size + data.payload.len()))
                .sum();
            log::debug!(
                "Sending TSN {} - {} bytes. unacked_packet_bytes={} ({}),  cwnd={}, rwnd={} ({})",
                to_be_sent.iter().map(|(tsn, _)| tsn.to_string()).collect::<Vec<_>>().join(","),
                sent_bytes,
                self.unacked_packet_bytes(),
                old_unacked_packet_bytes,
                self.cwnd(),
                self.rwnd(),
                old_rwnd
            );
            self.on_sent(now, sent_bytes);
            if probe {
                // RFC 8985, section 7.3: after a probe, T3-rtx (the RTO) runs again in full. It
                // keeps its backoff: a probe in the recovery after T3-rtx is not an ack, and with
                // the backoff reset, T3-rtx expired at the base RTO all through an outage.
                let end = self.outstanding_data.next_tsn() - 1;
                log::debug!("tlp: probe sent, end={end}, resent={probe_resent:?}");
                self.tlp.episode = Some((end, probe_resent, false));
                self.t3_rtx.restart_keeping_backoff(now);
            } else {
                self.arm_tlp(now);
            }
        }

        to_be_sent
    }

    /// fileOS fork: the pacing rate, in bytes per second: the rate of the policy, or `gain *
    /// cwnd / srtt`. `None` with no pacing, or with no RTT sample yet.
    fn pacing_rate(&self) -> Option<f64> {
        let pacer = self.pacer.as_ref()?;
        self.cc.pacing_rate().or_else(|| {
            self.rtt.srtt.map(|srtt| pacer.rate(self.cc.cwnd(), srtt, self.cc.in_slow_start()))
        })
    }

    /// fileOS fork: may a packet go now? If not, the pacer's timer says when.
    fn pacer_ready(&mut self, now: SocketTime) -> bool {
        let rate = self.pacing_rate();
        match (&mut self.pacer, rate) {
            (Some(pacer), Some(rate)) => pacer.ready(now, rate),
            _ => true,
        }
    }

    /// fileOS fork: packet bytes went out now.
    fn on_sent(&mut self, now: SocketTime, bytes: usize) {
        let rate = self.pacing_rate();
        if let Some(pacer) = &mut self.pacer {
            pacer.on_sent(now, rate, bytes);
        }
        self.cc.on_sent(now, bytes);
    }

    pub fn can_send_data(&self) -> bool {
        self.outstanding_data.has_data_to_be_retransmitted()
    }

    fn chunk_max_retransmissions(&self, chunk: &DataToSend) -> u16 {
        if self.partial_reliability { chunk.max_retransmissions } else { u16::MAX }
    }

    fn chunk_expires_at(&self, chunk: &DataToSend) -> SocketTime {
        if self.partial_reliability { chunk.expires_at } else { SocketTime::infinite_future() }
    }

    /// Returns the internal state of all queued chunks. This is only used in unit-tests.
    pub fn get_chunk_states_for_testing(&self) -> Vec<(Tsn, ChunkState)> {
        self.outstanding_data.get_chunk_states_for_testing()
    }

    /// Returns the next TSN that will be allocated for sent DATA chunks.
    pub fn next_tsn(&self) -> Tsn {
        self.outstanding_data.next_tsn()
    }

    pub fn last_assigned_tsn(&self) -> Tsn {
        self.outstanding_data.next_tsn() - 1
    }

    /// Returns the size of the congestion window, in bytes. This is the number of bytes that may be
    /// in-flight.
    pub fn cwnd(&self) -> usize {
        self.cc.cwnd()
    }

    /// Overrides the current congestion window size.
    pub fn set_cwnd(&mut self, cwnd: usize) {
        let state = self.cc.state();
        self.cc.restore(CongestionState { cwnd, ..state });
    }

    /// Returns the current receiver window size.
    pub fn rwnd(&self) -> usize {
        self.a_rwnd.saturating_sub(self.outstanding_data.unacked_payload_bytes())
    }

    pub fn rtx_packets_count(&self) -> usize {
        self.rtx_packets_count
    }

    pub fn rtx_bytes_count(&self) -> u64 {
        self.rtx_bytes_count
    }

    /// Returns the number of bytes (payload and headers) that are in-flight.
    pub fn unacked_packet_bytes(&self) -> usize {
        self.outstanding_data.unacked_packet_bytes()
    }

    /// Returns the number of DATA chunks that are in-flight.
    pub fn unacked_items(&self) -> usize {
        self.outstanding_data.unacked_items()
    }

    /// Returns the number of bytes that may be sent in a single packet according to the congestion
    /// control algorithm.
    fn max_bytes_to_send(&self) -> usize {
        // fileOS fork: the policy says how much may go.
        let left = self.cc.send_allowance(self.unacked_packet_bytes());
        if self.unacked_items() == 0 {
            // TODO: Make the implementation compliant with RFC 9260.
            //
            // From <https://datatracker.ietf.org/doc/html/rfc9260#section-6.1>:
            //
            //   A zero window probe MUST only be sent when the cwnd allows (see rule B below).  A
            //   zero window probe SHOULD only be sent when all outstanding DATA chunks have been
            //   cumulatively acknowledged and no DATA chunks are in flight.
            return left;
        }
        min(self.rwnd(), left)
    }

    pub fn should_send_forward_tsn(&mut self, now: SocketTime) -> bool {
        if !self.partial_reliability {
            return false;
        }

        self.outstanding_data.expire_outstanding_chunks(now);
        self.outstanding_data.should_send_forward_tsn()
    }

    pub fn create_forward_tsn(&mut self) -> Chunk {
        debug_assert!(self.partial_reliability);
        if !self.use_message_interleaving {
            Chunk::ForwardTsn(self.outstanding_data.create_forward_tsn())
        } else {
            Chunk::IForwardTsn(self.outstanding_data.create_iforward_tsn())
        }
    }

    pub fn begin_reset_streams(&mut self) {
        self.outstanding_data.begin_reset_streams();
    }

    pub(crate) fn get_handover_readiness(&self) -> HandoverReadiness {
        if !self.enable_handover_with_outstanding_data {
            (HandoverReadiness::RETRANSMISSION_QUEUE_OUTSTANDING_DATA
                & !self.outstanding_data.is_empty())
                | (HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY
                    & self.fast_recovery_exit_tsn.is_some())
                | (HandoverReadiness::RETRANSMISSION_QUEUE_NOT_EMPTY
                    & self.outstanding_data.has_data_to_be_retransmitted())
        } else {
            HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY
                & self.fast_recovery_exit_tsn.is_some()
        }
    }

    pub(crate) fn add_to_handover_state(&self, now: SocketTime, state: &mut SocketHandoverState) {
        let cc = self.cc.state();
        state.tx.next_tsn = self.next_tsn().0;
        state.tx.cwnd = cc.cwnd as u32;
        state.tx.rwnd = self.a_rwnd as u32;
        state.tx.ssthresh = cc.ssthresh as u32;
        state.tx.partial_bytes_acked = cc.partial_bytes_acked as u32;
        self.outstanding_data.add_to_handover_state(now, state);
    }

    pub(crate) fn restore_from_state(&mut self, now: SocketTime, state: &SocketHandoverState) {
        self.cc.restore(CongestionState {
            cwnd: state.tx.cwnd as usize,
            ssthresh: state.tx.ssthresh as usize,
            partial_bytes_acked: state.tx.partial_bytes_acked as usize,
        });
        self.a_rwnd = state.tx.rwnd as usize;
        if self.enable_handover_with_outstanding_data {
            self.outstanding_data.restore_from_state(now, state);
            self.start_t3_rtx_if_outstanding_data(now);
        } else {
            self.outstanding_data.reset_sequence_numbers(Tsn(state.tx.next_tsn.wrapping_sub(1)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::LifecycleId;
    use crate::api::Message;
    use crate::api::PpId;
    use crate::api::SendOptions;
    use crate::events::Events;
    use crate::packet::SkippedStream;
    use crate::packet::sack_chunk::GapAckBlock;
    use crate::testing::event_helpers::expect_buffered_amount_low;
    use crate::testing::event_helpers::expect_no_event;
    use crate::testing::event_helpers::expect_on_lifecycle_end;
    use crate::testing::event_helpers::expect_on_lifecycle_message_delivered;
    use crate::testing::event_helpers::expect_on_lifecycle_message_fully_sent;
    use crate::testing::event_helpers::expect_on_lifecycle_message_maybe_sent;
    use crate::tx::send_queue::SendQueue;
    use crate::types::Mid;
    use crate::types::Ssn;
    use crate::types::StreamKey;
    use std::collections::VecDeque;

    const A_RWND: u32 = 100000;
    const MTU: usize = 1280;
    const START_TIME: SocketTime = SocketTime::zero();

    fn make_events() -> Arc<Mutex<Events>> {
        Arc::new(Mutex::new(Events::new()))
    }

    fn create_queue_with_options(
        options: &Options,
        supports_partial_reliability: bool,
        use_message_interleaving: bool,
        events: Arc<Mutex<Events>>,
    ) -> RetransmissionQueue {
        RetransmissionQueue::new(
            events,
            Tsn(10),
            A_RWND,
            options,
            supports_partial_reliability,
            use_message_interleaving,
        )
    }

    fn create_queue(
        supports_partial_reliability: bool,
        use_message_interleaving: bool,
        events: Arc<Mutex<Events>>,
    ) -> RetransmissionQueue {
        create_queue_with_options(
            &Options { enable_handover_with_outstanding_data: true, ..Options::default() },
            supports_partial_reliability,
            use_message_interleaving,
            events,
        )
    }

    fn get_tsns(chunks: &[(Tsn, Data)]) -> Vec<Tsn> {
        chunks.iter().map(|(tsn, _)| *tsn).collect()
    }

    fn get_sid_tsns(chunks: &[(Tsn, Data)]) -> Vec<(StreamId, Tsn)> {
        chunks.iter().map(|(tsn, data)| (data.stream_key.id(), *tsn)).collect()
    }

    fn add_message(sq: &mut SendQueue, now: SocketTime) {
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![1, 2, 4, 5, 6].into()),
            &SendOptions::default(),
        );
    }

    fn handle_sack(
        rtx: &mut RetransmissionQueue,
        now: SocketTime,
        cumulative_tsn_ack: Tsn,
    ) -> HandleSackResult {
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack,
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![],
                duplicate_tsns: vec![],
            },
        )
    }

    #[test]
    fn initial_acked_prev_tsn() {
        let events = Arc::new(Mutex::new(Events::new()));
        let rtx = create_queue(false, false, events);
        assert_eq!(rtx.get_chunk_states_for_testing(), vec![(Tsn(9), ChunkState::Acked)]);
    }

    #[test]
    fn send_one_chunk() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            vec![Tsn(10)]
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight)]
        );
    }

    #[test]
    fn send_one_chunk_and_ack() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            vec![Tsn(10)]
        );

        handle_sack(&mut rtx, now, Tsn(10));

        assert_eq!(rtx.get_chunk_states_for_testing(), vec![(Tsn(10), ChunkState::Acked)]);
    }

    #[test]
    fn send_three_chunks_and_ack_two() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);
        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            (10..=12).map(Tsn).collect::<Vec<_>>()
        );

        handle_sack(&mut rtx, now, Tsn(11));

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![(Tsn(11), ChunkState::Acked), (Tsn(12), ChunkState::InFlight)]
        );
    }

    #[test]
    fn ack_with_gap_blocks_from_rfc9260_section334() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        for _ in 0..8 {
            add_message(&mut sq, now);
        }

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            (10..=17).map(Tsn).collect::<Vec<_>>()
        );

        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 5)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Nacked),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::Nacked),
                (Tsn(17), ChunkState::Acked),
            ]
        );
    }

    #[test]
    fn resend_packets_when_nacked_three_times() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        for _ in 0..8 {
            add_message(&mut sq, now);
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13), Tsn(14), Tsn(15), Tsn(16), Tsn(17)]
        );

        // Send more chunks, but leave some as gaps to force retransmission after three NACKs.
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(18)]
        );

        // Ack 12, 14-15, 17-18
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 6)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Nacked),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::Nacked),
                (Tsn(17), ChunkState::Acked),
                (Tsn(18), ChunkState::Acked),
            ]
        );

        // Send 19
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(19)]
        );

        // Ack 12, 14-15, 17-19
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 7)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Nacked),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::Nacked),
                (Tsn(17), ChunkState::Acked),
                (Tsn(18), ChunkState::Acked),
                (Tsn(19), ChunkState::Acked),
            ]
        );

        // Send 20
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(20)]
        );

        // Ack 12, 14-15, 17-20
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 8)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::ToBeRetransmitted),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::ToBeRetransmitted),
                (Tsn(17), ChunkState::Acked),
                (Tsn(18), ChunkState::Acked),
                (Tsn(19), ChunkState::Acked),
                (Tsn(20), ChunkState::Acked),
            ]
        );

        // This will trigger "fast retransmit" mode and only chunks 13 and 16 will be resent.
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), vec![Tsn(13), Tsn(16)]);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::InFlight),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::InFlight),
                (Tsn(17), ChunkState::Acked),
                (Tsn(18), ChunkState::Acked),
                (Tsn(19), ChunkState::Acked),
                (Tsn(20), ChunkState::Acked),
            ]
        );
    }

    #[test]
    fn restarts_t3_rtx_on_retransmit_first_outstanding_tsn() {
        // Verifies that if fast retransmit is retransmitting the first outstanding TSN, it will
        // also restart T3-RTX.
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        for _ in 0..3 {
            add_message(&mut sq, now);
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12)]
        );

        // Ack 10, 12, after 100ms.
        now = now + Duration::from_millis(100);
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(10),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 2)],
                duplicate_tsns: vec![],
            },
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::Nacked),
                (Tsn(12), ChunkState::Acked),
            ]
        );

        // Send 13
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(13)]
        );

        // Ack 10, 12-13, after 100ms.
        now = now + Duration::from_millis(100);
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(10),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3)],
                duplicate_tsns: vec![],
            },
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::Nacked),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Acked),
            ]
        );

        // Send 14
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(14)]
        );

        // Ack 10, 12-14, after 100ms.
        now = now + Duration::from_millis(100);
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(10),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 4)],
                duplicate_tsns: vec![],
            },
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::ToBeRetransmitted),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Acked),
                (Tsn(14), ChunkState::Acked),
            ]
        );

        let prev_timeout = rtx.next_timeout().unwrap();

        // This will trigger "fast retransmit" mode and only chunks 11 will be resent.
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), vec![Tsn(11)]);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Acked),
                (Tsn(14), ChunkState::Acked),
            ]
        );

        // Verify that the timer was really restarted when fast-retransmitting.
        assert!(rtx.next_timeout().unwrap() > prev_timeout);
    }

    #[test]
    fn can_only_produce_two_packets_but_wants_to_send_three() {
        // Verifies that if fast retransmit is retransmitting the first outstanding TSN, it will
        // also restart T3-RTX.
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        for _ in 0..2 {
            add_message(&mut sq, now);
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11)]
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
            ]
        );
    }

    #[test]
    fn retransmits_on_t3_expiry() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);

        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight),]
        );

        // Will force chunks to be retransmitted
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::ToBeRetransmitted),]
        );

        assert!(!rtx.should_send_forward_tsn(now));

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::ToBeRetransmitted),]
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight),]
        );
    }

    #[test]
    fn limited_retransmission_only_with_rfc3758_support() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ false, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![1, 2, 4, 5, 6].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight),]
        );

        // Will force chunks to be retransmitted
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::ToBeRetransmitted),]
        );
        assert!(!rtx.should_send_forward_tsn(now));
    }

    #[test]
    fn limits_retransmissions_as_udp() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![1, 2, 4, 5, 6].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight),]
        );

        // Will force chunks to be retransmitted
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::Abandoned),]
        );
        assert!(rtx.should_send_forward_tsn(now));
        assert!(rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).is_empty());
    }

    #[test]
    fn limits_retransmissions_to_three_sends() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![1, 2, 4, 5, 6].into()),
            &SendOptions { max_retransmissions: Some(3), ..SendOptions::default() },
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );

        // Retransmission 1
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );

        // Retransmission 2
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );

        // Retransmission 3
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert!(!rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );

        // Retransmission 4 - not allowed.
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert!(rtx.should_send_forward_tsn(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            []
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::Abandoned),]
        );
    }

    #[test]
    fn retransmits_when_send_buffer_is_full_t3_expiry() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);
        const CWND: usize = 1200;

        rtx.set_cwnd(CWND);
        assert_eq!(rtx.cwnd(), CWND);
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 1000].into()),
            &SendOptions { max_retransmissions: Some(3), ..SendOptions::default() },
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, 1500, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::InFlight),]
        );
        assert_eq!(rtx.unacked_packet_bytes(), 1000 + data_chunk::HEADER_SIZE);
        assert_eq!(rtx.unacked_items(), 1);

        // Will force chunks to be retransmitted
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(9), ChunkState::Acked), (Tsn(10), ChunkState::ToBeRetransmitted),]
        );
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, 1500, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(rtx.unacked_packet_bytes(), 1000 + data_chunk::HEADER_SIZE);
        assert_eq!(rtx.unacked_items(), 1);
    }

    #[test]
    fn produces_valid_forward_tsn() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 4 * 4].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        let bytes = 4 + data_chunk::HEADER_SIZE;
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(11)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(12)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
            ]
        );

        // Chunk 10 is acked, but the remaining are lost
        handle_sack(&mut rtx, now, Tsn(10));

        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
                (Tsn(13), ChunkState::Abandoned),
            ]
        );
        assert!(rtx.should_send_forward_tsn(now));

        let Chunk::ForwardTsn(fwd) = rtx.create_forward_tsn() else {
            panic!();
        };
        assert_eq!(fwd.new_cumulative_tsn, Tsn(13));
        assert_eq!(fwd.skipped_streams, vec![SkippedStream::ForwardTsn(StreamId(1), Ssn(0))]);
    }

    #[test]
    fn produces_valid_forward_tsn_when_fully_sent() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 3 * 4].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        let bytes = 4 + data_chunk::HEADER_SIZE;
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(11)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [Tsn(12)]
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
            ]
        );

        // Chunk 10 is acked, but the remaining are lost
        handle_sack(&mut rtx, now, Tsn(10));

        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
            ]
        );
        assert!(rtx.should_send_forward_tsn(now));

        let Chunk::ForwardTsn(fwd) = rtx.create_forward_tsn() else {
            panic!();
        };
        assert_eq!(fwd.new_cumulative_tsn, Tsn(12));
        assert_eq!(fwd.skipped_streams, vec![SkippedStream::ForwardTsn(StreamId(1), Ssn(0))]);
    }

    #[test]
    #[ignore]
    fn produces_valid_i_forward_tsn() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let mut sq = SendQueue::new(MTU, &Options::default(), events.clone());
        let mut rtx = create_queue(
            /* supports_partial_reliability */ true, /* use_message_interleaving */ true,
            events,
        );

        let s = SendOptions { max_retransmissions: Some(0), ..SendOptions::default() };

        sq.set_priority(StreamId(1), 1);
        sq.set_priority(StreamId(2), 1);
        sq.set_priority(StreamId(3), 1);
        sq.set_priority(StreamId(4), 1);
        sq.add(now, Message::new(StreamId(1), PpId(53), vec![0; 2 * MTU].into()), &s);
        sq.add(now, Message::new(StreamId(2), PpId(53), vec![0; 2 * MTU].into()), &s);
        sq.add(now, Message::new(StreamId(3), PpId(53), vec![0; 2 * MTU].into()), &s);
        sq.add(now, Message::new(StreamId(4), PpId(53), vec![0; 2 * MTU].into()), &s);

        let bytes = MTU;
        assert_eq!(
            get_sid_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [(StreamId(1), Tsn(10))]
        );
        assert_eq!(
            get_sid_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [(StreamId(2), Tsn(11))]
        );
        assert_eq!(
            get_sid_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [(StreamId(3), Tsn(12))]
        );
        assert_eq!(
            get_sid_tsns(&rtx.get_chunks_to_send(now, bytes, |bytes, _| sq.produce(now, bytes))),
            [(StreamId(4), Tsn(13))]
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
                (Tsn(13), ChunkState::InFlight),
            ]
        );

        // Chunk 13 is acked, but the remaining are lost
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(4, 4)],
                duplicate_tsns: vec![],
            },
        );
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Nacked),
                (Tsn(11), ChunkState::Nacked),
                (Tsn(12), ChunkState::Nacked),
                (Tsn(13), ChunkState::Acked),
            ]
        );

        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
                (Tsn(13), ChunkState::Acked),
                // Representing end fragments of stream 1-3
                (Tsn(14), ChunkState::Abandoned),
                (Tsn(15), ChunkState::Abandoned),
                (Tsn(16), ChunkState::Abandoned),
            ]
        );
        assert!(rtx.should_send_forward_tsn(now));

        let Chunk::IForwardTsn(fwd) = rtx.create_forward_tsn() else {
            panic!();
        };
        assert_eq!(fwd.new_cumulative_tsn, Tsn(12));
        assert_eq!(
            fwd.skipped_streams,
            vec![
                SkippedStream::IForwardTsn(StreamKey::Ordered(StreamId(1)), Mid(0)),
                SkippedStream::IForwardTsn(StreamKey::Ordered(StreamId(2)), Mid(0)),
                SkippedStream::IForwardTsn(StreamKey::Ordered(StreamId(3)), Mid(0))
            ]
        );

        // TODO: Continue migrating this test case.
    }

    #[test]
    fn measure_rtt() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );

        now = now + Duration::from_millis(123);

        let HandleSackResult::Valid { rtt, .. } = handle_sack(&mut rtx, now, Tsn(10)) else {
            panic!()
        };

        assert_eq!(rtt.unwrap(), Duration::from_millis(123));
    }

    #[test]
    fn validate_cum_tsn_at_rest() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        assert_eq!(handle_sack(&mut rtx, now, Tsn(8)), HandleSackResult::Invalid);
        assert_eq!(
            handle_sack(&mut rtx, now, Tsn(9)),
            HandleSackResult::Valid { rtt: None, reset_error_counter: false }
        );
        assert_eq!(handle_sack(&mut rtx, now, Tsn(10)), HandleSackResult::Invalid);
    }

    #[test]
    fn validate_cum_tsn_ack_on_inflight_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            vec![Tsn(10), Tsn(11)]
        );

        assert_eq!(handle_sack(&mut rtx, now, Tsn(8)), HandleSackResult::Invalid);
        assert_eq!(
            handle_sack(&mut rtx, now, Tsn(9)),
            HandleSackResult::Valid { rtt: None, reset_error_counter: false }
        );
        assert_eq!(
            handle_sack(&mut rtx, now, Tsn(10)),
            HandleSackResult::Valid { rtt: Some(Duration::ZERO), reset_error_counter: true }
        );
        assert_eq!(
            handle_sack(&mut rtx, now, Tsn(11)),
            HandleSackResult::Valid { rtt: Some(Duration::ZERO), reset_error_counter: true }
        );
        assert_eq!(handle_sack(&mut rtx, now, Tsn(12)), HandleSackResult::Invalid);
    }

    #[test]
    fn handle_gap_ack_blocks_matching_no_inflight_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let mut sq = SendQueue::new(MTU, &Options::default(), events.clone());
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 4 * 8].into()),
            &SendOptions::default(),
        );

        for _ in 0..8 {
            rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            });
        }

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
                (Tsn(13), ChunkState::InFlight),
                (Tsn(14), ChunkState::InFlight),
                (Tsn(15), ChunkState::InFlight),
                (Tsn(16), ChunkState::InFlight),
                (Tsn(17), ChunkState::InFlight),
            ]
        );

        // Ack 9, 20-25. This is an invalid SACK, but should still be handled.
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(11, 16)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
                (Tsn(13), ChunkState::InFlight),
                (Tsn(14), ChunkState::InFlight),
                (Tsn(15), ChunkState::InFlight),
                (Tsn(16), ChunkState::InFlight),
                (Tsn(17), ChunkState::InFlight),
            ]
        );
    }

    #[test]
    fn handle_invalid_gap_ack_blocks() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        // Nothing produced - nothing in retransmission queue

        // Ack 9, 12-13
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(3, 4)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(rtx.get_chunk_states_for_testing(), [(Tsn(9), ChunkState::Acked)]);
    }

    #[test]
    fn gap_ack_blocks_do_not_move_cum_tsn_ack() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        for _ in 0..8 {
            add_message(&mut sq, now);
        }

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            (10..=17).map(Tsn).collect::<Vec<_>>()
        );

        // Ack 9, 10-14. This is actually an invalid ACK as the first gap can't be adjacent to the
        // cum-tsn-ack, but it's not strictly forbidden. However, the cum-tsn-ack should not move,
        // as the gap-ack-blocks are just advisory.
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(1, 5)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            vec![
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Acked),
                (Tsn(11), ChunkState::Acked),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Acked),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::InFlight),
                (Tsn(16), ChunkState::InFlight),
                (Tsn(17), ChunkState::InFlight),
            ]
        );
    }

    #[test]
    fn stays_within_available_size() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        const MTU: usize = 1191;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        // Assume a MTU of 1191, which rounded down to even divisible by 4 becomes 1188, and reserve
        // space for the SCTP common header size (12 bytes), which leaves 1176 bytes.
        const BYTES_REMAINING_STEP_0: usize = 1176;

        // Then a data payload of 183 bytes is to be produced.
        const FIRST_DATA_PAYLOAD_SIZE: usize = 183;

        // This is the amount of space available in the packet after that has been added together
        // with its DATA chunk header.
        const BYTES_REMAINING_STEP_1: usize = BYTES_REMAINING_STEP_0
            - round_up_to_4!(FIRST_DATA_PAYLOAD_SIZE + data_chunk::HEADER_SIZE);

        // Then a data payload of 957 is to be produced.
        const SECOND_DATA_PAYLOAD_SIZE: usize = 957;

        // This is the amount of space available in the packet after that has been added together
        // with its DATA chunk header.
        const BYTES_REMAINING_STEP_2: usize = BYTES_REMAINING_STEP_1
            - round_up_to_4!(SECOND_DATA_PAYLOAD_SIZE + data_chunk::HEADER_SIZE);

        // The numbers are crafted so that they should really fill the rest of the packet.
        assert_eq!(BYTES_REMAINING_STEP_2, 0);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; FIRST_DATA_PAYLOAD_SIZE].into()),
            &SendOptions::default(),
        );
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; SECOND_DATA_PAYLOAD_SIZE].into()),
            &SendOptions::default(),
        );

        let mut expected_sizes = VecDeque::from(vec![
            BYTES_REMAINING_STEP_0 - data_chunk::HEADER_SIZE,
            BYTES_REMAINING_STEP_1 - data_chunk::HEADER_SIZE,
        ]);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, BYTES_REMAINING_STEP_0, |bytes, _| {
                assert_eq!(bytes, expected_sizes.pop_front().unwrap());
                sq.produce(now, bytes)
            })),
            vec![Tsn(10), Tsn(11)]
        );
        assert!(expected_sizes.is_empty());
    }

    #[test]
    fn accounts_nacked_abandoned_chunks_as_not_outstanding() {
        // Verifies that unacked_packet_bytes/unacked_items are set correctly for abandoned items,
        // and when acking them.
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 16].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(10)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(11)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(12)]
        );

        assert_eq!(sq.total_buffered_amount(), 4);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
            ]
        );
        assert_eq!(rtx.unacked_packet_bytes(), (data_chunk::HEADER_SIZE + 4) * 3);
        assert_eq!(rtx.unacked_items(), 3);

        // Will force chunks to be retransmitted
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
                (Tsn(13), ChunkState::Abandoned),
            ]
        );
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, discard| {
                for (stream_id, message_id) in discard {
                    sq.discard(*stream_id, *message_id);
                }
                sq.produce(now, bytes)
            })),
            vec![]
        );
        assert_eq!(sq.total_buffered_amount(), 0);

        // Now ACK those, one at a time.
        handle_sack(&mut rtx, now, Tsn(10));
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);

        handle_sack(&mut rtx, now, Tsn(11));
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);

        handle_sack(&mut rtx, now, Tsn(12));
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);

        handle_sack(&mut rtx, now, Tsn(13));
        assert_eq!(rtx.unacked_packet_bytes(), 0);
        assert_eq!(rtx.unacked_items(), 0);
    }

    #[test]
    fn expire_from_send_queue_when_partially_sent() {
        // Add a 16 byte message, consume 3*4 bytes, leave 4 bytes in the send queue, then expire
        // the message.
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, events);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 16].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(10)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(11)]
        );
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, data_chunk::HEADER_SIZE + 4, |bytes, _| {
                sq.produce(now, bytes)
            })),
            vec![Tsn(12)]
        );

        assert_eq!(sq.total_buffered_amount(), 4);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
                (Tsn(12), ChunkState::InFlight),
            ]
        );

        // Will force chunks to be abandoned.
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
                (Tsn(13), ChunkState::Abandoned),
            ]
        );
    }

    #[test]
    fn expire_correct_message_from_send_queue() {
        // Add two messages, interleaved, and make sure the right one is discarded when expired.

        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, /* use_message_interleaving */ true, events);

        const MAX_SIZE_IN_FRAGMENT: usize = round_down_to_4!(MTU - idata_chunk::HEADER_SIZE);
        sq.enable_message_interleaving(true);
        sq.set_priority(StreamId(1), 1);
        sq.set_priority(StreamId(2), 1);
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; MAX_SIZE_IN_FRAGMENT * 2].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );
        sq.add(
            now,
            Message::new(StreamId(2), PpId(54), vec![0; MAX_SIZE_IN_FRAGMENT * 2].into()),
            &SendOptions::default(),
        );

        let (_, chunk) =
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).pop().unwrap();
        assert_eq!(chunk.stream_key, StreamKey::Ordered(StreamId(1)));
        assert!(!chunk.is_end);

        let (_, chunk) =
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).pop().unwrap();
        assert_eq!(chunk.stream_key, StreamKey::Ordered(StreamId(2)));
        assert!(!chunk.is_end);

        assert_eq!(sq.total_buffered_amount(), MAX_SIZE_IN_FRAGMENT * 2);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
            ]
        );

        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::ToBeRetransmitted),
                (Tsn(12), ChunkState::Abandoned),
            ]
        );

        let mut discarded_stream_ids = Vec::<StreamId>::new();
        rtx.get_chunks_to_send(now, MTU, |bytes, discard| {
            for (stream_id, message_id) in discard {
                discarded_stream_ids.push(*stream_id);
                sq.discard(*stream_id, *message_id);
            }
            sq.produce(now, bytes)
        });
        assert_eq!(discarded_stream_ids, vec![StreamId(1)]);
    }

    #[test]
    fn inserts_placeholder_for_every_discarded_stream() {
        // Add two messages, interleaved. They both expire, and placeholder end chunks should be
        // created for both messages

        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, /* use_message_interleaving */ true, events);

        const MAX_SIZE_IN_FRAGMENT: usize = round_down_to_4!(MTU - idata_chunk::HEADER_SIZE);
        sq.enable_message_interleaving(true);
        sq.set_priority(StreamId(1), 1);
        sq.set_priority(StreamId(2), 1);
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; MAX_SIZE_IN_FRAGMENT * 2].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );
        sq.add(
            now,
            Message::new(StreamId(2), PpId(54), vec![0; MAX_SIZE_IN_FRAGMENT * 2].into()),
            &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
        );

        let (_, chunk) =
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).pop().unwrap();
        assert_eq!(chunk.stream_key, StreamKey::Ordered(StreamId(1)));
        assert!(!chunk.is_end);

        let (_, chunk) =
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).pop().unwrap();
        assert_eq!(chunk.stream_key, StreamKey::Ordered(StreamId(2)));
        assert!(!chunk.is_end);

        assert_eq!(sq.total_buffered_amount(), MAX_SIZE_IN_FRAGMENT * 2);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::InFlight),
                (Tsn(11), ChunkState::InFlight),
            ]
        );

        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::Abandoned),
                (Tsn(12), ChunkState::Abandoned),
                (Tsn(13), ChunkState::Abandoned),
            ]
        );

        let mut discarded_stream_ids = Vec::<StreamId>::new();
        rtx.get_chunks_to_send(now, MTU, |bytes, discard| {
            for (stream_id, message_id) in discard {
                discarded_stream_ids.push(*stream_id);
                sq.discard(*stream_id, *message_id);
            }
            sq.produce(now, bytes)
        });
        discarded_stream_ids.sort();
        assert_eq!(discarded_stream_ids, vec![StreamId(1), StreamId(2)]);
    }

    #[test]
    fn limits_retransmissions_only_when_nacked_three_times() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, Arc::clone(&events));

        for _ in 0..8 {
            sq.add(
                now,
                Message::new(StreamId(1), PpId(53), vec![0; 4].into()),
                &SendOptions { max_retransmissions: Some(0), ..SendOptions::default() },
            );
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13), Tsn(14), Tsn(15), Tsn(16), Tsn(17)]
        );

        // Send more chunks, but leave some as gaps to force retransmission after three NACKs.
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(18)]
        );

        // Ack 12, 14-15, 17-18
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 6)],
                duplicate_tsns: vec![],
            },
        );
        assert!(!rtx.should_send_forward_tsn(now));

        // Send 19
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(19)]
        );

        // Ack 12, 14-15, 17-19
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 7)],
                duplicate_tsns: vec![],
            },
        );
        assert!(!rtx.should_send_forward_tsn(now));

        // Send 20
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(20)]
        );

        // Ack 12, 14-15, 17-20
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 8)],
                duplicate_tsns: vec![],
            },
        );

        assert!(rtx.should_send_forward_tsn(now));
    }

    #[test]
    fn abandons_rtx_limit2_when_nacked_nine_times() {
        // TSN 10 is sent with max_retransmissions=2 and is lost on every transmission. Nine chunks
        // (TSN 11..19) are sent in three batches of three (one batch after each transmission of
        // TSN 10) so that their SACKs produce 3 miss indications per transmission (9 NACKs in
        // total), triggering two retransmissions before abandoning TSN 10 on the 9th NACK.
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, Arc::clone(&events));

        let add_messages = |sq: &mut SendQueue, count: usize| {
            for _ in 0..count {
                sq.add(
                    now,
                    Message::new(StreamId(1), PpId(53), vec![0; 4].into()),
                    &SendOptions { max_retransmissions: Some(2), ..SendOptions::default() },
                );
            }
        };
        // Acks TSN 11..=highest_tsn, reporting TSN 10 as missing.
        let sack_with_tsn_10_missing = |rtx: &mut RetransmissionQueue, highest_tsn: u16| {
            rtx.handle_sack(
                now,
                &SackChunk {
                    cumulative_tsn_ack: Tsn(9),
                    a_rwnd: A_RWND,
                    gap_ack_blocks: vec![GapAckBlock::new(2, highest_tsn - 9)],
                    duplicate_tsns: vec![],
                },
            );
        };

        // Batch 1 (TSN 11..13), sent with the initial transmission of TSN 10.
        add_messages(&mut sq, 4);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13)]
        );

        // Ack TSN 11..13 - three NACKs for TSN 10, which will fast retransmit it.
        for tsn in 11..=13 {
            sack_with_tsn_10_missing(&mut rtx, tsn);
            assert!(!rtx.should_send_forward_tsn(now));
        }
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(10)]);

        // Batch 2 (TSN 14..16), sent after the first retransmission of TSN 10.
        add_messages(&mut sq, 3);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(14), Tsn(15), Tsn(16)]
        );

        // Ack TSN 14..16 - three more NACKs - second and last retransmission.
        for tsn in 14..=16 {
            sack_with_tsn_10_missing(&mut rtx, tsn);
            assert!(!rtx.should_send_forward_tsn(now));
        }

        // The second retransmission is also a fast retransmission, even though the endpoint is in
        // fast recovery. New data (TSN 17..19) is sent after it.
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(10)]);
        add_messages(&mut sq, 3);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(17), Tsn(18), Tsn(19)]
        );

        // Ack TSN 17..19 - the 9th NACK abandons TSN 10.
        for tsn in 17..=18 {
            sack_with_tsn_10_missing(&mut rtx, tsn);
            assert!(!rtx.should_send_forward_tsn(now));
        }
        sack_with_tsn_10_missing(&mut rtx, 19);
        assert!(rtx.should_send_forward_tsn(now));
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::Abandoned),
                (Tsn(11), ChunkState::Acked),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::Acked),
                (Tsn(14), ChunkState::Acked),
                (Tsn(15), ChunkState::Acked),
                (Tsn(16), ChunkState::Acked),
                (Tsn(17), ChunkState::Acked),
                (Tsn(18), ChunkState::Acked),
                (Tsn(19), ChunkState::Acked),
            ]
        );
    }

    #[test]
    fn fast_retransmits_loss_detected_while_in_fast_recovery() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, events);

        for _ in 0..8 {
            add_message(&mut sq, now);
        }

        // Send TSN 10 to 17. TSN 10 and TSN 14 are lost.
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13), Tsn(14), Tsn(15), Tsn(16), Tsn(17)]
        );
        let initial_cwnd = rtx.cwnd();

        // SACKs for TSN 11 to 13 give TSN 10 three miss indications. It's fast retransmitted and
        // the endpoint enters fast recovery, with exit point 17.
        for tsn in 11..=13 {
            rtx.handle_sack(
                now,
                &SackChunk {
                    cumulative_tsn_ack: Tsn(9),
                    a_rwnd: A_RWND,
                    gap_ack_blocks: vec![GapAckBlock::new(2, tsn - 9)],
                    duplicate_tsns: vec![],
                },
            );
        }
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(10)]);
        assert!(
            rtx.get_handover_readiness()
                .contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
        );
        let cwnd_in_fast_recovery = rtx.cwnd();
        assert!(cwnd_in_fast_recovery < initial_cwnd);

        // SACKs for TSN 15 to 17 give TSN 14 three miss indications, while still in fast recovery.
        // It must also be fast retransmitted, i.e. without waiting for cwnd to allow it, but
        // without reducing cwnd again.
        for tsn in 15..=17 {
            rtx.handle_sack(
                now,
                &SackChunk {
                    cumulative_tsn_ack: Tsn(9),
                    a_rwnd: A_RWND,
                    gap_ack_blocks: vec![GapAckBlock::new(2, 4), GapAckBlock::new(6, tsn - 9)],
                    duplicate_tsns: vec![],
                },
            );
        }
        assert!(
            rtx.get_handover_readiness()
                .contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
        );
        assert!(rtx.has_data_to_be_fast_retransmitted());
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(14)]);
        assert_eq!(rtx.cwnd(), cwnd_in_fast_recovery);
    }

    // fileOS fork: a test for the change in `handle_timeout`.
    #[test]
    fn a_t3_during_fast_recovery_lets_slow_start_grow() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        for _ in 0..8 {
            add_message(&mut sq, now);
        }

        // Send TSN 10 to 17. TSN 10 is lost.
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13), Tsn(14), Tsn(15), Tsn(16), Tsn(17)]
        );

        // Three miss indications for TSN 10: it is fast retransmitted, and the sender goes into
        // Fast Recovery with exit point 17.
        for tsn in 11..=13 {
            rtx.handle_sack(
                now,
                &SackChunk {
                    cumulative_tsn_ack: Tsn(9),
                    a_rwnd: A_RWND,
                    gap_ack_blocks: vec![GapAckBlock::new(2, tsn - 9)],
                    duplicate_tsns: vec![],
                },
            );
        }
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(10)]);
        assert!(
            rtx.get_handover_readiness()
                .contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
        );

        // The fast retransmission of TSN 10 is lost too, and T3-rtx expires. cwnd goes down to
        // one MTU, and the sender is no longer in Fast Recovery.
        let one_mtu = Options::default().mtu;
        now = rtx.next_timeout().unwrap();
        assert!(rtx.handle_timeout(now));
        assert_eq!(rtx.cwnd(), one_mtu);
        assert!(
            !rtx.get_handover_readiness()
                .contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
        );

        // TSN 10 is sent again and acked. The cumulative ack (10) is still below the old exit
        // point (17), but slow start grows cwnd.
        let resent = get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)));
        assert_eq!(resent.first(), Some(&Tsn(10)));
        handle_sack(&mut rtx, now, Tsn(10));
        assert!(rtx.cwnd() > one_mtu, "cwnd {} did not grow after the T3 expiry", rtx.cwnd());
        assert!(
            !rtx.get_handover_readiness()
                .contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
        );
    }

    #[test]
    fn a_spurious_t3_is_undone_when_the_peer_reports_a_duplicate() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        for _ in 0..4 {
            add_message(&mut sq, now);
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13)]
        );
        let cwnd = rtx.cwnd();

        // The round trip time goes up, and T3-rtx expires before the SACK comes.
        now = rtx.next_timeout().unwrap();
        assert!(rtx.handle_timeout(now));
        assert_eq!(rtx.cwnd(), Options::default().mtu);
        let resent = get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)));
        assert_eq!(resent.first(), Some(&Tsn(10)));

        // The late SACK for the first send, then the peer reports TSN 10 again.
        handle_sack(&mut rtx, now, Tsn(13));
        assert!(rtx.cwnd() < cwnd);
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(13),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![],
                duplicate_tsns: vec![Tsn(10)],
            },
        );
        assert!(rtx.cwnd() >= cwnd, "cwnd {} not put back to {}", rtx.cwnd(), cwnd);
    }

    #[test]
    fn a_t3_is_not_undone_when_only_some_copies_arrived() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        // TSN 10 is sent three times. One duplicate can come from the two retransmissions, with
        // the first send lost.
        for _ in 0..2 {
            now = rtx.next_timeout().unwrap();
            assert!(rtx.handle_timeout(now));
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        }
        let cwnd = rtx.cwnd();
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(10),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![],
                duplicate_tsns: vec![Tsn(10)],
            },
        );
        assert!(rtx.cwnd() <= cwnd + MTU, "cwnd {} was put back", rtx.cwnd());
    }

    #[test]
    fn a_t3_is_undone_when_every_copy_arrived() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, events);

        add_message(&mut sq, now);
        rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        let cwnd = rtx.cwnd();
        for _ in 0..2 {
            now = rtx.next_timeout().unwrap();
            assert!(rtx.handle_timeout(now));
            rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        }
        // The first send and both retransmissions arrive: two duplicates, in two SACKs.
        for _ in 0..2 {
            rtx.handle_sack(
                now,
                &SackChunk {
                    cumulative_tsn_ack: Tsn(10),
                    a_rwnd: A_RWND,
                    gap_ack_blocks: vec![],
                    duplicate_tsns: vec![Tsn(10)],
                },
            );
        }
        assert!(rtx.cwnd() >= cwnd, "cwnd {} not put back to {}", rtx.cwnd(), cwnd);
    }

    #[test]
    fn cwnd_recovers_when_acking() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);
        const CWND: usize = 1200;

        rtx.set_cwnd(CWND);

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 1000].into()),
            &SendOptions { max_retransmissions: Some(3), ..SendOptions::default() },
        );

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, 1500, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(rtx.unacked_packet_bytes(), 1000 + data_chunk::HEADER_SIZE);

        handle_sack(&mut rtx, now, Tsn(10));

        assert_eq!(rtx.cwnd(), CWND + 1000 + data_chunk::HEADER_SIZE);
    }

    #[test]
    fn ready_for_handover_when_has_no_outstanding_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue_with_options(
            &Options::default(),
            /* supports_partial_reliability */ true,
            false,
            events,
        );

        assert!(rtx.get_handover_readiness().is_ready());
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, 1500, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert_eq!(
            rtx.get_handover_readiness(),
            HandoverReadiness::RETRANSMISSION_QUEUE_OUTSTANDING_DATA
        );

        handle_sack(&mut rtx, now, Tsn(10));
        assert!(rtx.get_handover_readiness().is_ready());
    }

    #[test]
    fn ready_for_handover_with_outstanding_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(
            MTU,
            &Options { enable_handover_with_outstanding_data: true, ..Options::default() },
            events_clone,
        );
        let mut rtx = create_queue(/* supports_partial_reliability */ true, false, events);

        assert!(rtx.get_handover_readiness().is_ready());
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, 1500, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10)]
        );
        assert!(rtx.get_handover_readiness().is_ready());

        handle_sack(&mut rtx, now, Tsn(10));
        assert!(rtx.get_handover_readiness().is_ready());
    }

    #[test]
    fn ready_for_handover_when_nothing_to_retransmit() {
        // This is a variant of `test_resend_packets_when_nacked_three_times`` that verifies that
        // the queue is not ready for handover in some scenarios.
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        for _ in 0..8 {
            add_message(&mut sq, now);
        }
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13), Tsn(14), Tsn(15), Tsn(16), Tsn(17)]
        );
        assert!(rtx.get_handover_readiness().is_ready());

        // Send more chunks, but leave some as gaps to force retransmission after three NACKs.
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(18)]
        );

        // Ack 12, 14-15, 17-18
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 6)],
                duplicate_tsns: vec![],
            },
        );

        // Send 19
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(19)]
        );

        // Ack 12, 14-15, 17-19
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 7)],
                duplicate_tsns: vec![],
            },
        );

        // Send 20
        add_message(&mut sq, now);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(20)]
        );

        // Ack 12, 14-15, 17-20
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 3), GapAckBlock::new(5, 8)],
                duplicate_tsns: vec![],
            },
        );

        assert_eq!(
            rtx.get_handover_readiness(),
            HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY
        );

        // This will trigger "fast retransmit" mode and only chunks 13 and 16 will be resent.
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(now, MTU)), [Tsn(13), Tsn(16)]);

        assert_eq!(
            rtx.get_handover_readiness(),
            HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY
        );

        handle_sack(&mut rtx, now, Tsn(20));
        assert!(rtx.get_handover_readiness().is_ready());
    }

    fn handover_queue(
        rtx: RetransmissionQueue,
        now: SocketTime,
        events: Arc<Mutex<Events>>,
    ) -> RetransmissionQueue {
        assert!(rtx.get_handover_readiness().is_ready());
        let mut state = SocketHandoverState::default();
        rtx.add_to_handover_state(now, &mut state);

        let mut rtx = create_queue(false, false, events);
        rtx.restore_from_state(now, &state);
        rtx
    }

    #[test]
    fn handover_test() {
        // This is a variant of `test_resend_packets_when_nacked_three_times` that verifies that the
        // queue is not ready for handover in some scenarios.
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11)]
        );

        handle_sack(&mut rtx, now, Tsn(11));

        let mut rtx = handover_queue(rtx, now, Arc::clone(&events));
        add_message(&mut sq, now);
        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(12), Tsn(13), Tsn(14)]
        );

        handle_sack(&mut rtx, now, Tsn(13));
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [(Tsn(13), ChunkState::Acked), (Tsn(14), ChunkState::InFlight),]
        );
    }

    #[test]
    fn handover_persists_unacked_outstanding_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let options = Options { enable_handover_with_outstanding_data: true, ..Options::default() };
        let mut sq = SendQueue::new(MTU, &options, events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11)]
        );
        assert_eq!(rtx.unacked_items(), 2);

        let mut rtx = handover_queue(rtx, now, Arc::clone(&events));
        assert_eq!(rtx.unacked_items(), 0);
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::ToBeRetransmitted),
                (Tsn(11), ChunkState::ToBeRetransmitted)
            ]
        );

        handle_sack(&mut rtx, now, Tsn(11));
        assert_eq!(rtx.unacked_items(), 0);
        assert_eq!(rtx.get_chunk_states_for_testing(), [(Tsn(11), ChunkState::Acked)]);
    }

    #[test]
    fn handover_persists_nacked_and_retransmitted_outstanding_data() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let options = Options { enable_handover_with_outstanding_data: true, ..Options::default() };
        let mut sq = SendQueue::new(MTU, &options, events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        add_message(&mut sq, now);
        add_message(&mut sq, now);
        add_message(&mut sq, now);

        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
            [Tsn(10), Tsn(11), Tsn(12)]
        );

        // Ack TSN 11 with gap ack block (10 is nacked, 11 is acked, 12 in flight)
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: A_RWND,
                gap_ack_blocks: vec![GapAckBlock::new(2, 2)],
                duplicate_tsns: vec![],
            },
        );

        let mut rtx = handover_queue(rtx, now, Arc::clone(&events));
        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::ToBeRetransmitted),
                (Tsn(11), ChunkState::Acked),
                (Tsn(12), ChunkState::ToBeRetransmitted)
            ]
        );

        handle_sack(&mut rtx, now, Tsn(12));
        assert_eq!(rtx.unacked_items(), 0);
        assert!(rtx.outstanding_data.is_empty());
    }

    #[test]
    fn can_always_retransmit_one_packet() {
        let mut now = START_TIME;
        let options = Options { mtu: MTU, ..Default::default() };
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &options, events_clone);
        let mut rtx = RetransmissionQueue::new(events, Tsn(10), A_RWND, &options, false, false);

        const MAX_SIZE_IN_FRAGMENT: usize = round_down_to_4!(MTU - data_chunk::HEADER_SIZE);
        for tsn in 10..=14 {
            sq.add(
                now,
                Message::new(StreamId(1), PpId(53), vec![0; MAX_SIZE_IN_FRAGMENT].into()),
                &SendOptions::default(),
            );
            assert_eq!(
                get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
                [Tsn(tsn)]
            );
        }

        // Ack 12, and report an empty receiver window (the peer obviously has a tiny receive
        // window).
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: 0,
                gap_ack_blocks: vec![GapAckBlock::new(3, 3)],
                duplicate_tsns: vec![],
            },
        );

        // Force TSN 10 to be retransmitted.
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);

        assert_eq!(
            rtx.get_chunk_states_for_testing(),
            [
                (Tsn(9), ChunkState::Acked),
                (Tsn(10), ChunkState::ToBeRetransmitted),
                (Tsn(11), ChunkState::ToBeRetransmitted),
                (Tsn(12), ChunkState::Acked),
                (Tsn(13), ChunkState::ToBeRetransmitted),
                (Tsn(14), ChunkState::ToBeRetransmitted),
            ]
        );
        // Even if the receiver window is empty, it will allow TSN 10 to be sent.
        let c = rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        assert_eq!(get_tsns(&c), [Tsn(10)]);

        // But not more than that, as there now is outstanding data.
        assert!(rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).is_empty());

        // Don't ack any new data, and still have receiver window zero.
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: 0,
                gap_ack_blocks: vec![GapAckBlock::new(3, 3)],
                duplicate_tsns: vec![],
            },
        );

        // There is in-flight data, so new data should not be allowed to be send since the receiver
        // window is full.
        assert!(rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).is_empty());

        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(9),
                a_rwnd: 0,
                gap_ack_blocks: vec![GapAckBlock::new(3, 3)],
                duplicate_tsns: vec![],
            },
        );
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(10),
                a_rwnd: 0,
                gap_ack_blocks: vec![GapAckBlock::new(2, 2)],
                duplicate_tsns: vec![],
            },
        );

        // Then TSN 11 can be sent, as there is no in-flight data.
        let c = rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        assert_eq!(get_tsns(&c), [Tsn(11)]);

        assert!(rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).is_empty());

        // Ack and recover the receiver window
        rtx.handle_sack(
            now,
            &SackChunk {
                cumulative_tsn_ack: Tsn(12),
                a_rwnd: (5 * MTU) as u32,
                gap_ack_blocks: vec![],
                duplicate_tsns: vec![],
            },
        );

        // That will unblock sending remaining chunks.
        let c = rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        assert_eq!(get_tsns(&c), [Tsn(13)]);
        let c = rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        assert_eq!(get_tsns(&c), [Tsn(14)]);
        assert!(rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes)).is_empty());
    }

    #[test]
    fn can_always_send_one_more_packet() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);

        // Start with 0 RWND to force Zero Window Probe.
        let mut rtx = RetransmissionQueue::new(
            events,
            Tsn(10),
            0, // a_rwnd
            &Options::default(),
            false,
            false,
        );

        // Add a message
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![1, 2, 3].into()),
            &SendOptions::default(),
        );

        // Try to send. Should send one chunk as a probe.
        let chunks = rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));

        assert_eq!(get_tsns(&chunks), vec![Tsn(10)]);
    }

    #[test]
    fn adds_lifecycle_fully_sent_event() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 100].into()),
            &SendOptions { lifecycle_id: LifecycleId::new(1), ..SendOptions::default() },
        );

        // The message is small and will be produced in full.
        rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));

        expect_buffered_amount_low!(events.lock().unwrap().next_event());

        let event = events.lock().unwrap().next_event();
        assert_eq!(expect_on_lifecycle_message_fully_sent!(event), LifecycleId::from(1));

        expect_no_event!(events.lock().unwrap().next_event());
    }

    #[test]
    fn adds_lifecycle_delivered_event() {
        let now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(false, false, Arc::clone(&events));

        // Add a message, produce it in full and drain any event.
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 100].into()),
            &SendOptions { lifecycle_id: LifecycleId::new(1), ..SendOptions::default() },
        );
        rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        while events.lock().unwrap().next_event().is_some() {}

        // Ack the message.
        handle_sack(&mut rtx, now, Tsn(10));

        assert_eq!(
            expect_on_lifecycle_message_delivered!(events.lock().unwrap().next_event()),
            LifecycleId::from(1)
        );

        assert_eq!(
            expect_on_lifecycle_end!(events.lock().unwrap().next_event()),
            LifecycleId::from(1)
        );

        expect_no_event!(events.lock().unwrap().next_event());
    }

    #[test]
    fn adds_lifecycle_expired_event() {
        let mut now = START_TIME;
        let events = Arc::new(Mutex::new(Events::new()));
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, &Options::default(), events_clone);
        let mut rtx = create_queue(true, false, Arc::clone(&events));

        // Add a message (with expiration), produce it in full and drain any event.
        sq.add(
            now,
            Message::new(StreamId(1), PpId(53), vec![0; 100].into()),
            &SendOptions {
                lifecycle_id: LifecycleId::new(1),
                max_retransmissions: Some(0),
                ..SendOptions::default()
            },
        );
        rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes));
        while events.lock().unwrap().next_event().is_some() {}

        // Expire the chunk by retransmission timeout.
        now = rtx.next_timeout().unwrap();
        rtx.handle_timeout(now);
        assert!(rtx.should_send_forward_tsn(now));

        let Chunk::ForwardTsn(fwd) = rtx.create_forward_tsn() else {
            panic!("Expected Forward TSN");
        };

        // Ack the Forward TSN, which will result in the chunk being abandoned.
        handle_sack(&mut rtx, now, fwd.new_cumulative_tsn);

        assert_eq!(
            expect_on_lifecycle_message_maybe_sent!(events.lock().unwrap().next_event()),
            LifecycleId::from(1)
        );

        assert_eq!(
            expect_on_lifecycle_end!(events.lock().unwrap().next_event()),
            LifecycleId::from(1)
        );

        expect_no_event!(events.lock().unwrap().next_event());
    }

    // fileOS fork: tests of the congestion seam, RACK-TLP and pacing.

    use crate::api::Congestion;
    use crate::api::LossDetection;
    use crate::api::Pacing;

    fn ms(ms: u64) -> SocketTime {
        SocketTime::zero() + Duration::from_millis(ms)
    }

    fn rack_options() -> Options {
        Options {
            congestion: Congestion { loss_detection: LossDetection::Rack, ..Congestion::default() },
            ..Options::default()
        }
    }

    /// A queue and a send queue with `messages` small messages in it.
    fn queue_with(options: &Options, messages: usize) -> (RetransmissionQueue, SendQueue) {
        let events = make_events();
        let events_clone = Arc::clone(&events) as Arc<Mutex<dyn EventSink>>;
        let mut sq = SendQueue::new(MTU, options, events_clone);
        for _ in 0..messages {
            add_message(&mut sq, START_TIME);
        }
        (create_queue_with_options(options, false, false, events), sq)
    }

    fn sack(cumulative_tsn_ack: u32, gaps: &[(u16, u16)], duplicates: &[u32]) -> SackChunk {
        SackChunk {
            cumulative_tsn_ack: Tsn(cumulative_tsn_ack),
            a_rwnd: A_RWND,
            gap_ack_blocks: gaps.iter().map(|(s, e)| GapAckBlock::new(*s, *e)).collect(),
            duplicate_tsns: duplicates.iter().map(|t| Tsn(*t)).collect(),
        }
    }

    fn state_of(rtx: &RetransmissionQueue, tsn: u32) -> ChunkState {
        rtx.get_chunk_states_for_testing().into_iter().find(|(t, _)| *t == Tsn(tsn)).unwrap().1
    }

    fn in_fast_recovery(rtx: &RetransmissionQueue) -> bool {
        rtx.get_handover_readiness().contains(HandoverReadiness::RETRANSMISSION_QUEUE_FAST_RECOVERY)
    }

    /// The upstream suite runs with the default options, and they are upstream's congestion
    /// control: Reno, the 3-dupack rule and no pacing. `the_reno_policy_gives_the_same_trace_as_
    /// before` (in `congestion.rs`) shows that this is the code of before the seam.
    #[test]
    fn upstream_tests_pass_with_the_reno_policy() {
        let options = Options::default();
        assert!(options.congestion.policy.is_none());
        assert_eq!(options.congestion.loss_detection, LossDetection::ThreeDupacks);
        assert_eq!(options.congestion.pacing, None);
        let (rtx, _) = queue_with(&options, 0);
        assert!(rtx.rack.is_none() && rtx.pacer.is_none());
        assert_eq!(
            rtx.cc.state(),
            CongestionState {
                cwnd: options.cwnd_mtus_initial * options.mtu,
                ssthresh: A_RWND as usize,
                partial_bytes_acked: 0
            }
        );
    }

    #[test]
    fn rack_finds_a_lost_chunk_without_three_dupacks() {
        for detection in [LossDetection::ThreeDupacks, LossDetection::Rack] {
            let options = Options {
                congestion: Congestion { loss_detection: detection, ..Congestion::default() },
                ..Options::default()
            };
            let (mut rtx, mut sq) = queue_with(&options, 4);
            let now = START_TIME;
            assert_eq!(
                get_tsns(&rtx.get_chunks_to_send(now, MTU, |bytes, _| sq.produce(now, bytes))),
                [Tsn(10), Tsn(11), Tsn(12), Tsn(13)]
            );
            // TSN 10 is lost. One SACK reports TSN 11.
            rtx.handle_sack(ms(30), &sack(9, &[(2, 2)], &[]));
            if detection == LossDetection::ThreeDupacks {
                // One miss indication: the 3-dupack rule waits for two more SACKs, and as no more
                // data is sent, for T3-rtx.
                assert_eq!(state_of(&rtx, 10), ChunkState::Nacked);
                assert_eq!(rtx.next_timeout(), Some(ms(500)));
                continue;
            }
            // RACK: TSN 10 was sent before TSN 11, which was delivered after 30 ms. It is lost when
            // a quarter of the RTT more has gone by with no SACK for it.
            assert_eq!(state_of(&rtx, 10), ChunkState::InFlight);
            let at = rtx.next_timeout().unwrap();
            assert_eq!(at, ms(30) + Duration::from_micros(7500));
            let cwnd = rtx.cwnd();
            assert!(rtx.handle_send_timers(at));
            assert_eq!(state_of(&rtx, 10), ChunkState::ToBeRetransmitted);
            assert!(rtx.cwnd() < cwnd);
            assert!(in_fast_recovery(&rtx));
            assert_eq!(
                get_tsns(&rtx.get_chunks_to_send(at, MTU, |bytes, _| sq.produce(at, bytes))),
                [Tsn(10)]
            );
        }
    }

    #[test]
    fn rack_does_not_take_reordering_for_loss() {
        let (mut rtx, mut sq) = queue_with(&rack_options(), 12);
        let now = START_TIME;
        let sent = get_tsns(&rtx.get_chunks_to_send(now, MTU * 4, |b, _| sq.produce(now, b)));
        assert_eq!(sent.len(), 12);
        let cwnd = rtx.cwnd();

        // TSN 10 comes 2 ms after TSN 11. The SACK for 11 comes first.
        rtx.handle_sack(ms(30), &sack(9, &[(2, 2)], &[]));
        rtx.handle_sack(ms(32), &sack(11, &[], &[]));
        // That was reordering: no loss, and RACK has seen it.
        assert!(rtx.rack.as_ref().unwrap().timer.is_none());
        assert_eq!(rtx.rtx_packets_count(), 0);
        assert_eq!(rtx.cwnd(), cwnd);

        // Now four chunks come before TSN 12, which is 2 ms late. Before reordering was seen,
        // three chunks acked above a hole was a loss at once (RFC 8985 keeps the 3-dupack rule
        // then). Now the reordering window (a quarter of the RTT) holds.
        rtx.handle_sack(ms(33), &sack(11, &[(2, 5)], &[]));
        assert_eq!(state_of(&rtx, 12), ChunkState::InFlight);
        assert!(rtx.next_timeout().unwrap() > ms(35));
        rtx.handle_sack(ms(35), &sack(16, &[], &[]));
        assert_eq!(rtx.rtx_packets_count(), 0);
        assert!(!in_fast_recovery(&rtx));
        assert!(rtx.cwnd() >= cwnd);
    }

    #[test]
    fn no_rtt_sample_from_a_retransmitted_chunk() {
        let (mut rtx, mut sq) = queue_with(&rack_options(), 2);
        let mut now = START_TIME;
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b))),
            [Tsn(10), Tsn(11)]
        );
        // Both are lost. T3-rtx sends them again.
        now = rtx.next_timeout().unwrap();
        assert!(rtx.handle_timeout(now));
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b))),
            [Tsn(10), Tsn(11)]
        );
        // The SACK may be for the first send or for the second: no sample (Karn's rule).
        let result = rtx.handle_sack(now + Duration::from_millis(30), &sack(11, &[], &[]));
        assert_eq!(result, HandleSackResult::Valid { rtt: None, reset_error_counter: true });
        assert_eq!(rtx.rtt.min, None);
        assert_eq!(rtx.rtt.srtt, None);

        // A chunk sent once gives a sample.
        add_message(&mut sq, now);
        now = now + Duration::from_millis(40);
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b))),
            [Tsn(12)]
        );
        rtx.handle_sack(now + Duration::from_millis(30), &sack(12, &[], &[]));
        assert_eq!(rtx.rtt.min, Some(Duration::from_millis(30)));
    }

    #[test]
    fn a_spurious_loss_is_undone() {
        let (mut rtx, mut sq) = queue_with(&rack_options(), 4);
        let now = START_TIME;
        assert_eq!(
            get_tsns(&rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b))),
            [Tsn(10), Tsn(11), Tsn(12), Tsn(13)]
        );
        let cwnd = rtx.cwnd();
        let reo_wnd_before = rtx.rack.as_ref().unwrap().reo_wnd(false, 0, &rtx.rtt);

        // TSN 10 is late. Three chunks after it are acked, and RACK (with no reordering seen
        // yet) takes it as lost at once: a fast retransmission, and cwnd is cut.
        rtx.handle_sack(ms(30), &sack(9, &[(2, 4)], &[]));
        assert!(rtx.has_data_to_be_fast_retransmitted());
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(ms(30), MTU)), [Tsn(10)]);
        assert!(rtx.cwnd() < cwnd);
        assert!(in_fast_recovery(&rtx));

        // The first TSN 10 comes, then the second: the peer reports it as a duplicate.
        rtx.handle_sack(ms(32), &sack(13, &[], &[]));
        assert!(rtx.cwnd() < cwnd);
        rtx.handle_sack(ms(60), &sack(13, &[], &[10]));
        assert!(rtx.cwnd() >= cwnd, "cwnd {} not put back to {}", rtx.cwnd(), cwnd);
        assert!(!in_fast_recovery(&rtx));
        // RACK now knows that the line reorders, and waits longer.
        let rack = rtx.rack.as_ref().unwrap();
        assert!(rack.reo_wnd(true, 3, &rtx.rtt) > reo_wnd_before);
    }

    #[test]
    fn a_real_loss_is_not_undone() {
        let (mut rtx, mut sq) = queue_with(&rack_options(), 4);
        let now = START_TIME;
        rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b));
        let cwnd = rtx.cwnd();
        rtx.handle_sack(ms(30), &sack(9, &[(2, 4)], &[]));
        assert_eq!(get_tsns(&rtx.get_chunks_for_fast_retransmit(ms(30), MTU)), [Tsn(10)]);
        // Only the retransmission comes: no duplicate.
        rtx.handle_sack(ms(60), &sack(13, &[], &[]));
        assert!(rtx.cwnd() < cwnd);
    }

    #[test]
    fn a_tail_loss_probe_ends_a_tail_loss_before_t3() {
        let (mut rtx, mut sq) = queue_with(&rack_options(), 10);
        let now = START_TIME;
        let sent = get_tsns(&rtx.get_chunks_to_send(now, MTU * 4, |b, _| sq.produce(now, b)));
        assert_eq!(sent.len(), 10);
        // TSN 10 to 14 come; 15 to 19 (the tail) are lost. Nothing is sent after them, so no
        // SACK will report them missing.
        rtx.handle_sack(ms(30), &sack(14, &[], &[]));
        let t3 = rtx.t3_rtx.next_expiry().unwrap();
        assert_eq!(t3, ms(530));

        // The probe timeout is two RTTs: TSN 19 is sent again then, not at T3-rtx.
        let pto = rtx.next_timeout().unwrap();
        assert_eq!(pto, ms(90));
        assert!(rtx.handle_send_timers(pto));
        assert!(!rtx.handle_timeout(pto));
        let probe = get_tsns(&rtx.get_chunks_to_send(pto, MTU, |b, _| sq.produce(pto, b)));
        assert_eq!(probe, [Tsn(19)]);

        // The SACK for the probe shows a hole of 15 to 18. They were sent with TSN 19, a copy
        // of which was delivered. As the SACK may be for its first send (at 0 ms, an RTT of 120
        // ms), RACK gives them that RTT and a quarter of the smallest RTT: they are lost at
        // 127.5 ms.
        rtx.handle_sack(ms(120), &sack(14, &[(5, 5)], &[]));
        assert_eq!(state_of(&rtx, 15), ChunkState::InFlight);
        let at = rtx.next_timeout().unwrap();
        assert_eq!(at, ms(120) + Duration::from_micros(7500));
        assert!(rtx.handle_send_timers(at));
        for tsn in 15..=18 {
            assert_eq!(state_of(&rtx, tsn), ChunkState::ToBeRetransmitted, "tsn {tsn}");
        }
        assert!(at < t3);
        // Found by the RACK timer, not by a SACK: a normal retransmission.
        assert!(!rtx.has_data_to_be_fast_retransmitted());
        let mut resent = vec![];
        resent.extend(get_tsns(&rtx.get_chunks_to_send(at, MTU * 4, |b, _| sq.produce(at, b))));
        assert_eq!(resent, [Tsn(15), Tsn(16), Tsn(17), Tsn(18)]);
        rtx.handle_sack(ms(150), &sack(19, &[], &[]));
        assert!(rtx.next_timeout().is_none());
    }

    #[test]
    fn a_tail_loss_found_by_rack_after_a_probe_is_cut_once() {
        // The tail loss of `a_tail_loss_probe_ends_a_tail_loss_before_t3`: the probe sends TSN 19
        // again, and RACK finds 15 to 18 lost. That is one loss episode, so one cut of cwnd.
        let (mut rtx, mut sq) = queue_with(&rack_options(), 10);
        let now = START_TIME;
        rtx.get_chunks_to_send(now, MTU * 4, |b, _| sq.produce(now, b));
        rtx.handle_sack(ms(30), &sack(14, &[], &[]));
        let pto = rtx.next_timeout().unwrap();
        assert!(rtx.handle_send_timers(pto));
        let probe = get_tsns(&rtx.get_chunks_to_send(pto, MTU, |b, _| sq.produce(pto, b)));
        assert_eq!(probe, [Tsn(19)]);

        let before = rtx.cc.state();
        rtx.handle_sack(ms(120), &sack(14, &[(5, 5)], &[]));
        let at = rtx.next_timeout().unwrap();
        assert!(rtx.handle_send_timers(at));
        let cut = rtx.cc.state();
        assert_eq!(cut.ssthresh, before.cwnd / 2);
        assert_eq!(cut.cwnd, before.cwnd / 2);
        assert!(in_fast_recovery(&rtx));
        let resent = get_tsns(&rtx.get_chunks_to_send(at, MTU * 4, |b, _| sq.produce(at, b)));
        assert_eq!(resent, [Tsn(15), Tsn(16), Tsn(17), Tsn(18)]);

        // This SACK ends the Fast Recovery and the probe episode. The probe sent TSN 19 again
        // and the peer did not report it twice, but the loss had its cut already.
        rtx.handle_sack(ms(150), &sack(19, &[], &[]));
        let after = rtx.cc.state();
        assert_eq!(after.ssthresh, cut.ssthresh);
        assert!(after.cwnd >= cut.cwnd, "cwnd {} cut again from {}", after.cwnd, cut.cwnd);
        assert!(rtx.tlp.episode.is_none());

        // The undo of the RACK cut (if it was spurious) still knows the cwnd of before it.
        rtx.cc.on_spurious();
        assert_eq!(rtx.cc.state().cwnd, before.cwnd);
    }

    #[test]
    fn a_repair_by_a_probe_is_one_recovery() {
        // TSN 19, the last one, is lost. The probe sends it again and repairs the loss.
        let (mut rtx, mut sq) = queue_with(&rack_options(), 10);
        let now = START_TIME;
        rtx.get_chunks_to_send(now, MTU * 4, |b, _| sq.produce(now, b));
        rtx.handle_sack(ms(30), &sack(18, &[], &[]));
        // One chunk in flight: the PTO waits for the delayed ack of the peer too.
        let pto = rtx.next_timeout().unwrap();
        assert_eq!(pto, ms(30 + 60 + 200));
        assert!(rtx.handle_send_timers(pto));
        let probe = get_tsns(&rtx.get_chunks_to_send(pto, MTU, |b, _| sq.produce(pto, b)));
        assert_eq!(probe, [Tsn(19)]);
        // New data goes out after the probe.
        for _ in 0..4 {
            add_message(&mut sq, pto);
        }
        let new = get_tsns(&rtx.get_chunks_to_send(pto, MTU * 4, |b, _| sq.produce(pto, b)));
        assert_eq!(new, [Tsn(20), Tsn(21), Tsn(22), Tsn(23)]);

        // The SACK for the probe, with no duplicate: one cut, and a recovery for all that is in
        // flight now.
        let before = rtx.cc.state();
        rtx.handle_sack(pto + Duration::from_millis(30), &sack(19, &[], &[]));
        let cut = rtx.cc.state();
        assert_eq!(cut.ssthresh, before.cwnd / 2);
        assert_eq!(cut.cwnd, before.cwnd / 2);
        assert!(in_fast_recovery(&rtx));

        // TSN 20 was lost too. RACK finds it, in the same recovery: no second cut.
        let mut now = pto + Duration::from_millis(32);
        rtx.handle_sack(now, &sack(19, &[(2, 4)], &[]));
        while state_of(&rtx, 20) != ChunkState::ToBeRetransmitted {
            now = rtx.next_timeout().unwrap();
            assert!(rtx.handle_send_timers(now));
        }
        assert!(now < pto + Duration::from_millis(60));
        assert_eq!(rtx.cc.state().ssthresh, cut.ssthresh);
        assert_eq!(rtx.cc.state().cwnd, cut.cwnd);

        // A loss after this recovery is a new one, with its own cut.
        rtx.get_chunks_to_send(now, MTU * 4, |b, _| sq.produce(now, b));
        rtx.handle_sack(now + Duration::from_millis(30), &sack(23, &[], &[]));
        assert!(!in_fast_recovery(&rtx));
    }

    #[test]
    fn pacing_spreads_a_window_over_the_rtt() {
        let options = Options {
            congestion: Congestion {
                pacing: Some(Pacing { slow_start_gain: 1.0, gain: 1.0, burst_mtus: 2 }),
                ..Congestion::default()
            },
            ..Options::default()
        };
        let (mut rtx, mut sq) = queue_with(&options, 1);
        let mut now = START_TIME;
        rtx.get_chunks_to_send(now, MTU, |b, _| sq.produce(now, b));
        // The first RTT sample: 100 ms.
        now = ms(100);
        rtx.handle_sack(now, &sack(10, &[], &[]));
        assert_eq!(rtx.rtt.srtt, Some(Duration::from_millis(100)));

        // A window of large messages: the rate is cwnd per 100 ms.
        let cwnd = rtx.cwnd();
        for _ in 0..20 {
            sq.add(
                now,
                Message::new(StreamId(1), PpId(53), vec![0; 1100].into()),
                &SendOptions::default(),
            );
        }
        let mut times = vec![];
        // One message in each packet.
        let packet = data_chunk::HEADER_SIZE + 1100;
        while rtx.unacked_packet_bytes() + packet <= cwnd {
            let sent = rtx.get_chunks_to_send(now, packet, |b, _| sq.produce(now, b));
            if sent.is_empty() {
                let next = rtx.next_timeout().unwrap();
                assert!(next > now);
                now = next;
                assert!(rtx.handle_send_timers(now));
            } else {
                times.push((now - ms(100)).as_millis());
            }
        }
        // Two at once (the burst), then one each 9.4 ms (1116 bytes at 119.1 kB/s): the window
        // goes out over most of the round trip, not at once.
        assert_eq!(times.len(), 10);
        assert_eq!(&times[..2], [0, 0]);
        assert!((70..=100).contains(times.last().unwrap()), "{times:?}");
        for pair in times[1..].windows(2) {
            assert!((8..=10).contains(&(pair[1] - pair[0])), "{times:?}");
        }
    }
}
