// SPDX-License-Identifier: Apache-2.0

//! fileOS fork: RACK-TLP (RFC 8985) on SCTP TSNs.
//!
//! RACK finds lost chunks by time, not by counting SACKs: when a chunk sent later than a chunk
//! that is still missing has been acked, and a reordering window has gone by, the missing chunk
//! is lost. Chunks that only came out of order are not taken as lost, and a lost retransmission
//! is found without waiting for T3-rtx.
//!
//! What is different from TCP:
//!
//! - Sequence numbers are TSNs, one for each DATA chunk; a SACK reports gap ack blocks, which are
//!   the SACK blocks of TCP.
//! - SCTP has no D-SACK. The peer reports each TSN it gets again in the duplicate TSNs of a SACK
//!   (RFC 9260 section 6.2), and that is used in the same way.
//! - The delayed ack timer of the peer is not known; `Options::delayed_ack_max_timeout` (200 ms by
//!   default, as in usrsctp and dcsctp) takes the place of `WCDelAckT`.

use crate::api::SocketTime;
use crate::types::SerialNumber;
use crate::types::Tsn;
use std::cmp::min;
use std::time::Duration;

/// RTT samples from chunks that were sent once (Karn's rule): the smallest one, and a smoothed
/// one (RFC 6298, with a gain of 1/8).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RttSamples {
    pub min: Option<Duration>,
    pub srtt: Option<Duration>,
}

impl RttSamples {
    pub fn add(&mut self, rtt: Duration) {
        self.min = Some(self.min.map_or(rtt, |m| m.min(rtt)));
        self.srtt = Some(self.srtt.map_or(rtt, |s| (s * 7 + rtt) / 8));
    }
}

/// The 3 of the 3-dupack rule (RFC 8985 calls it DupThresh).
const DUP_THRESH: usize = 3;

/// How many loss recoveries a grown reordering window is kept for (RFC 8985, section 6.2).
const REO_WND_PERSIST: u32 = 16;

/// The largest multiple of `min_rtt / 4` for the reordering window. The window is never larger
/// than the smoothed RTT anyway.
const MAX_REO_WND_MULT: u32 = 64;

/// What RACK says about a chunk that is in flight.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It was sent after the most recently sent chunk that was delivered. Nothing is known yet.
    Unknown,
    /// It is lost if it is not acked by this time.
    LostAt(SocketTime),
    /// It is lost.
    Lost,
}

/// The state of RACK for one association (RFC 8985, section 6.1).
#[derive(Debug)]
pub(crate) struct Rack {
    /// The sent time and TSN of the most recently sent chunk that was delivered.
    xmit: Option<(SocketTime, Tsn)>,
    /// The RTT of that chunk.
    rtt: Duration,
    /// The highest TSN acked so far (RACK.fack).
    fack: Option<Tsn>,
    /// A chunk that was sent once was acked after a higher one: the line reorders.
    reordering_seen: bool,
    reo_wnd_mult: u32,
    reo_wnd_persist: u32,
    /// When to look for lost chunks again, with no SACK.
    pub timer: Option<SocketTime>,
}

impl Rack {
    pub fn new() -> Self {
        Self {
            xmit: None,
            rtt: Duration::ZERO,
            fack: None,
            reordering_seen: false,
            reo_wnd_mult: 1,
            reo_wnd_persist: 0,
            timer: None,
        }
    }

    /// A SACK newly acked the chunk `tsn` (RFC 8985, steps 2 and 3). `retransmitted` is true
    /// when it was sent more than once. `time_sent` is when it was sent, and for a retransmitted
    /// chunk, when it was first sent.
    ///
    /// With a retransmitted chunk, the ack may be for any send. RFC 8985 uses TCP timestamps to
    /// know, or takes the ack as for the first send when it came sooner than `min_RTT`. SCTP has
    /// no timestamps, and the `min_RTT` test fails when the RTT goes up (the smallest RTT is then
    /// too small): the ack of a first send, a full RTT after it, is taken as the ack of a
    /// retransmission sent later, and every chunk sent in between seems lost. So for a
    /// retransmitted chunk, RACK takes only what is sure: a copy sent at the first send time or
    /// later was delivered, in `now - time_sent` or less. That time is the RTT, which is at least
    /// the real one, so no chunk is taken as lost too soon.
    pub fn on_acked(
        &mut self,
        now: SocketTime,
        tsn: Tsn,
        time_sent: SocketTime,
        retransmitted: bool,
    ) {
        if self.fack.is_none_or(|f| tsn.greater_than(f)) {
            self.fack = Some(tsn);
        } else if !retransmitted {
            self.reordering_seen = true;
        }
        let rtt = now - time_sent;
        let newer = match self.xmit {
            None => true,
            Some((ts, end)) => time_sent > ts || (time_sent == ts && tsn.greater_than(end)),
        };
        if newer {
            self.xmit = Some((time_sent, tsn));
            self.rtt = rtt;
        }
    }

    /// A loss was spurious: the line reorders more than the window allowed for.
    pub fn on_spurious(&mut self) {
        self.reordering_seen = true;
        self.reo_wnd_mult = min(self.reo_wnd_mult + 1, MAX_REO_WND_MULT);
        self.reo_wnd_persist = REO_WND_PERSIST;
    }

    /// Fast Recovery ended. After 16 recoveries with no spurious loss, the window is small again.
    pub fn on_recovery_end(&mut self) {
        if self.reo_wnd_persist > 0 {
            self.reo_wnd_persist -= 1;
            if self.reo_wnd_persist == 0 {
                self.reo_wnd_mult = 1;
            }
        }
    }

    /// The reordering window (RFC 8985, section 6.2, step 4). `sacked` is the number of chunks
    /// that the last SACK acked above the cumulative TSN ack.
    pub fn reo_wnd(&self, in_recovery: bool, sacked: usize, rtt: &RttSamples) -> Duration {
        if !self.reordering_seen && (in_recovery || sacked >= DUP_THRESH) {
            return Duration::ZERO;
        }
        let Some(min_rtt) = rtt.min else {
            return Duration::ZERO;
        };
        let window = min_rtt / 4 * self.reo_wnd_mult;
        rtt.srtt.map_or(window, |srtt| min(window, srtt))
    }

    /// What RACK says about a chunk in flight that was last sent at `time_sent` (RFC 8985,
    /// section 6.2, step 5).
    pub fn verdict(
        &self,
        now: SocketTime,
        tsn: Tsn,
        time_sent: SocketTime,
        reo_wnd: Duration,
    ) -> Verdict {
        let Some((xmit_ts, end)) = self.xmit else {
            return Verdict::Unknown;
        };
        if !(time_sent < xmit_ts || (time_sent == xmit_ts && tsn.less_than(end))) {
            return Verdict::Unknown;
        }
        let at = time_sent + self.rtt + reo_wnd;
        if at <= now { Verdict::Lost } else { Verdict::LostAt(at) }
    }

    /// The sent time of the most recently sent chunk that was delivered.
    pub fn xmit_ts(&self) -> Option<SocketTime> {
        self.xmit.map(|(ts, _)| ts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(ms: u64) -> SocketTime {
        SocketTime::zero() + Duration::from_millis(ms)
    }

    #[test]
    fn a_chunk_sent_before_an_acked_one_is_lost_after_the_window() {
        let mut rack = Rack::new();
        let mut rtt = RttSamples::default();
        rtt.add(Duration::from_millis(30));
        // TSN 2 (sent at 1 ms) is acked at 31 ms; TSN 1 (sent at 0 ms) is not.
        rack.on_acked(ms(31), Tsn(2), ms(1), false);
        let reo_wnd = rack.reo_wnd(false, 1, &rtt);
        assert_eq!(reo_wnd, Duration::from_micros(7500));
        assert_eq!(rack.verdict(ms(31), Tsn(1), ms(0), reo_wnd), Verdict::LostAt(ms(30) + reo_wnd));
        assert_eq!(rack.verdict(ms(38), Tsn(1), ms(0), reo_wnd), Verdict::Lost);
        // A chunk sent after TSN 2 is not known.
        assert_eq!(rack.verdict(ms(100), Tsn(3), ms(2), reo_wnd), Verdict::Unknown);
    }

    #[test]
    fn three_sacked_chunks_make_the_window_zero_until_reordering_is_seen() {
        let mut rack = Rack::new();
        let mut rtt = RttSamples::default();
        rtt.add(Duration::from_millis(40));
        assert_eq!(rack.reo_wnd(false, 3, &rtt), Duration::ZERO);
        assert_eq!(rack.reo_wnd(true, 1, &rtt), Duration::ZERO);
        // TSN 5 was acked; TSN 4, sent once, comes after it: reordering.
        rack.on_acked(ms(41), Tsn(5), ms(1), false);
        rack.on_acked(ms(43), Tsn(4), ms(0), false);
        assert_eq!(rack.reo_wnd(true, 3, &rtt), Duration::from_millis(10));
        rack.on_spurious();
        assert_eq!(rack.reo_wnd(true, 3, &rtt), Duration::from_millis(20));
        for _ in 0..REO_WND_PERSIST {
            rack.on_recovery_end();
        }
        assert_eq!(rack.reo_wnd(true, 3, &rtt), Duration::from_millis(10));
    }

    #[test]
    fn a_retransmitted_chunk_counts_from_its_first_send() {
        let mut rack = Rack::new();
        rack.on_acked(ms(31), Tsn(2), ms(1), false);
        // TSN 1 was first sent at 0 ms and sent again at 40 ms. The ack (the queue gives the time
        // of the first send) may be for either: RACK takes the first, which is older than TSN 2.
        rack.on_acked(ms(45), Tsn(1), ms(0), true);
        assert_eq!(rack.xmit_ts(), Some(ms(1)));
        assert!(!rack.reordering_seen);
        // TSN 3, first sent at 2 ms and sent again at 40 ms, is acked at 80 ms. A copy sent at
        // 2 ms or later came, in 78 ms or less. A chunk sent at 1 ms is lost at 79 ms (1 ms and
        // the longest RTT that copy can have had), not at 41 ms (with the RTT of the second send).
        rack.on_acked(ms(80), Tsn(3), ms(2), true);
        assert_eq!(rack.xmit_ts(), Some(ms(2)));
        assert_eq!(rack.verdict(ms(78), Tsn(0), ms(1), Duration::ZERO), Verdict::LostAt(ms(79)));
    }
}
