// SPDX-License-Identifier: Apache-2.0

//! fileOS fork: pacing.
//!
//! Without pacing, a sender sends as much as cwnd allows when a SACK comes: a burst at the full
//! rate of the network card, which fills the queue of a bottleneck and makes it drop packets.
//! With pacing, packets go out at a rate (`gain * cwnd / srtt`, or the rate of the congestion
//! policy), so a window is spread over the round trip time.
//!
//! The pacer is a token bucket. It has a budget of bytes that grows at the rate, up to a burst
//! (`burst_mtus` MTUs, or one millisecond of the rate if that is more). A packet may go when the
//! budget has one MTU; it takes its size from the budget. When the budget has less, the pacer
//! gives the time it has one MTU again, and the socket reports that time in `poll_timeout`. That
//! time is always after now, so a caller never spins.

use crate::api::Pacing;
use crate::api::SocketTime;
use std::time::Duration;

/// At high rates, a millisecond of data may go at once.
const BURST_TIME: f64 = 0.001;

#[derive(Debug)]
pub(crate) struct Pacer {
    pub settings: Pacing,
    mtu: usize,
    /// Bytes that may go now. Below zero after a fast retransmission, which does not wait.
    budget: f64,
    /// When the budget was last brought up to date.
    last: Option<SocketTime>,
    /// When the budget has one MTU again, if the queue waits for it.
    pub timer: Option<SocketTime>,
}

impl Pacer {
    pub fn new(settings: Pacing, mtu: usize) -> Self {
        let budget = (settings.burst_mtus.max(1) * mtu) as f64;
        Self { settings, mtu, budget, last: None, timer: None }
    }

    /// The largest budget at `rate` bytes per second.
    fn burst(&self, rate: f64) -> f64 {
        ((self.settings.burst_mtus.max(1) * self.mtu) as f64).max(rate * BURST_TIME)
    }

    fn refill(&mut self, now: SocketTime, rate: f64) {
        if let Some(last) = self.last {
            let secs = (now - last).as_secs_f64();
            self.budget = (self.budget + secs * rate).min(self.burst(rate));
        }
        self.last = Some(now);
    }

    /// The rate for a window of `cwnd` bytes and a smoothed RTT `srtt`.
    pub fn rate(&self, cwnd: usize, srtt: Duration, slow_start: bool) -> f64 {
        let gain = if slow_start { self.settings.slow_start_gain } else { self.settings.gain };
        gain * cwnd as f64 / srtt.as_secs_f64().max(1e-6)
    }

    /// May a packet go now, at `rate` bytes per second? If not, the timer is set to the time
    /// it may.
    pub fn ready(&mut self, now: SocketTime, rate: f64) -> bool {
        self.refill(now, rate);
        let need = self.mtu as f64;
        if self.budget >= need {
            return true;
        }
        // Round up to the next microsecond, and never less than one: the time is in the
        // future, also after the caller rounds it to its own clock.
        let micros = ((need - self.budget) / rate.max(1.0) * 1e6).ceil().max(1.0);
        self.timer = Some(now + Duration::from_micros(micros as u64));
        false
    }

    /// `bytes` went out now.
    pub fn on_sent(&mut self, now: SocketTime, rate: Option<f64>, bytes: usize) {
        if let Some(rate) = rate {
            self.refill(now, rate);
        }
        // Never more than one burst behind, so a large fast retransmission does not stop
        // sending for long.
        let floor = -(self.burst(rate.unwrap_or(0.0)));
        self.budget = (self.budget - bytes as f64).max(floor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_goes_out_over_the_round_trip() {
        let mtu = 1200;
        let mut pacer = Pacer::new(Pacing { slow_start_gain: 1.0, gain: 1.0, burst_mtus: 2 }, mtu);
        // Ten packets in 100 ms: one each 10 ms after the first two.
        let rate = pacer.rate(10 * mtu, Duration::from_millis(100), false);
        let mut now = SocketTime::zero();
        let mut times = vec![];
        while times.len() < 10 {
            if pacer.ready(now, rate) {
                times.push((now - SocketTime::zero()).as_micros());
                pacer.on_sent(now, Some(rate), mtu);
            } else {
                let next = pacer.timer.take().unwrap();
                assert!(next > now);
                now = next;
            }
        }
        assert_eq!(times, [0, 0, 10_000, 20_000, 30_000, 40_000, 50_000, 60_000, 70_000, 80_000]);
    }
}
