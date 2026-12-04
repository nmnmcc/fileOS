// SPDX-License-Identifier: AGPL-3.0-only

//! Two str0m peers in one process, on a clock we move ourselves and a
//! network we make: fixed one-way delay, loss, and an optional bottleneck
//! rate. CPU time does not count here, so this shows what SCTP itself can
//! do on a path, apart from our IO loop and the machine. This is the
//! sans-IO shape fileos-sim will use.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::json;
use str0m::change::SdpAnswer;
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

use crate::dc::build_rtc;
use crate::util::{Args, emit, mb_per_s};

struct Link {
    delay: Duration,
    loss: f64,
    rate_bps: f64,
    queue: Duration,
    next_free: Instant,
    rng: u64,
    lost: u64,
    queue_drop: u64,
}

impl Link {
    /// When the datagram arrives, or None if it is lost.
    fn send(&mut self, now: Instant, len: usize) -> Option<Instant> {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        if self.loss > 0.0 && (self.rng >> 11) as f64 / (1u64 << 53) as f64 <= self.loss {
            self.lost += 1;
            return None;
        }
        if self.rate_bps <= 0.0 {
            return Some(now + self.delay);
        }
        let start = self.next_free.max(now);
        if start - now > self.queue {
            self.queue_drop += 1;
            return None;
        }
        self.next_free = start + Duration::from_secs_f64((len as f64 + 28.0) * 8.0 / self.rate_bps);
        Some(self.next_free + self.delay)
    }
}

pub fn main(a: &Args) {
    let total = a.size("total", 1 << 30);
    let max_secs = a.f64("max-secs", 60.0);
    let channels = a.size("channels", 1);
    let msg_len = a.size("msg", 64 << 10);
    let delay = Duration::from_secs_f64(a.f64("delay-ms", 0.0) / 1000.0);
    let mk = |seed| Link {
        delay,
        loss: a.f64("loss", 0.0) / 100.0,
        rate_bps: a.f64("rate-mbit", 0.0) * 1e6,
        queue: Duration::from_secs_f64(a.f64("queue-ms", 50.0) / 1000.0),
        next_free: Instant::now(),
        rng: seed,
        lost: 0,
        queue_drop: 0,
    };
    let mut links = [mk(0x9E37_79B9_7F4A_7C15), mk(0xD1B5_4A32_D192_ED03)];
    let addr: [SocketAddr; 2] = [
        "10.0.0.1:1000".parse().unwrap(),
        "10.0.0.2:2000".parse().unwrap(),
    ];
    // Peer 0 receives and makes the offer, peer 1 sends.
    let mut rtc: [Rtc; 2] = [build_rtc(a), build_rtc(a)];
    for (i, r) in rtc.iter_mut().enumerate() {
        r.add_local_candidate(Candidate::host(addr[i], "udp").unwrap());
    }
    let mut api = rtc[0].sdp_api();
    for i in 0..channels {
        api.add_channel_with_config(ChannelConfig {
            label: format!("c{i}"),
            ..Default::default()
        });
    }
    let (offer, pending) = api.apply().unwrap();
    let answer = rtc[1].sdp_api().accept_offer(offer).unwrap();
    let answer = SdpAnswer::from_sdp_string(&answer.to_sdp_string()).unwrap();
    rtc[0].sdp_api().accept_answer(pending, answer).unwrap();

    let t0 = Instant::now();
    let mut now = t0;
    // (arrival, seq, to, bytes); seq keeps the order of equal times.
    let mut net: BinaryHeap<Reverse<(Instant, u64, usize, Vec<u8>)>> = BinaryHeap::new();
    let mut seq = 0u64;
    let mut timeout = [now; 2];
    let mut chans: Vec<ChannelId> = Vec::new();
    let mut open = 0;
    let mut start: Option<Instant> = None;
    let (mut got, mut written, mut rr) = (0usize, 0usize, 0usize);
    let mut msg = vec![0x5au8; msg_len];
    let mut next_seq: HashMap<ChannelId, u64> = HashMap::new();
    let mut seq_errors = 0;
    let (mut packets, mut steps) = (0u64, 0u64);
    loop {
        steps += 1;
        for i in 0..2 {
            loop {
                let out = match rtc[i].poll_output() {
                    Ok(o) => o,
                    Err(e) => {
                        // Seen: a SACK under heavy loss that DTLS cannot fit in
                        // str0m's 2000-byte buffer. Report it and stop.
                        let who = if i == 0 { "receiver" } else { "sender" };
                        emit(
                            "SIM_ERROR",
                            json!({ "peer": who, "error": format!("{e:?}"),
                            "at_s": (now - t0).as_secs_f64(), "got": got, "lost": links[0].lost + links[1].lost,
                            "queue_drop": links[0].queue_drop + links[1].queue_drop }),
                        );
                        std::process::exit(3);
                    }
                };
                match out {
                    Output::Timeout(t) => {
                        timeout[i] = t;
                        break;
                    }
                    Output::Transmit(t) => {
                        packets += 1;
                        if let Some(at) = links[i].send(now, t.contents.len()) {
                            seq += 1;
                            net.push(Reverse((at, seq, 1 - i, t.contents.to_vec())));
                        }
                    }
                    Output::Event(e) => match e {
                        Event::ChannelOpen(id, _) if i == 1 => chans.push(id),
                        Event::ChannelOpen(..) => {
                            open += 1;
                            if open == channels {
                                start = Some(now);
                            }
                        }
                        Event::ChannelData(d) if i == 0 => {
                            got += d.data.len();
                            let s = u64::from_le_bytes(d.data[..8].try_into().unwrap());
                            let want = next_seq.entry(d.id).or_insert(0);
                            if s != *want {
                                seq_errors += 1;
                            }
                            *want = s + 1;
                        }
                        _ => {}
                    },
                }
            }
        }
        if let Some(s) = start {
            let secs = (now - s).as_secs_f64();
            if got >= total || secs >= max_secs {
                emit(
                    "SIM",
                    json!({
                        "params": {
                            "delay-ms": a.get("delay-ms"), "loss": a.get("loss"), "rate-mbit": a.get("rate-mbit"),
                            "buf": a.get("buf"), "max-msg": a.get("max-msg"), "msg": a.get("msg"),
                            "channels": channels, "crypto": crate::dc::crypto_name(),
                        },
                        "bytes": got, "secs": secs, "mb_s": mb_per_s(got, secs), "complete": got >= total,
                        "seq_errors": seq_errors, "packets": packets, "steps": steps,
                        "lost": links[0].lost + links[1].lost, "queue_drop": links[0].queue_drop + links[1].queue_drop,
                        "wall_s": t0.elapsed().as_secs_f64(),
                    }),
                );
                return;
            }
        }
        // The sender writes until the buffer is full.
        let mut wrote = false;
        while written < total && !chans.is_empty() {
            let id = chans[rr % chans.len()];
            let Some(mut ch) = rtc[1].channel(id) else {
                break;
            };
            let n = msg_len.min(total - written).max(8);
            let s = (rr / chans.len()) as u64;
            msg[..8].copy_from_slice(&s.to_le_bytes());
            if !ch.write(true, &msg[..n]).unwrap_or(false) {
                break;
            }
            written += n;
            rr += 1;
            wrote = true;
        }
        if wrote {
            continue;
        }
        // Move the clock to the next thing that happens.
        let next_pkt = net.peek().map(|Reverse((t, ..))| *t);
        let next = [Some(timeout[0]), Some(timeout[1]), next_pkt]
            .into_iter()
            .flatten()
            .min()
            .unwrap();
        now = now.max(next);
        if let Some(Reverse((t, _, _, _))) = net.peek() {
            if *t <= now {
                let Reverse((_, _, to, bytes)) = net.pop().unwrap();
                let r = Receive::new(Protocol::Udp, addr[1 - to], addr[to], &bytes).unwrap();
                rtc[to].handle_input(Input::Receive(now, r)).unwrap();
                continue;
            }
        }
        for i in 0..2 {
            if timeout[i] <= now {
                rtc[i].handle_input(Input::Timeout(now)).unwrap();
            }
        }
    }
}
