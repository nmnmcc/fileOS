// SPDX-License-Identifier: AGPL-3.0-only

//! A UDP relay that adds delay and loss (macOS has no netem).
//!
//! Two sockets, A and B. What comes in on A goes out of B, and what comes in
//! on B goes out of A. Each way gets the same one-way delay and the same loss
//! chance, so `--delay-ms 50` gives a round trip of 100 ms.
//! With `--rate-mbit` a way also has a bottleneck with a tail-drop queue.

use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::util::{Args, emit, udp};

#[derive(Default)]
struct Stats {
    forwarded: AtomicU64,
    lost: AtomicU64,
    queue_drop: AtomicU64,
    send_err: AtomicU64,
}

struct Way {
    name: &'static str,
    input: UdpSocket,
    output: UdpSocket,
    /// Where to send. Fixed, or learned from the last packet on the other socket.
    to: Option<SocketAddr>,
    learned: Arc<Mutex<Option<SocketAddr>>>,
    /// The address learned on our input socket, for the other way.
    learn_into: Arc<Mutex<Option<SocketAddr>>>,
    delay: Duration,
    loss: f64,
    rate_bps: f64,
    queue: Duration,
    seed: u64,
}

pub fn main(a: &Args) {
    let sa = udp(a.addr("a"));
    let sb = udp(a.addr("b"));
    let to_a = a.get("to-a").map(|s| s.parse().unwrap());
    let to_b = a.get("to-b").map(|s| s.parse().unwrap());
    let delay = Duration::from_secs_f64(a.f64("delay-ms", 0.0) / 1000.0);
    let loss = a.f64("loss", 0.0) / 100.0;
    let rate_bps = a.f64("rate-mbit", 0.0) * 1e6;
    let queue = Duration::from_secs_f64(a.f64("queue-ms", 50.0) / 1000.0);
    let seed = a.f64("seed", 1.0) as u64;
    let learned_a = Arc::new(Mutex::new(None));
    let learned_b = Arc::new(Mutex::new(None));
    let stats = Arc::new(Stats::default());
    let ab = Way {
        name: "a->b",
        input: sa.try_clone().unwrap(),
        output: sb.try_clone().unwrap(),
        to: to_b,
        learned: learned_b.clone(),
        learn_into: learned_a.clone(),
        delay,
        loss,
        rate_bps,
        queue,
        seed: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
    };
    let ba = Way {
        name: "b->a",
        input: sb,
        output: sa,
        to: to_a,
        learned: learned_a,
        learn_into: learned_b,
        delay,
        loss,
        rate_bps,
        queue,
        seed: seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1,
    };
    for w in [ab, ba] {
        let st = stats.clone();
        thread::Builder::new()
            .name(w.name.into())
            .spawn(move || run(w, st))
            .unwrap();
    }
    emit("READY", json!({}));
    // Run until stdin closes, then print what happened.
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    emit(
        "RELAY",
        json!({
            "forwarded": stats.forwarded.load(Ordering::Relaxed),
            "lost": stats.lost.load(Ordering::Relaxed),
            "queue_drop": stats.queue_drop.load(Ordering::Relaxed),
            "send_err": stats.send_err.load(Ordering::Relaxed),
        }),
    );
}

fn run(w: Way, stats: Arc<Stats>) {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    let output = w.output;
    let to = w.to;
    let learned = w.learned;
    let st = stats.clone();
    // The sending half: wait until each packet is due, then send it.
    thread::spawn(move || {
        for (due, bytes) in rx {
            let now = Instant::now();
            if due > now {
                thread::sleep(due - now);
            }
            let dest = to.or(*learned.lock().unwrap());
            if let Some(d) = dest {
                if output.send_to(&bytes, d).is_err() {
                    st.send_err.fetch_add(1, Ordering::Relaxed);
                } else {
                    st.forwarded.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    let mut rng = w.seed;
    let mut next_free = Instant::now();
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, from)) = w.input.recv_from(&mut buf) else {
            continue;
        };
        let now = Instant::now();
        {
            let mut l = w.learn_into.lock().unwrap();
            if *l != Some(from) {
                *l = Some(from);
            }
        }
        // xorshift64: a fixed seed gives the same loss pattern every run.
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        if w.loss > 0.0 && (rng >> 11) as f64 / (1u64 << 53) as f64 <= w.loss {
            stats.lost.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let mut due = now + w.delay;
        if w.rate_bps > 0.0 {
            let start = next_free.max(now);
            if start - now > w.queue {
                stats.queue_drop.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            next_free = start + Duration::from_secs_f64((n as f64 + 28.0) * 8.0 / w.rate_bps);
            due = next_free + w.delay;
        }
        let _ = tx.send((due, buf[..n].to_vec()));
    }
}
