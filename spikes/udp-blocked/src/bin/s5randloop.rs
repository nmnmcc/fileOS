// SPDX-License-Identifier: AGPL-3.0-only

//! The plain random-input loop: the fallback when cargo-fuzz cannot run,
//! and a check that the fuzz bodies work. It runs each body on random
//! inputs with catch_unwind and writes every input that panicked to
//! `crashes/<target>-<n>.bin`.
//!
//! s5randloop <datagram|sdp_offer|channel_data> <seconds> [seed]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

fn main() {
    let mut a = std::env::args().skip(1);
    let target = a.next().expect("target");
    let secs: u64 = a.next().expect("seconds").parse().unwrap();
    let mut seed: u64 = a.next().map(|s| s.parse().unwrap()).unwrap_or(0x5eed);
    let mut rnd = move || {
        // xorshift64*
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    std::fs::create_dir_all("crashes").unwrap();
    let t0 = Instant::now();
    let (mut runs, mut panics, mut closed_by_raw, mut dead_after) = (0u64, 0u64, 0u64, 0u64);
    std::panic::set_hook(Box::new(|_| {}));
    while t0.elapsed() < Duration::from_secs(secs) {
        let n = (rnd() % 600) as usize;
        let mut input: Vec<u8> = (0..n).map(|_| rnd() as u8).collect();
        if target == "sdp_offer" {
            input = sdp_like(&mut rnd);
        }
        let r = catch_unwind(AssertUnwindSafe(|| match target.as_str() {
            "datagram" => {
                let o = s5::fuzzing::datagram(&input);
                (o.closed && o.only_raw, !o.closed && !o.works_after)
            }
            "sdp_offer" => {
                s5::fuzzing::sdp_offer(&input);
                (false, false)
            }
            "channel_data" => {
                s5::fuzzing::channel_data(&input);
                (false, false)
            }
            _ => panic!("unknown target"),
        }));
        runs += 1;
        match r {
            Ok((c, d)) => {
                closed_by_raw += c as u64;
                dead_after += d as u64;
                if c {
                    std::fs::write(
                        format!("crashes/{target}-closed-by-raw-{closed_by_raw}.bin"),
                        &input,
                    )
                    .unwrap();
                }
                if d {
                    std::fs::write(format!("crashes/{target}-dead-{dead_after}.bin"), &input)
                        .unwrap();
                }
            }
            Err(e) => {
                panics += 1;
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or(e.downcast_ref::<&str>().map(|s| s.to_string()));
                eprintln!("PANIC {panics}: {msg:?}");
                std::fs::write(format!("crashes/{target}-{panics}.bin"), &input).unwrap();
            }
        }
    }
    println!(
        "{target}: {runs} runs in {:.1} s ({:.0}/s), panics {panics}, lines closed by raw datagrams only {closed_by_raw}, lines open but dead {dead_after}",
        t0.elapsed().as_secs_f64(),
        runs as f64 / t0.elapsed().as_secs_f64()
    );
}

/// A real offer with random changes, so the parser gets past the first line.
fn sdp_like(rnd: &mut impl FnMut() -> u64) -> Vec<u8> {
    let base = include_str!("../../vectors/offer-chromium.sdp");
    let mut v = base.as_bytes().to_vec();
    for _ in 0..(rnd() % 8) {
        let i = (rnd() as usize) % v.len();
        match rnd() % 4 {
            0 => v[i] = rnd() as u8,
            1 => {
                v.remove(i);
            }
            2 => v.insert(i, b"0123456789 :=/-\r\n"[(rnd() % 17) as usize]),
            _ => {
                let j = (rnd() as usize) % v.len();
                let (lo, hi) = (i.min(j), i.max(j));
                let piece = v[lo..hi].to_vec();
                v.splice(lo..lo, piece);
            }
        }
    }
    v
}
