// SPDX-License-Identifier: AGPL-3.0-only

//! Two str0m nodes, each behind its own NAT, with loss and delay, in
//! simulated time (no sockets, no real clock). The same `NodePeer` and `Nat`
//! as on real sockets. Run with `--nocapture` to see the table.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rtc_nat::nat::{Impair, Nat, NatKind};
use rtc_nat::peer::{NodePeer, Out};
use rtc_nat::{cert, seed_for};
use str0m::Candidate;

const NOW_UNIX: u64 = 1_800_000_000;

struct Side {
    peer: NodePeer,
    inside: SocketAddr,
    nat: Option<Nat>,
    public_ip: [u8; 4],
    next_port: u16,
    impair: Impair,
    open: Option<Duration>,
    connected: Option<Duration>,
}

impl Side {
    fn new(
        name: &str,
        i: u8,
        kind: Option<NatKind>,
        loss: f64,
        delay: Duration,
        jitter: Duration,
        now: Instant,
        seed: u64,
    ) -> Side {
        let s = seed_for(name);
        let (inside, public_ip) = match kind {
            Some(_) => (
                format!("192.0.2.{i}:5000").parse().unwrap(),
                [203, 0, 113, i],
            ),
            None => (
                format!("203.0.113.{i}:5000").parse().unwrap(),
                [203, 0, 113, i],
            ),
        };
        Side {
            peer: NodePeer::new(cert::dtls_cert(&s), now),
            inside,
            nat: kind.map(Nat::new),
            public_ip,
            next_port: 40000,
            impair: Impair::new(loss, delay, jitter, seed),
            open: None,
            connected: None,
        }
    }

    /// Outbound through the NAT: the public source address.
    fn out(&mut self, to: SocketAddr) -> SocketAddr {
        match &mut self.nat {
            None => self.inside,
            Some(nat) => {
                let (id, new) = nat.outbound(self.inside, to);
                if new {
                    nat.set_public(id, SocketAddr::from((self.public_ip, self.next_port)));
                    self.next_port += 1;
                }
                nat.public(id)
            }
        }
    }

    /// Inbound to public address `to`: the inside address, or None.
    fn inn(&mut self, from: SocketAddr, to: SocketAddr) -> Option<SocketAddr> {
        match &mut self.nat {
            None => (to == self.inside).then_some(to),
            Some(nat) => {
                let id = nat.by_public(to)?;
                nat.inbound(id, from)
            }
        }
    }

    fn candidates(&mut self) {
        let stun: SocketAddr = "198.51.100.1:3478".parse().unwrap();
        let srflx = self.out(stun); // what a STUN server would tell us
        self.peer
            .add_local(Candidate::host(self.inside, "udp").unwrap());
        if srflx != self.inside {
            self.peer
                .add_local(Candidate::server_reflexive(srflx, self.inside, "udp").unwrap());
        }
    }
}

/// Simulated time until the data channel is open on both sides, or None.
fn connect(
    a: Option<NatKind>,
    b: Option<NatKind>,
    loss: f64,
    delay: Duration,
    jitter: Duration,
    seed: u64,
) -> Option<Duration> {
    connect2(a, b, loss, delay, jitter, seed).map(|(_, open)| open)
}

/// (ICE and DTLS up on both sides, data channel open on both sides).
fn connect2(
    a: Option<NatKind>,
    b: Option<NatKind>,
    loss: f64,
    delay: Duration,
    jitter: Duration,
    seed: u64,
) -> Option<(Duration, Duration)> {
    let t0 = Instant::now();
    let mut now = t0;
    let mut sides = [
        Side::new("a", 1, a, loss, delay, jitter, now, seed),
        Side::new(
            "b",
            2,
            b,
            loss,
            delay,
            jitter,
            now,
            seed.wrapping_mul(31) + 7,
        ),
    ];
    sides[0].candidates();
    sides[1].candidates();
    let ka = SigningKey::from_bytes(&seed_for("a"));
    let kb = SigningKey::from_bytes(&seed_for("b"));
    let (offer, pa, _) = sides[0].peer.offer(&ka, NOW_UNIX + 60);
    let (answer, pb) = sides[1]
        .peer
        .answer(
            now,
            &offer,
            &pa,
            &ka.verifying_key(),
            &kb,
            NOW_UNIX,
            NOW_UNIX + 60,
        )
        .unwrap();
    sides[0]
        .peer
        .accept_answer(now, &answer, &pb, &kb.verifying_key(), NOW_UNIX)
        .unwrap();

    // In flight: (arrival, seq) -> (to side, from public, to public, bytes).
    let mut wire: BinaryHeap<Reverse<(Instant, u64)>> = BinaryHeap::new();
    let mut packets = std::collections::HashMap::new();
    let mut seq = 0u64;
    while now - t0 < Duration::from_secs(30) {
        for i in 0..2 {
            while let Some(o) = sides[i].peer.poll() {
                match o {
                    Out::Transmit { to, bytes, .. } => {
                        let from = sides[i].out(to);
                        if let Some(at) = sides[i].impair.decide(now) {
                            seq += 1;
                            packets.insert(seq, (from, to, bytes));
                            wire.push(Reverse((at, seq)));
                        }
                    }
                    Out::Open(..) => sides[i].open = Some(now - t0),
                    Out::Connected => sides[i].connected = Some(now - t0),
                    _ => {}
                }
            }
        }
        if let (Some(x), Some(y)) = (sides[0].open, sides[1].open) {
            let c = sides[0]
                .connected
                .unwrap_or(x)
                .max(sides[1].connected.unwrap_or(y));
            return Some((c, x.max(y)));
        }
        let mut next = sides[0]
            .peer
            .next_timeout()
            .min(sides[1].peer.next_timeout());
        if let Some(Reverse((t, _))) = wire.peek() {
            next = next.min(*t);
        }
        now = next.max(now);
        while let Some(Reverse((t, s))) = wire.peek().copied() {
            if t > now {
                break;
            }
            wire.pop();
            let (from, to, bytes) = packets.remove(&s).unwrap();
            for side in sides.iter_mut() {
                if let Some(inside) = side.inn(from, to) {
                    side.peer.on_datagram(now, from, inside, &bytes);
                }
            }
        }
        for side in sides.iter_mut() {
            if now >= side.peer.next_timeout() {
                side.peer.on_timeout(now);
            }
        }
    }
    None
}

use NatKind::*;

#[test]
fn nodes_behind_home_nats_connect() {
    for (a, b) in [
        (None, None),
        (Some(Full), Some(Full)),
        (Some(Restricted), Some(Restricted)),
        (Some(Symmetric), None),
        (Some(Symmetric), Some(Full)),
    ] {
        let t = connect(a, b, 0.0, Duration::from_millis(20), Duration::ZERO, 1);
        assert!(t.is_some(), "{a:?} / {b:?}");
    }
}

#[test]
fn symmetric_against_restricted_needs_a_relay() {
    for (a, b) in [
        (Some(Symmetric), Some(Restricted)),
        (Some(Restricted), Some(Symmetric)),
        (Some(Symmetric), Some(Symmetric)),
    ] {
        assert_eq!(
            connect(a, b, 0.0, Duration::from_millis(20), Duration::ZERO, 1),
            None,
            "{a:?} / {b:?}"
        );
    }
}

#[test]
fn restricted_nats_connect_with_loss_and_delay() {
    let mut times = Vec::new();
    for seed in 1..=20 {
        let t = connect(
            Some(Restricted),
            Some(Restricted),
            0.2,
            Duration::from_millis(100),
            Duration::from_millis(30),
            seed,
        );
        times.push(t.expect("connects with 20 % loss each way"));
    }
    times.sort();
    println!(
        "restricted/restricted, 20% loss, 100 ms +0-30 ms each way: median {:?}, max {:?}",
        times[10], times[19]
    );
}

/// The whole table, for RESULTS.md: `cargo test --release --test sim matrix -- --nocapture --ignored`.
#[test]
#[ignore]
fn matrix() {
    let kinds = [None, Some(Full), Some(Restricted), Some(Symmetric)];
    let lines = [(0.0, 20, 0), (0.05, 50, 10), (0.2, 100, 30), (0.4, 100, 30)];
    println!(
        "| A | B | loss each way | delay each way | open (of 30) | ICE+DTLS median | open median | open p90 | open max |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for (i, a) in kinds.iter().enumerate() {
        for b in &kinds[i..] {
            for (loss, d, j) in lines {
                let both: Vec<(Duration, Duration)> = (1..=30)
                    .filter_map(|s| {
                        connect2(
                            *a,
                            *b,
                            loss,
                            Duration::from_millis(d),
                            Duration::from_millis(j),
                            s,
                        )
                    })
                    .collect();
                let mut c: Vec<Duration> = both.iter().map(|x| x.0).collect();
                let mut t: Vec<Duration> = both.iter().map(|x| x.1).collect();
                c.sort();
                t.sort();
                let f = |x: Option<&Duration>| {
                    x.map_or("-".to_string(), |d| format!("{} ms", d.as_millis()))
                };
                let name = |k: &Option<NatKind>| {
                    k.map_or("none".to_string(), |k| format!("{k:?}").to_lowercase())
                };
                println!(
                    "| {} | {} | {:.0} % | {d} ms + 0-{j} ms | {} | {} | {} | {} | {} |",
                    name(a),
                    name(b),
                    loss * 100.0,
                    t.len(),
                    f(c.get(c.len() / 2)),
                    f(t.get(t.len() / 2)),
                    f(t.get(t.len() * 9 / 10)),
                    f(t.last())
                );
            }
        }
    }
}
