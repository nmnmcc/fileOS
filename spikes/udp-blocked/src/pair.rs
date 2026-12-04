// SPDX-License-Identifier: AGPL-3.0-only

//! Two peers on a perfect in-memory network, used by the fuzz targets.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use str0m::Candidate;
use str0m::channel::ChannelId;
use str0m::config::CryptoProvider;
use str0m::net::Protocol;

use crate::peer::{Out, Peer};

pub const A_ADDR: &str = "10.0.0.1:5000";
pub const B_ADDR: &str = "10.0.0.2:6000";

pub struct Pair {
    pub a: Peer,
    pub b: Peer,
    pub a_addr: SocketAddr,
    pub b_addr: SocketAddr,
    pub now: Instant,
    pub cid_a: ChannelId,
    pub cid_b: Option<ChannelId>,
    pub b_got: usize,
    pub closed: bool,
}

impl Pair {
    /// A offers, B answers, and they run until the channel is open on both
    /// ends (or 30 s of simulated time pass).
    pub fn connect(a_crypto: CryptoProvider, b_crypto: CryptoProvider) -> Option<Pair> {
        let t0 = Instant::now();
        let a_addr: SocketAddr = A_ADDR.parse().unwrap();
        let b_addr: SocketAddr = B_ADDR.parse().unwrap();
        let mut a = Peer::new(a_crypto, crate::cert::cached(1), t0);
        let mut b = Peer::new(b_crypto, crate::cert::cached(2), t0);
        a.add_local(Candidate::host(a_addr, "udp").unwrap());
        b.add_local(Candidate::host(b_addr, "udp").unwrap());
        let (offer, cid_a) = a.offer();
        let answer = b.answer(&offer).ok()?;
        a.accept_answer(&answer).ok()?;
        let mut p = Pair {
            a,
            b,
            a_addr,
            b_addr,
            now: t0,
            cid_a,
            cid_b: None,
            b_got: 0,
            closed: false,
        };
        let mut a_open = false;
        while !(a_open && p.cid_b.is_some()) {
            if p.now - t0 > Duration::from_secs(30) || p.closed {
                return None;
            }
            a_open |= p.exchange();
            p.tick(Duration::from_millis(1));
        }
        Some(p)
    }

    /// Moves packets both ways until none are left. Returns true if A saw
    /// its channel open.
    pub fn exchange(&mut self) -> bool {
        let mut a_open = false;
        for _ in 0..10_000 {
            let mut moved = false;
            while let Some(o) = self.a.poll() {
                match o {
                    Out::Transmit {
                        proto,
                        from,
                        to,
                        bytes,
                    } => {
                        self.b.receive(self.now, proto, from, to, &bytes);
                        moved = true;
                    }
                    Out::Open(..) => a_open = true,
                    Out::Closed => self.closed = true,
                    _ => {}
                }
            }
            while let Some(o) = self.b.poll() {
                match o {
                    Out::Transmit {
                        proto,
                        from,
                        to,
                        bytes,
                    } => {
                        self.a.receive(self.now, proto, from, to, &bytes);
                        moved = true;
                    }
                    Out::Open(id, _) => self.cid_b = Some(id),
                    Out::Data { data, .. } => self.b_got += data.len(),
                    Out::Closed => self.closed = true,
                    _ => {}
                }
            }
            if !moved {
                break;
            }
        }
        a_open
    }

    /// Moves time forward and runs both timers.
    pub fn tick(&mut self, d: Duration) {
        self.now += d;
        let now = self.now;
        if self.a.next_timeout() <= now {
            self.a.timeout(now);
        }
        if self.b.next_timeout() <= now {
            self.b.timeout(now);
        }
    }

    /// Gives B one datagram "from A", as it came off the wire.
    pub fn raw_to_b(&mut self, proto: Protocol, bytes: &[u8]) {
        let (from, to, now) = (self.a_addr, self.b_addr, self.now);
        self.b.receive(now, proto, from, to, bytes);
    }

    /// Takes A's packets out (they are not delivered).
    pub fn take_a_transmits(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Some(o) = self.a.poll() {
            if let Out::Transmit { bytes, .. } = o {
                v.push(bytes);
            }
        }
        v
    }
}
