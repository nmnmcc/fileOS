// SPDX-License-Identifier: AGPL-3.0-only

//! A NAT and a bad line, sans-IO. Used on real sockets (`io.rs`) and in
//! simulated time (`tests/sim.rs`).
//!
//! The kinds follow RFC 4787:
//! - `Full`: one mapping per inside address; anyone may send to it.
//! - `Restricted`: one mapping per inside address; only addresses (IP and
//!   port) the inside has sent to may send back. Most home routers.
//! - `Symmetric`: a new mapping for every outside address; only that address
//!   may send back. Many phone networks (CGNAT) and firms.
//!
//! Mappings never time out here (real NATs drop them after 30 s to a few
//! minutes with no traffic).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatKind {
    Full,
    Restricted,
    Symmetric,
}

impl std::str::FromStr for NatKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "full" => Ok(NatKind::Full),
            "restricted" => Ok(NatKind::Restricted),
            "symmetric" => Ok(NatKind::Symmetric),
            _ => Err(format!("unknown NAT kind {s}")),
        }
    }
}

struct Mapping {
    inside: SocketAddr,
    /// Only for `Symmetric`.
    dest: Option<SocketAddr>,
    public: Option<SocketAddr>,
    sent_to: HashSet<SocketAddr>,
}

pub struct Nat {
    kind: NatKind,
    maps: Vec<Mapping>,
    pub refused: u64,
}

impl Nat {
    pub fn new(kind: NatKind) -> Self {
        Nat {
            kind,
            maps: Vec::new(),
            refused: 0,
        }
    }

    /// The mapping for a packet from `inside` to `to`. When it is new
    /// (`true`), the caller gives it a public address with `set_public`.
    pub fn outbound(&mut self, inside: SocketAddr, to: SocketAddr) -> (usize, bool) {
        let dest = (self.kind == NatKind::Symmetric).then_some(to);
        let found = self
            .maps
            .iter()
            .position(|m| m.inside == inside && m.dest == dest);
        let (id, new) = match found {
            Some(id) => (id, false),
            None => {
                self.maps.push(Mapping {
                    inside,
                    dest,
                    public: None,
                    sent_to: HashSet::new(),
                });
                (self.maps.len() - 1, true)
            }
        };
        self.maps[id].sent_to.insert(to);
        (id, new)
    }

    pub fn set_public(&mut self, id: usize, public: SocketAddr) {
        self.maps[id].public = Some(public);
    }

    pub fn public(&self, id: usize) -> SocketAddr {
        self.maps[id].public.expect("set_public was called")
    }

    pub fn by_public(&self, public: SocketAddr) -> Option<usize> {
        self.maps.iter().position(|m| m.public == Some(public))
    }

    /// Where a packet that came to mapping `id` from `from` goes inside, or
    /// None if the NAT drops it.
    pub fn inbound(&mut self, id: usize, from: SocketAddr) -> Option<SocketAddr> {
        let m = &self.maps[id];
        let ok = match self.kind {
            NatKind::Full => true,
            NatKind::Restricted | NatKind::Symmetric => m.sent_to.contains(&from),
        };
        if ok {
            Some(m.inside)
        } else {
            self.refused += 1;
            None
        }
    }
}

/// Loss, delay and jitter on one direction of a line. Jitter can reorder.
pub struct Impair {
    pub loss: f64,
    pub delay: Duration,
    pub jitter: Duration,
    rng: u64,
    pub dropped: u64,
    pub passed: u64,
}

impl Impair {
    pub fn new(loss: f64, delay: Duration, jitter: Duration, seed: u64) -> Self {
        Impair {
            loss,
            delay,
            jitter,
            rng: seed | 1,
            dropped: 0,
            passed: 0,
        }
    }

    pub fn none() -> Self {
        Impair::new(0.0, Duration::ZERO, Duration::ZERO, 1)
    }

    fn next(&mut self) -> f64 {
        // xorshift64*
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        (self.rng.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// None: the packet is lost. Some(t): it arrives at t.
    pub fn decide(&mut self, now: Instant) -> Option<Instant> {
        if self.loss > 0.0 && self.next() < self.loss {
            self.dropped += 1;
            return None;
        }
        self.passed += 1;
        let j = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            self.jitter.mul_f64(self.next())
        };
        Some(now + self.delay + j)
    }
}
