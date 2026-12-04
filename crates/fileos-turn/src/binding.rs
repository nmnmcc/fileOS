// SPDX-License-Identifier: AGPL-3.0-only

//! The STUN binding server: a Binding request gets the address it came
//! from, in XOR-MAPPED-ADDRESS. A source gets only so many answers a
//! second, so the server is a poor amplifier.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use crate::codec::{Attr, Class, Message, Writer, method};
use crate::quota::Bucket;

/// Answers a Binding request with no limit. `None` for anything that is
/// not a good Binding request.
pub fn answer(from: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
    let m = Message::parse(bytes).ok()?;
    answer_message(from, &m)
}

pub(crate) fn answer_message(from: SocketAddr, m: &Message<'_>) -> Option<Vec<u8>> {
    if m.method != method::BINDING || m.class != Class::Request {
        return None;
    }
    let unknown = m.unknown_required();
    if !unknown.is_empty() {
        let mut w = Writer::new(method::BINDING, Class::Error, m.transaction);
        w.add(&Attr::ErrorCode {
            code: 420,
            reason: "Unknown Attribute",
        })
        .add(&Attr::UnknownAttributes(unknown));
        return Some(w.finish(None, true));
    }
    let mut w = Writer::new(method::BINDING, Class::Success, m.transaction);
    w.add(&Attr::XorMappedAddress(from));
    Some(w.finish(None, true))
}

/// The rate of answers for one source, a second.
pub const DEFAULT_RATE: u64 = 10;
/// How many answers one source can get at once.
pub const DEFAULT_BURST: u64 = 20;
/// How many sources the limiter keeps at a time.
pub const DEFAULT_SOURCES: usize = 16_384;

/// The source of a request for the limit: the IPv4 address, or the /64 of
/// an IPv6 address (one host often has a whole /64).
fn source(ip: IpAddr) -> IpAddr {
    match crate::policy::canonical(ip) {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// A binding server with a token bucket for each source.
#[derive(Debug)]
pub struct BindingServer {
    buckets: BTreeMap<IpAddr, Bucket>,
    rate: u64,
    burst: u64,
    max_sources: usize,
}

impl Default for BindingServer {
    fn default() -> BindingServer {
        BindingServer::new(DEFAULT_RATE, DEFAULT_BURST, DEFAULT_SOURCES)
    }
}

impl BindingServer {
    /// A server with `rate` answers a second for a source, a burst of
    /// `burst`, and at most `max_sources` sources kept.
    pub fn new(rate: u64, burst: u64, max_sources: usize) -> BindingServer {
        BindingServer {
            buckets: BTreeMap::new(),
            rate,
            burst,
            max_sources: max_sources.max(1),
        }
    }

    /// Answers a Binding request, if the source is under its limit.
    pub fn answer(&mut self, now_ms: u64, from: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        let m = Message::parse(bytes).ok()?;
        self.answer_message(now_ms, from, &m)
    }

    pub(crate) fn answer_message(
        &mut self,
        now_ms: u64,
        from: SocketAddr,
        m: &Message<'_>,
    ) -> Option<Vec<u8>> {
        if m.method != method::BINDING || m.class != Class::Request {
            return None;
        }
        if !self.allow(now_ms, from.ip()) {
            return None;
        }
        answer_message(from, m)
    }

    /// Takes one answer from the bucket of this source, and says if it
    /// may be sent.
    pub(crate) fn allow(&mut self, now_ms: u64, ip: IpAddr) -> bool {
        let key = source(ip);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_sources {
            self.sweep(now_ms);
            if self.buckets.len() >= self.max_sources {
                // Full of busy sources: say nothing to new ones.
                return false;
            }
        }
        let (rate, burst) = (self.rate, self.burst);
        self.buckets
            .entry(key)
            .or_insert_with(|| Bucket::new(rate, burst, now_ms))
            .take(now_ms, 1)
    }

    /// Forgets sources whose bucket is full again.
    pub fn sweep(&mut self, now_ms: u64) {
        self.buckets.retain(|_, b| !b.is_full(now_ms));
    }
}
