// SPDX-License-Identifier: AGPL-3.0-only

//! Fuzz bodies. They live here so that cargo-fuzz targets, the plain random
//! loop (`s5randloop`) and repro runs all use the same code.

use std::time::Duration;

use str0m::net::Protocol;

use crate::pair::Pair;
use crate::provider::{Injector, provider, provider_with_injector};

/// Reads the fuzz input as a list of small operations.
struct Ops<'a>(&'a [u8]);

impl<'a> Ops<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    /// Up to `n` bytes; short inputs give what is left.
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b
    }
}

thread_local! {
    static TAP: &'static Injector = Box::leak(Box::default());
}

/// The datagram path of a CONNECTED peer (ICE, DTLS and SCTP up), which the
/// str0m fuzz targets do not reach. Operations:
/// 0: a raw datagram of any size up to 65535 bytes (also oversized ones,
///    as after IP reassembly), 1: SCTP bytes that A sends inside real DTLS,
/// 2: time goes forward, 3: A sends a channel message of any size,
/// 4: A's real packets cut, split, joined or changed before B gets them,
/// 5: the same raw datagram as ICE-TCP (RFC 4571 frame already removed).
///
/// Returns what happened, so the random loop can count lines that random
/// raw datagrams alone closed (litep2p saw this: one bad datagram tore down
/// a live connection).
pub fn datagram(data: &[u8]) -> Outcome {
    let tap = TAP.with(|t| *t);
    tap.0.lock().unwrap().clear();
    let Some(mut p) = Pair::connect(provider_with_injector(tap), provider()) else {
        panic!("the two peers did not connect: harness bug");
    };
    let mut ops = Ops(data);
    let mut steps = 0;
    let mut only_raw = true;
    while let Some(op) = ops.u8() {
        steps += 1;
        if steps > 64 || p.closed {
            break;
        }
        if std::env::var_os("S5_TRACE").is_some() {
            eprintln!(
                "step {steps}: op {} (left {} bytes, b_got {}, closed {})",
                op % 6,
                ops.0.len(),
                p.b_got,
                p.closed
            );
        }
        if !matches!(op % 6, 0 | 2 | 5) {
            only_raw = false;
        }
        match op % 6 {
            0 => {
                let n = ops.u16().unwrap_or(0) as usize;
                let mut b = ops.bytes(n).to_vec();
                // Make big datagrams from short inputs, so the fuzzer can
                // reach sizes over 2000 bytes (litep2p's case).
                if b.len() < n && !b.is_empty() {
                    b = b.iter().cycle().take(n).copied().collect();
                }
                p.raw_to_b(Protocol::Udp, &b);
            }
            1 => {
                let n = ops.u16().unwrap_or(0) as usize % 4096;
                tap.0.lock().unwrap().push_back(ops.bytes(n).to_vec());
                let now = p.now;
                p.a.timeout(now);
            }
            2 => {
                let ms = ops.u8().unwrap_or(0) as u64 * 50;
                p.tick(Duration::from_millis(ms));
            }
            3 => {
                let n = ops.u16().unwrap_or(0) as usize * 8;
                let cid = p.cid_a;
                p.a.send(cid, n % 2 == 0, &vec![0x5a; n]);
            }
            4 => {
                let cid = p.cid_a;
                let n = ops.u16().unwrap_or(1) as usize;
                p.a.send(cid, true, &vec![0xa5; n]);
                let tx = p.take_a_transmits();
                let how = ops.u8().unwrap_or(0);
                let at = ops.u16().unwrap_or(0) as usize;
                let mut out: Vec<Vec<u8>> = Vec::new();
                for t in tx {
                    let cut = at % (t.len() + 1);
                    match how % 5 {
                        0 => out.push(t[..cut].to_vec()),
                        1 => {
                            out.push(t[..cut].to_vec());
                            out.push(t[cut..].to_vec());
                        }
                        2 => {
                            let mut j = t.clone();
                            j.extend_from_slice(&t);
                            out.push(j);
                        }
                        3 => {
                            let mut f = t.clone();
                            if !f.is_empty() {
                                let i = cut.min(f.len() - 1);
                                f[i] ^= ops.u8().unwrap_or(1) | 1;
                            }
                            out.push(f);
                        }
                        _ => {
                            out.insert(0, t);
                        }
                    }
                }
                for d in out {
                    p.raw_to_b(Protocol::Udp, &d);
                }
            }
            _ => {
                let n = ops.u16().unwrap_or(0) as usize;
                let b = ops.bytes(n).to_vec();
                p.raw_to_b(Protocol::Tcp, &b);
            }
        }
        p.exchange();
    }
    // After the junk, normal data must still go through, unless the line
    // was closed (that is not a panic, but the random loop counts it).
    let before = p.b_got;
    let cid = p.cid_a;
    let sent = p.a.send(cid, true, b"still there?");
    for _ in 0..200 {
        p.exchange();
        if p.b_got > before || p.closed {
            break;
        }
        p.tick(Duration::from_millis(50));
    }
    let _ = sent;
    Outcome {
        closed: p.closed,
        only_raw,
        works_after: p.b_got > before,
        error: p.b.error.clone().or(p.a.error.clone()),
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub closed: bool,
    /// Only raw datagrams and time (ops 0, 2 and 5) were used.
    pub only_raw: bool,
    pub works_after: bool,
    pub error: Option<String>,
}

/// An offer SDP into a data-channel-only answerer set up like a fileOS node.
pub fn sdp_offer(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let now = std::time::Instant::now();
    let mut b = crate::peer::Peer::new(provider(), crate::cert::cached(2), now);
    b.add_local(str0m::Candidate::host(crate::pair::B_ADDR.parse().unwrap(), "udp").unwrap());
    if let Ok(answer) = b.answer(s) {
        // Our own answer must parse again.
        str0m::change::SdpAnswer::from_sdp_string(&answer).expect("our own answer parses");
    }
}

/// Bytes from a TCP socket of a TURN server or an ICE-TCP peer: RFC 4571
/// deframing, then RFC 7983 first-byte demux, then the STUN parser str0m's
/// TURN code would use (is::stun), then str0m's own Receive parser.
pub fn channel_data(data: &[u8]) {
    let mut d = crate::framing::Deframer::default();
    for chunk in data.chunks(97) {
        d.push(chunk);
        while let Some(p) = d.next_packet() {
            if p.is_empty() {
                continue;
            }
            match p[0] {
                0..=3 => {
                    let _ = str0m::ice::StunMessage::parse(&p);
                }
                20..=63 => {} // DTLS: goes to str0m below.
                64..=79 => {
                    // TURN ChannelData: 2-byte channel, 2-byte length.
                    if p.len() >= 4 {
                        let len = u16::from_be_bytes([p[2], p[3]]) as usize;
                        if let Some(inner) = p.get(4..4 + len) {
                            let _ = str0m::ice::StunMessage::parse(inner);
                        }
                    }
                }
                _ => {}
            }
            let a = crate::pair::A_ADDR.parse().unwrap();
            let b = crate::pair::B_ADDR.parse().unwrap();
            let _ = str0m::net::Receive::new(Protocol::Tcp, a, b, &p);
        }
    }
    assert!(d.waiting() <= 65537);
}
