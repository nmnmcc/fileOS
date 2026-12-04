// SPDX-License-Identifier: AGPL-3.0-only

//! Two str0m peers in memory, on virtual time: ICE, DTLS, SCTP, a data
//! channel and 1 MiB through it. Run it once per back end alone, and once
//! with both:
//!
//! ```sh
//! cargo test --features fileos-rtc/ring
//! cargo test --features fileos-rtc/rust-crypto
//! cargo test --features fileos-rtc/rust-crypto,fileos-rtc/ring
//! ```
//!
//! The run with ring alone is the build that would ship with ring: there
//! dimpl is built without its `_crypto-common` feature. When the RustCrypto
//! back end is on too, dimpl has that feature, so it is a different dimpl.
//! With both on, the ring and RustCrypto providers are checked against each
//! other, in both roles and with DTLS 1.2 and 1.3.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "ring")]
use fileos_rtc::ring;
#[cfg(feature = "rust-crypto")]
use fileos_rtc::rust_crypto;
use fileos_rtc::str0m::change::SdpOffer;
use fileos_rtc::str0m::channel::ChannelId;
use fileos_rtc::str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use fileos_rtc::str0m::crypto::dtls::ProtocolVersion;
use fileos_rtc::str0m::net::{Protocol, Receive};
use fileos_rtc::str0m::{Candidate, Event, Input, Output, Rtc};

#[derive(Clone, Copy, Debug)]
enum Back {
    #[cfg(feature = "ring")]
    Ring,
    #[cfg(feature = "rust-crypto")]
    RustCrypto,
}

impl Back {
    fn provider(self) -> CryptoProvider {
        match self {
            #[cfg(feature = "ring")]
            Back::Ring => ring::provider(),
            #[cfg(feature = "rust-crypto")]
            Back::RustCrypto => rust_crypto::provider(),
        }
    }

    fn cert(self, #[allow(unused_variables)] seed: u8) -> DtlsCert {
        match self {
            #[cfg(feature = "ring")]
            Back::Ring => ring::new_dtls_cert(),
            #[cfg(feature = "rust-crypto")]
            Back::RustCrypto => rust_crypto::dtls_cert_from_seed(&[seed; 32]),
        }
    }
}

struct Peer {
    rtc: Rtc,
    addr: SocketAddr,
    cand: Candidate,
    out: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    next: Instant,
    connected: bool,
    open: Option<ChannelId>,
    got: usize,
}

impl Peer {
    fn new(back: Back, seed: u8, version: DtlsVersion, addr: &str, now: Instant) -> Self {
        let mut rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(back.provider()))
            .set_dtls_cert(back.cert(seed))
            .set_dtls_version(version)
            .clear_codecs()
            .set_sctp_max_buffered_amount(1 << 20)
            .build(now);
        let addr: SocketAddr = addr.parse().unwrap();
        let cand = Candidate::host(addr, "udp").unwrap();
        rtc.add_local_candidate(cand.clone())
            .expect("a host candidate");
        let mut p = Peer {
            rtc,
            addr,
            cand,
            out: Vec::new(),
            next: now,
            connected: false,
            open: None,
            got: 0,
        };
        p.drain();
        p
    }

    fn drain(&mut self) {
        loop {
            match self.rtc.poll_output().expect("poll_output") {
                Output::Timeout(t) => {
                    self.next = t;
                    return;
                }
                Output::Transmit(t) => {
                    self.out
                        .push((t.source, t.destination, t.contents.to_vec()));
                }
                Output::Event(Event::Connected) => self.connected = true,
                Output::Event(Event::ChannelOpen(id, _)) => self.open = Some(id),
                Output::Event(Event::ChannelData(d)) => self.got += d.data.len(),
                Output::Event(_) => {}
            }
        }
    }

    fn receive(&mut self, now: Instant, from: SocketAddr, to: SocketAddr, bytes: &[u8]) {
        let r = Receive::new(Protocol::Udp, from, to, bytes).expect("STUN, DTLS or RTP");
        self.rtc
            .handle_input(Input::Receive(now, r))
            .expect("handle_input");
        self.drain();
    }

    fn timeout(&mut self, now: Instant) {
        self.rtc.handle_input(Input::Timeout(now)).expect("timeout");
        self.drain();
    }
}

/// Connects two peers and sends 1 MiB from the offerer to the answerer.
/// Gives the virtual time it took.
fn run(offerer: Back, answerer: Back, version: DtlsVersion) -> Duration {
    let t0 = Instant::now();
    let mut now = t0;
    let mut a = Peer::new(offerer, 1, version, "10.0.0.1:5000", now);
    let mut b = Peer::new(answerer, 2, version, "10.0.0.2:6000", now);

    let mut api = a.rtc.sdp_api();
    let cid = api.add_channel("fileos".into());
    let (offer, pending) = api.apply().expect("an offer");
    // The offer goes through text, as it would through signaling.
    let offer = SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap();
    let answer = b.rtc.sdp_api().accept_offer(offer).expect("accept offer");
    a.rtc
        .sdp_api()
        .accept_answer(pending, answer)
        .expect("accept answer");
    a.drain();
    b.drain();
    // Trickle: each side's host candidate goes to the other as text.
    let line = b.cand.to_sdp_string();
    a.rtc
        .add_remote_candidate(Candidate::from_sdp_string(&line).unwrap());
    let line = a.cand.to_sdp_string();
    b.rtc
        .add_remote_candidate(Candidate::from_sdp_string(&line).unwrap());
    a.drain();
    b.drain();

    let total = 1 << 20;
    let chunk = vec![7u8; 16 * 1024];
    let mut sent = 0;
    while b.got < total {
        assert!(
            now - t0 < Duration::from_secs(60),
            "{offerer:?} -> {answerer:?} {version:?}: too slow, connected={} open={:?} got={}",
            a.connected,
            a.open,
            b.got
        );
        let mut moved = true;
        while moved {
            moved = false;
            for (from, to, bytes) in std::mem::take(&mut a.out) {
                assert_eq!(from, a.addr);
                b.receive(now, from, to, &bytes);
                moved = true;
            }
            for (from, to, bytes) in std::mem::take(&mut b.out) {
                a.receive(now, from, to, &bytes);
                moved = true;
            }
            if a.open == Some(cid) && sent < total {
                let mut ch = a.rtc.channel(cid).expect("open channel");
                if ch.write(true, &chunk).expect("write") {
                    sent += chunk.len();
                    a.drain();
                    moved = true;
                }
            }
        }
        now = now
            .max(a.next.min(b.next))
            .max(now + Duration::from_millis(1));
        a.timeout(now);
        b.timeout(now);
    }
    assert!(a.connected && b.connected);
    assert_eq!(b.got, total);
    let want = match version {
        DtlsVersion::Dtls13 => ProtocolVersion::DTLS1_3,
        _ => ProtocolVersion::DTLS1_2,
    };
    assert_eq!(a.rtc.direct_api().dtls_protocol_version(), Some(want));
    assert_eq!(b.rtc.direct_api().dtls_protocol_version(), Some(want));
    now - t0
}

#[cfg(feature = "rust-crypto")]
#[test]
fn rust_crypto_to_rust_crypto_dtls12() {
    run(Back::RustCrypto, Back::RustCrypto, DtlsVersion::Dtls12);
}

#[cfg(feature = "rust-crypto")]
#[test]
fn rust_crypto_to_rust_crypto_dtls13() {
    run(Back::RustCrypto, Back::RustCrypto, DtlsVersion::Dtls13);
}

#[cfg(feature = "ring")]
#[test]
fn ring_to_ring_dtls12() {
    run(Back::Ring, Back::Ring, DtlsVersion::Dtls12);
}

#[cfg(feature = "ring")]
#[test]
fn ring_to_ring_dtls13() {
    run(Back::Ring, Back::Ring, DtlsVersion::Dtls13);
}

#[cfg(all(feature = "ring", feature = "rust-crypto"))]
#[test]
fn ring_and_rust_crypto_talk_dtls12() {
    run(Back::Ring, Back::RustCrypto, DtlsVersion::Dtls12);
    run(Back::RustCrypto, Back::Ring, DtlsVersion::Dtls12);
}

#[cfg(all(feature = "ring", feature = "rust-crypto"))]
#[test]
fn ring_and_rust_crypto_talk_dtls13() {
    run(Back::Ring, Back::RustCrypto, DtlsVersion::Dtls13);
    run(Back::RustCrypto, Back::Ring, DtlsVersion::Dtls13);
}

#[cfg(feature = "rust-crypto")]
#[test]
fn the_same_seed_gives_the_same_rust_crypto_certificate() {
    let a = rust_crypto::dtls_cert_from_seed(&[9; 32]);
    let b = rust_crypto::dtls_cert_from_seed(&[9; 32]);
    assert_eq!(a.certificate, b.certificate);
    assert_ne!(
        a.certificate,
        rust_crypto::dtls_cert_from_seed(&[8; 32]).certificate
    );
}

#[cfg(feature = "ring")]
#[test]
fn a_kept_ring_certificate_loads_again() {
    // With ring the node keeps the key and the certificate; a new
    // certificate for the same key has a new signature, so it differs.
    let a = ring::new_dtls_cert();
    let b = ring::dtls_cert_from_pkcs8(&a.private_key).expect("loads");
    assert_eq!(a.private_key, b.private_key);
    assert_ne!(a.certificate, b.certificate);
}
