// SPDX-License-Identifier: AGPL-3.0-only

//! A str0m crypto provider with only RustCrypto: no aws-lc, no OpenSSL, no ring.
//!
//! str0m's own `rust-crypto` feature turns on dimpl's `rcgen` feature. That
//! pulls aws-lc-rs, and dimpl then picks AWS-LC at run time. So we give dimpl
//! its RustCrypto provider ourselves.
//!
//! The random source and the DTLS seed can be changed, so that the simulation
//! (`tests/sim.rs`) is the same on every run. Only `provider()` is for real use.

use std::sync::Arc;
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::crypto::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, ProtocolVersion};
use str0m::crypto::{CryptoError, SecureRandom, Sha1HmacProvider, Sha1Provider, Sha256Provider};

use crate::srtp::RustCryptoSrtpProvider;

#[derive(Debug)]
struct S1;
#[derive(Debug)]
struct H1;
#[derive(Debug)]
struct S256;
#[derive(Debug)]
struct Rng;

/// Makes the DTLS instances.
#[derive(Debug)]
pub struct Dtls {
    seed: Option<fn() -> u64>,
}

impl Dtls {
    /// For real use: dimpl takes its random values from the system.
    pub const SYSTEM: Dtls = Dtls { seed: None };

    /// ONLY for a simulation: every new DTLS instance takes the seed for its
    /// own random values (hello randoms, the jitter of its resend timer) from
    /// `seed()`. Not safe on a real network.
    pub const fn seeded(seed: fn() -> u64) -> Dtls {
        Dtls { seed: Some(seed) }
    }
}

impl Sha1Provider for S1 {
    fn sha1(&self, d: &[u8]) -> [u8; 20] {
        Sha1::digest(d).into()
    }
}
impl Sha256Provider for S256 {
    fn sha256(&self, d: &[u8]) -> [u8; 32] {
        Sha256::digest(d).into()
    }
}
impl Sha1HmacProvider for H1 {
    fn sha1_hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
        let mut m = <Hmac<Sha1>>::new_from_slice(key).expect("any key size");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }
}
impl SecureRandom for Rng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(buf).map_err(|e| CryptoError::Other(e.to_string()))
    }
}

impl DtlsProvider for Dtls {
    // fileOS always gives its own certificate (see cert.rs).
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }
    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        v: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let mut b = dimpl::Config::builder()
            .use_server_cookie(false) // ICE already checked the return path
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider());
        if let Some(mtu) = mtu {
            b = b.mtu(mtu);
        }
        if let Some(seed) = self.seed {
            b = b.dangerously_set_rng_seed(seed());
        }
        let cfg = Arc::new(b.build().map_err(|e| CryptoError::Other(e.to_string()))?);
        let c = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let d = match v {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(cfg, c, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(cfg, c, now),
            _ => dimpl::Dtls::new_auto(cfg, c, now),
        };
        Ok(Box::new(Inst(d)))
    }
}

struct Inst(dimpl::Dtls);
impl std::fmt::Debug for Inst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inst")
    }
}
impl DtlsInstance for Inst {
    fn set_active(&mut self, a: bool) {
        self.0.set_active(a)
    }
    fn handle_packet(&mut self, p: &[u8]) -> Result<(), DtlsImplError> {
        self.0.handle_packet(p)
    }
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.0.poll_output(buf)
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.0.handle_timeout(now)
    }
    fn send_application_data(&mut self, d: &[u8]) -> Result<usize, DtlsImplError> {
        self.0.send_application_data(d)
    }
    fn is_active(&self) -> bool {
        self.0.is_active()
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0.protocol_version()
    }
    fn is_closing(&self) -> bool {
        self.0.is_closing()
    }
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.0.close()
    }
}

/// The provider for real use: random values from the system.
pub fn provider() -> Arc<CryptoProvider> {
    static DTLS: Dtls = Dtls::SYSTEM;
    provider_with(&Rng, &DTLS)
}

/// A provider with another random source, for the simulation.
///
/// str0m installs the random source of the FIRST `Rtc` it builds for the
/// whole process (ICE passwords, tie breakers, STUN ids, SCTP tags), and a
/// later `Rtc` cannot change it. So a process must use one source for all of
/// its peers.
pub fn provider_with(
    random: &'static dyn SecureRandom,
    dtls: &'static Dtls,
) -> Arc<CryptoProvider> {
    static SRTP: RustCryptoSrtpProvider = RustCryptoSrtpProvider;
    Arc::new(CryptoProvider {
        srtp_provider: &SRTP,
        sha1_hmac_provider: &H1,
        sha1_provider: &S1,
        sha256_provider: &S256,
        dtls_provider: dtls,
        secure_random: Some(random),
    })
}
