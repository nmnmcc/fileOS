// SPDX-License-Identifier: AGPL-3.0-only

//! The str0m crypto provider on RustCrypto: dimpl's own RustCrypto provider
//! for DTLS, and RustCrypto for SRTP and the STUN hashes.
//!
//! str0m's `rust-crypto` feature is not used. It turns on dimpl's `rcgen`
//! feature, which brings aws-lc-rs, and dimpl then picks AWS-LC at run time.

mod cert;
mod srtp;

use std::sync::Arc;
use std::time::Instant;

pub use cert::dtls_cert_from_seed;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::crypto::dtls::{DtlsInstance, DtlsProvider};
use str0m::crypto::{CryptoError, Sha1HmacProvider, Sha1Provider, Sha256Provider};

use self::srtp::RustCryptoSrtpProvider;

#[derive(Debug)]
struct S1;
#[derive(Debug)]
struct H1;
#[derive(Debug)]
struct S256;
#[derive(Debug)]
struct Dtls;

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
        let mut m = <Hmac<Sha1>>::new_from_slice(key).expect("HMAC takes any key size");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }
}

impl DtlsProvider for Dtls {
    // fileOS always gives its own certificate.
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let mut b = dimpl::Config::builder()
            // ICE has already checked the return path.
            .use_server_cookie(false)
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider());
        if let Some(mtu) = mtu {
            b = b.mtu(mtu);
        }
        let cfg = Arc::new(b.build().map_err(|e| CryptoError::Other(e.to_string()))?);
        crate::dtls::new_instance(cfg, cert, now, version)
    }
}

/// The str0m crypto provider on RustCrypto.
pub fn provider() -> CryptoProvider {
    static SRTP: RustCryptoSrtpProvider = RustCryptoSrtpProvider;
    CryptoProvider {
        srtp_provider: &SRTP,
        sha1_hmac_provider: &H1,
        sha1_provider: &S1,
        sha256_provider: &S256,
        dtls_provider: &Dtls,
    }
}
