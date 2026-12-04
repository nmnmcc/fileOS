//! fileOS fork: the DTLS 1.3 scheme-curve check (RFC 8446 section 4.4.3)
//! runs in a ring-only build.
//!
//! Upstream runs the check only with its `_crypto-common` feature (the
//! aws-lc-rs and RustCrypto back ends). With no features and a provider of
//! your own, a peer with a P-384 certificate whose CertificateVerify says
//! `ecdsa_secp256r1_sha256` was let through: the stack-eval for fileOS
//! showed a handshake that ended with `Ok` against dimpl 0.9.0 and main
//! (f3e92dc). The fork reads the curve with its own DER reader, so the check
//! is always on.
//!
//! A bad peer here has a real certificate and key, and a signing key that
//! lies about its hash: it says SHA-256 on a P-384 key (so the scheme says
//! P-256), or SHA-384 on a P-256 key. ring cannot sign P-384 over SHA-256,
//! so the signature itself is not good; the tests therefore ask for the
//! curve error by name. Without the check the error would be a signature
//! error, and these tests would fail.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::crypto::{
    Buf, CryptoProvider, HashAlgorithm, KeyProvider, NamedGroup, SignatureAlgorithm,
    SignatureScheme, SigningKey,
};
use dimpl::{Config, CryptoError, Dtls, DtlsCertificate, Error, Output, SecurityError};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
};

const P384_CERT: &[u8] = include_bytes!("data/p384.der");
const P384_KEY: &[u8] = include_bytes!("data/p384.pk8");

/// A signing key that says `says` for its hash, whatever its curve is.
struct LyingKey {
    pair: EcdsaKeyPair,
    says: HashAlgorithm,
}

impl std::fmt::Debug for LyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LyingKey")
            .field("says", &self.says)
            .finish()
    }
}

impl SigningKey for LyingKey {
    fn sign(&mut self, data: &[u8], _: HashAlgorithm, buf: &mut Buf) -> Result<(), CryptoError> {
        let sig = self
            .pair
            .sign(&SystemRandom::new(), data)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        buf.clear();
        buf.extend_from_slice(sig.as_ref());
        Ok(())
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        self.says
    }
    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        std::slice::from_ref(&self.says)
    }
}

/// Loads a P-384 key that says SHA-256.
#[derive(Debug)]
struct P384SaysSha256;

impl KeyProvider for P384SaysSha256 {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der, &SystemRandom::new())
                .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(LyingKey {
            pair,
            says: HashAlgorithm::SHA256,
        }))
    }
}

/// Loads a P-256 key that says SHA-384.
#[derive(Debug)]
struct P256SaysSha384;

impl KeyProvider for P256SaysSha384 {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der, &SystemRandom::new())
                .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(LyingKey {
            pair,
            says: HashAlgorithm::SHA384,
        }))
    }
}

static P384_SAYS_SHA256: P384SaysSha256 = P384SaysSha256;
static P256_SAYS_SHA384: P256SaysSha384 = P256SaysSha384;

fn config(provider: CryptoProvider) -> Arc<Config> {
    Arc::new(
        Config::builder()
            .use_server_cookie(false)
            .with_crypto_provider(provider)
            .build()
            .expect("config"),
    )
}

fn honest() -> CryptoProvider {
    dimpl::crypto::ring::default_provider()
}

fn lying(keys: &'static dyn KeyProvider) -> CryptoProvider {
    CryptoProvider {
        key_provider: keys,
        ..honest()
    }
}

fn p384() -> DtlsCertificate {
    DtlsCertificate {
        certificate: P384_CERT.to_vec(),
        private_key: P384_KEY.to_vec(),
    }
}

fn p256() -> DtlsCertificate {
    generate_self_signed_certificate().expect("certificate")
}

/// Which end failed, and how.
#[derive(Debug, PartialEq)]
enum Failed {
    Client(Error),
    Server(Error),
    NoEnd,
}

/// Runs a DTLS 1.3 handshake in memory: `Ok` when both ends connect, else
/// the first error.
fn handshake(
    client: (CryptoProvider, DtlsCertificate),
    server: (CryptoProvider, DtlsCertificate),
) -> Result<(), Failed> {
    let mut now = Instant::now();
    let mut c = Dtls::new_13(config(client.0), client.1, now);
    let mut s = Dtls::new_13(config(server.0), server.1, now);
    c.set_active(true);
    s.set_active(false);
    let (mut c_ok, mut s_ok) = (false, false);
    let mut buf = vec![0u8; 4096];
    for _ in 0..200 {
        c.handle_timeout(now).map_err(Failed::Client)?;
        s.handle_timeout(now).map_err(Failed::Server)?;
        let mut to_s = Vec::new();
        loop {
            match c.poll_output(&mut buf) {
                Output::Packet(p) => to_s.push(p.to_vec()),
                Output::Connected => c_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        let mut to_c = Vec::new();
        loop {
            match s.poll_output(&mut buf) {
                Output::Packet(p) => to_c.push(p.to_vec()),
                Output::Connected => s_ok = true,
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        if c_ok && s_ok {
            return Ok(());
        }
        for p in to_s {
            s.handle_packet(&p).map_err(Failed::Server)?;
        }
        for p in to_c {
            c.handle_packet(&p).map_err(Failed::Client)?;
        }
        now += Duration::from_millis(50);
    }
    Err(Failed::NoEnd)
}

fn mismatch(scheme: SignatureScheme, expected: NamedGroup, actual: NamedGroup) -> Error {
    Error::SecurityError(SecurityError::SignatureSchemeCertificateCurveMismatch {
        scheme,
        expected,
        actual,
    })
}

#[test]
fn honest_p256_and_p384_ends_connect() {
    assert_eq!(handshake((honest(), p256()), (honest(), p256())), Ok(()));
    assert_eq!(handshake((honest(), p256()), (honest(), p384())), Ok(()));
    assert_eq!(handshake((honest(), p384()), (honest(), p256())), Ok(()));
}

#[test]
fn a_p384_server_that_says_p256_is_refused() {
    let result = handshake((honest(), p256()), (lying(&P384_SAYS_SHA256), p384()));
    assert_eq!(
        result,
        Err(Failed::Client(mismatch(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        )))
    );
}

#[test]
fn a_p384_client_that_says_p256_is_refused() {
    let result = handshake((lying(&P384_SAYS_SHA256), p384()), (honest(), p256()));
    assert_eq!(
        result,
        Err(Failed::Server(mismatch(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        )))
    );
}

#[test]
fn a_p256_server_that_says_p384_is_refused() {
    let result = handshake((honest(), p256()), (lying(&P256_SAYS_SHA384), p256()));
    assert_eq!(
        result,
        Err(Failed::Client(mismatch(
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            NamedGroup::Secp384r1,
            NamedGroup::Secp256r1,
        )))
    );
}
