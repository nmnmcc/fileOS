// SPDX-License-Identifier: MIT OR Apache-2.0
//! The crypto of the fork: ring only.
//!
//! fileOS fork: upstream str0m takes a pluggable `CryptoProvider` (aws-lc-rs,
//! RustCrypto, OpenSSL, Apple or Windows crypto). This fork has one back end,
//! ring: HMAC-SHA1 for STUN, SHA-256 and SHA-1 for fingerprints, the random
//! ICE credentials, and DTLS through our dimpl fork, whose only provider is
//! ring. There is no SRTP, because there is no media.

use std::error::Error;
use std::fmt;
use std::io;

use ring::rand::{SecureRandom as _, SystemRandom};
use ring::{digest, hmac};

/// DTLS related types.
pub mod dtls {
    pub use dimpl::DtlsCertificate as DtlsCert;
    pub use dimpl::ProtocolVersion;
    pub use dimpl::{Error as DtlsImplError, Output as DtlsOutput};

    /// Which DTLS version(s) to use for the handshake.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    #[non_exhaustive]
    pub enum DtlsVersion {
        /// Use only DTLS 1.2. The default of the fork.
        #[default]
        Dtls12,
        /// Use only DTLS 1.3.
        Dtls13,
        /// The first incoming ClientHello picks the version. As a client,
        /// offer 1.3 and accept 1.2.
        Auto,
    }
}

mod finger;
pub use finger::Fingerprint;

/// Makes a new self-signed DTLS certificate: a random ECDSA P-256 key.
///
/// fileOS keeps its certificate in node state and passes it in with
/// [`RtcConfig::set_dtls_cert`][crate::RtcConfig::set_dtls_cert]; this is for
/// tests and other users that need a fresh one.
pub fn generate_certificate() -> Result<dtls::DtlsCert, CryptoError> {
    dimpl::certificate::generate_self_signed_certificate()
        .map_err(|e| CryptoError::Other(format!("cannot make a DTLS certificate: {e}")))
}

/// HMAC-SHA1 for STUN message integrity, with ring.
#[derive(Debug)]
pub(crate) struct RingSha1Hmac;

impl str0m_proto::Sha1HmacProvider for RingSha1Hmac {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut ctx = hmac::Context::with_key(&key);
        for p in payloads {
            ctx.update(p);
        }
        ctx.sign().as_ref().try_into().expect("20 bytes")
    }
}

pub(crate) static SHA1_HMAC: RingSha1Hmac = RingSha1Hmac;

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data)
        .as_ref()
        .try_into()
        .expect("20 bytes")
}

/// Fills `buf` from the random source of the system, through ring.
///
/// # Panics
///
/// When the system gives no random bytes. Nothing can be made safe then.
pub(crate) fn secure_fill(buf: &mut [u8]) {
    SystemRandom::new()
        .fill(buf)
        .expect("the system random source to work");
}

/// New random ICE credentials.
///
/// fileOS fork: `is::IceCreds::new()` draws from str0m-proto's random source,
/// which is fastrand in the crates.io release. RFC 8445 asks for at least
/// 24 bits in the username fragment and 128 bits in the password, and they
/// must be hard to guess, so the fork makes them from ring. Both use the
/// same alphabet and lengths as upstream (16 and 22 characters of
/// `[a-zA-Z0-9]`, so about 95 and 131 bits).
pub(crate) fn new_ice_creds() -> is::IceCreds {
    is::IceCreds {
        ufrag: random_string(16),
        pass: random_string(22),
    }
}

fn random_string(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        secure_fill(&mut buf);
        // Take only bytes under 248 = 4 * 62, so every character is equally likely.
        for b in buf {
            if b < 248 && out.len() < len {
                out.push(CHARS[(b % 62) as usize] as char);
            }
        }
    }
    out
}

/// Errors from the crypto.
#[derive(Debug)]
#[non_exhaustive]
pub enum CryptoError {
    /// An error of the DTLS implementation (dimpl).
    DtlsImpl(dtls::DtlsImplError),
    /// Other IO errors.
    Io(io::Error),
    /// Some other error.
    Other(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::Io(err) => write!(f, "{}", err),
            CryptoError::DtlsImpl(err) => write!(f, "{}", err),
            CryptoError::Other(err) => write!(f, "{}", err),
        }
    }
}

impl Error for CryptoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CryptoError::Io(err) => Some(err),
            CryptoError::DtlsImpl(err) => Some(err),
            CryptoError::Other(_) => None,
        }
    }
}

impl From<io::Error> for CryptoError {
    fn from(err: io::Error) -> Self {
        CryptoError::Io(err)
    }
}

impl From<dtls::DtlsImplError> for CryptoError {
    fn from(err: dtls::DtlsImplError) -> Self {
        CryptoError::DtlsImpl(err)
    }
}

/// Errors that can arise in DTLS.
#[derive(Debug)]
pub enum DtlsError {
    /// Error arising in the crypto
    CryptoError(CryptoError),

    /// Other IO errors.
    Io(io::Error),
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DtlsError::CryptoError(err) => write!(f, "{}", err),
            DtlsError::Io(err) => write!(f, "{}", err),
        }
    }
}

impl Error for DtlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            DtlsError::CryptoError(err) => Some(err),
            DtlsError::Io(err) => Some(err),
        }
    }
}

impl From<io::Error> for DtlsError {
    fn from(err: io::Error) -> Self {
        DtlsError::Io(err)
    }
}

impl From<CryptoError> for DtlsError {
    fn from(err: CryptoError) -> Self {
        DtlsError::CryptoError(err)
    }
}

#[cfg(test)]
mod compliance;

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn ice_creds_are_long_and_differ() {
        let a = new_ice_creds();
        let b = new_ice_creds();
        assert_eq!(a.ufrag.len(), 16);
        assert_eq!(a.pass.len(), 22);
        assert!(a.ufrag.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert!(a.pass.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a.pass, b.pass);
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        // RFC 2202, test case 2.
        use str0m_proto::Sha1HmacProvider;
        let mac = SHA1_HMAC.sha1_hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }
}
