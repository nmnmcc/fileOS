// SPDX-License-Identifier: AGPL-3.0-only

//! The DTLS key and certificate of a node, and the DTLS version it uses.
//!
//! A WebRTC peer knows the DTLS certificate of the other end only by its
//! SHA-256 fingerprint (`a=fingerprint:sha-256 AB:CD:…` in the SDP). The
//! node key signs that fingerprint (a `FingerprintProof` in `fileos-id`),
//! and WebRTC-direct addresses carry it. So the fingerprint must not change
//! when the node starts again.
//!
//! The node makes a random P-256 key and a self-signed certificate for it
//! once, with ring (the generator in our dimpl fork), and keeps both in the
//! file `dtls.cert` of its data directory. After that it reads them back. The
//! key does not come from the node seed: ring makes keys only from its own
//! random source, and the only way around that is ring's hidden test API,
//! which may go away.
//!
//! The file is one small CBOR value and does not grow. It is kept as long as
//! the node is. A broken file is an error, not a reason to make a new
//! certificate: a new one would quietly change the fingerprint that others
//! have.

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use dimpl::{Config, Dtls, DtlsCertificate};
use fileos_core::{Bytes, Error, decode, encode};
use fileos_store::Store;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

/// The version of the format of `dtls.cert`.
const FORMAT: u64 = 1;

/// The DTLS key and certificate of a node.
#[derive(Clone, PartialEq, Eq)]
pub struct DtlsIdentity {
    certificate: Vec<u8>,
    private_key: Vec<u8>,
    fingerprint: [u8; 32],
}

impl fmt::Debug for DtlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the private key.
        f.debug_struct("DtlsIdentity")
            .field(
                "fingerprint",
                &dimpl::certificate::format_fingerprint(&self.fingerprint),
            )
            .finish_non_exhaustive()
    }
}

impl DtlsIdentity {
    /// The DTLS identity of the node of `store`. The first time, it is made
    /// at random and kept in `dtls.cert`; after that it is read back, so it
    /// is the same across restarts.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or written, or is broken.
    pub fn load_or_make(store: &Store) -> Result<Self, Error> {
        if let Some(bytes) = store.dtls_certificate()? {
            return Self::from_bytes(&bytes).map_err(|e| e.context("dtls.cert"));
        }
        let made = Self::make()?;
        store.set_dtls_certificate(&made.to_bytes())?;
        Ok(made)
    }

    /// A new DTLS identity: a random P-256 key and a self-signed certificate
    /// for it. It is not kept anywhere.
    ///
    /// # Errors
    ///
    /// When the system has no random numbers.
    pub fn make() -> Result<Self, Error> {
        let made = dimpl::certificate::generate_self_signed_certificate()
            .map_err(|e| Error::internal(format!("cannot make a DTLS certificate: {e}")))?;
        Self::new(made.certificate, made.private_key)
    }

    /// A DTLS identity from a DER certificate and its P-256 key in PKCS#8.
    ///
    /// # Errors
    ///
    /// When the key is not a P-256 key that ring reads, or the certificate
    /// is not for that key.
    pub fn new(certificate: Vec<u8>, private_key: Vec<u8>) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &private_key,
            &SystemRandom::new(),
        )
        .map_err(|e| Error::invalid(format!("the DTLS key is not a P-256 key: {e}")))?;
        let key = dimpl::crypto::ec_public_key(&certificate)
            .map_err(|e| Error::invalid(format!("the DTLS certificate is broken: {e}")))?;
        if key.group != dimpl::crypto::NamedGroup::Secp256r1
            || key.point != pair.public_key().as_ref()
        {
            return Err(Error::invalid(
                "the DTLS certificate is not for the DTLS key".into(),
            ));
        }
        let mut fingerprint = [0; 32];
        fingerprint
            .copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &certificate).as_ref());
        Ok(Self {
            certificate,
            private_key,
            fingerprint,
        })
    }

    /// The bytes of `dtls.cert`: CBOR of the format version, the key and the
    /// certificate.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&(
            FORMAT,
            Bytes(self.private_key.clone()),
            Bytes(self.certificate.clone()),
        ))
    }

    /// Reads the bytes that [`Self::to_bytes`] gives.
    ///
    /// # Errors
    ///
    /// When the bytes are broken, of another format version, or the key and
    /// certificate do not go together.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (format, key, certificate): (u64, Bytes, Bytes) = decode(bytes)?;
        if format != FORMAT {
            return Err(Error::invalid(format!(
                "format {format} of the DTLS certificate is not known"
            )));
        }
        Self::new(certificate.0, key.0)
    }

    /// The certificate, in DER.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The SHA-256 fingerprint of the certificate: what the SDP and the
    /// fingerprint proof carry.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The certificate and key, as dimpl takes them.
    pub fn dimpl_certificate(&self) -> DtlsCertificate {
        DtlsCertificate {
            certificate: self.certificate.clone(),
            private_key: self.private_key.clone(),
        }
    }

    /// A new DTLS end with this identity and this version.
    pub fn dtls(&self, config: Arc<Config>, version: DtlsVersion, now: Instant) -> Dtls {
        let certificate = self.dimpl_certificate();
        match version {
            DtlsVersion::Dtls12 => Dtls::new_12(config, certificate, now),
            DtlsVersion::Dtls13 => Dtls::new_13(config, certificate, now),
            DtlsVersion::Auto => Dtls::new_auto(config, certificate, now),
        }
    }
}

/// The DTLS version a node uses.
///
/// The default is DTLS 1.2. DTLS 1.3 opens faster on a line that loses
/// packets, but dimpl has two open DTLS 1.3 bugs (a lost last datagram of a
/// split flight, and an ACK busy loop), and browsers always pick 1.3 when it
/// is offered. `Auto` takes the version the other end asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DtlsVersion {
    /// DTLS 1.2 only.
    #[default]
    Dtls12,
    /// DTLS 1.3 only.
    Dtls13,
    /// The version the first `ClientHello` asks for (1.3 or 1.2).
    Auto,
}
