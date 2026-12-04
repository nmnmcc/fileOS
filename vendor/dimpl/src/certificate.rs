//! Certificate generation and formatting utilities exposed via the public `certificate` module.
//!
//! This module provides helpers to generate self-signed certificates suitable for DTLS,
//! compute fingerprints, and format them for display.
//!
//! fileOS fork: upstream makes the certificate with rcgen and aws-lc-rs (the
//! `rcgen` feature). The fork makes it with ring and a small DER writer, so
//! the module is always there and needs no `time`, rcgen or aws-lc-rs. Two
//! changes in the certificate: it is valid from 2026-01-01 to 2100-01-01
//! (WebRTC trusts a certificate by its fingerprint and does not look at the
//! dates), and its names are `CN=DTLS Peer, O=DTLS` as before.

use std::fmt;

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

/// Certificate utility error types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateError {
    /// Invalid certificate format
    InvalidFormat,
    /// Fingerprint verification failed
    FingerprintMismatch,
    /// Certificate generation failed
    GenerationFailed,
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertificateError::InvalidFormat => write!(f, "Invalid certificate format"),
            CertificateError::FingerprintMismatch => write!(f, "Fingerprint mismatch"),
            CertificateError::GenerationFailed => write!(f, "Certificate generation failed"),
        }
    }
}

impl std::error::Error for CertificateError {}

pub use crate::DtlsCertificate;

/// Generate a self-signed certificate for DTLS
///
/// The key is a new random ECDSA P-256 key, made with ring's `SystemRandom`.
/// The private key is PKCS#8 DER. (fileOS fork: made with ring, not rcgen.)
pub fn generate_self_signed_certificate() -> Result<DtlsCertificate, CertificateError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| CertificateError::GenerationFailed)?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| CertificateError::GenerationFailed)?;

    // Serial number: must be unique for Firefox compatibility, not only across all certificates
    // of this process, but also across all certificates of other processes/machines!
    // See: https://github.com/versatica/mediasoup/issues/127#issuecomment-474460153
    // and https://github.com/algesten/str0m/issues/517
    // 16 random bytes; the first byte keeps the INTEGER positive and in its shortest form.
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| CertificateError::GenerationFailed)?;
    serial[0] = (serial[0] & 0x7f) | 0x40;

    let spki = der::tlv(
        der::SEQUENCE,
        &[
            der::tlv(
                der::SEQUENCE,
                &[
                    der::tlv(der::OID, &[der::OID_EC_PUBLIC_KEY]),
                    der::tlv(der::OID, &[der::OID_P256]),
                ],
            ),
            der::tlv(der::BIT_STRING, &[&[0], key_pair.public_key().as_ref()]),
        ],
    );
    let name = der::tlv(
        der::SEQUENCE,
        &[
            der::name_part(der::OID_ORGANIZATION_NAME, b"DTLS"),
            der::name_part(der::OID_COMMON_NAME, b"DTLS Peer"),
        ],
    );
    let sig_alg = der::tlv(
        der::SEQUENCE,
        &[der::tlv(der::OID, &[der::OID_ECDSA_SHA256])],
    );
    let tbs = der::tlv(
        der::SEQUENCE,
        &[
            // Version 3: the value is 2.
            der::tlv(der::VERSION_TAG, &[der::tlv(der::INTEGER, &[&[2]])]),
            der::tlv(der::INTEGER, &[&serial]),
            sig_alg.clone(),
            name.clone(),
            der::tlv(
                der::SEQUENCE,
                &[
                    der::tlv(der::UTC_TIME, &[b"260101000000Z"]),
                    der::tlv(der::GENERALIZED_TIME, &[b"21000101000000Z"]),
                ],
            ),
            name,
            spki,
        ],
    );
    let signature = key_pair
        .sign(&rng, &tbs)
        .map_err(|_| CertificateError::GenerationFailed)?;
    let cert_der = der::tlv(
        der::SEQUENCE,
        &[
            tbs,
            sig_alg,
            der::tlv(der::BIT_STRING, &[&[0], signature.as_ref()]),
        ],
    );

    Ok(DtlsCertificate {
        certificate: cert_der,
        private_key: pkcs8.as_ref().to_vec(),
    })
}

/// A small DER writer: only what a self-signed certificate needs.
mod der {
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const VERSION_TAG: u8 = 0xa0;

    /// id-ecPublicKey, 1.2.840.10045.2.1.
    pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// secp256r1, 1.2.840.10045.3.1.7.
    pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
    pub const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    /// id-at-commonName, 2.5.4.3.
    pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    /// id-at-organizationName, 2.5.4.10.
    pub const OID_ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];

    /// One DER value: tag, length, and the parts of the body.
    pub fn tlv(tag: u8, parts: &[impl AsRef<[u8]>]) -> Vec<u8> {
        let len: usize = parts.iter().map(|p| p.as_ref().len()).sum();
        let mut out = Vec::with_capacity(len + 4);
        out.push(tag);
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            // A certificate is far below 64 KiB.
            assert!(len <= 0xffff, "DER value too long");
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
        for p in parts {
            out.extend_from_slice(p.as_ref());
        }
        out
    }

    /// One part of a name: a SET with one attribute and its UTF-8 value.
    pub fn name_part(oid: &[u8], value: &[u8]) -> Vec<u8> {
        tlv(
            SET,
            &[tlv(
                SEQUENCE,
                &[tlv(OID, &[oid]), tlv(UTF8_STRING, &[value])],
            )],
        )
    }
}

/// Calculate a certificate fingerprint using SHA-256
pub fn calculate_fingerprint(cert_der: &[u8]) -> Vec<u8> {
    // Use SHA-256 to calculate the fingerprint
    digest::digest(&digest::SHA256, cert_der).as_ref().to_vec()
}

/// Format a fingerprint as a colon-separated hex string
/// Example: "AF:12:F6:..."
pub fn format_fingerprint(fingerprint: &[u8]) -> String {
    fingerprint
        .iter()
        .map(|byte| format!("{:02X}", byte))
        .collect::<Vec<String>>()
        .join(":")
}

impl DtlsCertificate {
    /// Returns the certificate fingerprint as raw bytes.
    ///
    /// The fingerprint is computed by hashing the DER-encoded certificate
    /// with SHA-256 and is therefore 32 bytes long.
    pub fn fingerprint(&self) -> Vec<u8> {
        calculate_fingerprint(&self.certificate)
    }

    /// Returns the certificate fingerprint as a human-readable string.
    ///
    /// The string is the SHA-256 fingerprint formatted as uppercase
    /// hex byte pairs separated by colons, for example "AF:12:F6:...".
    pub fn fingerprint_str(&self) -> String {
        format_fingerprint(&self.fingerprint())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_signed_certificate() {
        // Generate a certificate
        let cert = generate_self_signed_certificate().unwrap();

        // Check certificate format
        assert!(!cert.certificate.is_empty());
        assert!(!cert.private_key.is_empty());

        // Fingerprint should be 32 bytes (SHA-256)
        assert_eq!(cert.fingerprint().len(), 32);
    }

    #[test]
    fn test_unique_serial_numbers() {
        // Generate two certificates
        let cert1 = generate_self_signed_certificate().unwrap();
        let cert2 = generate_self_signed_certificate().unwrap();

        // Fingerprints should be different (unique serial numbers + keys)
        assert_ne!(cert1.fingerprint(), cert2.fingerprint());

        // Parse the certificates to verify serial numbers are different
        use x509_parser::prelude::*;
        let (_, parsed1) = X509Certificate::from_der(&cert1.certificate).unwrap();
        let (_, parsed2) = X509Certificate::from_der(&cert2.certificate).unwrap();
        assert_ne!(
            parsed1.serial, parsed2.serial,
            "Serial numbers must be unique for Firefox compatibility"
        );
    }

    /// fileOS fork: the certificate from the ring generator reads as a good
    /// X.509 v3 certificate, its signature is good, and its key is the key.
    #[test]
    fn the_ring_certificate_is_good_x509() {
        use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
        use x509_parser::prelude::*;

        let cert = generate_self_signed_certificate().unwrap();
        let (rest, parsed) = X509Certificate::from_der(&cert.certificate).unwrap();
        assert!(rest.is_empty());
        assert_eq!(parsed.version(), X509Version::V3);
        assert_eq!(parsed.subject().to_string(), "O=DTLS, CN=DTLS Peer");
        assert_eq!(parsed.issuer().to_string(), "O=DTLS, CN=DTLS Peer");
        assert_eq!(parsed.validity().not_before.timestamp(), 1_767_225_600);
        assert_eq!(parsed.validity().not_after.timestamp(), 4_102_444_800);

        let point = parsed.public_key().subject_public_key.data.as_ref();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(
                parsed.tbs_certificate.as_ref(),
                parsed.signature_value.data.as_ref(),
            )
            .expect("the self-signature is good");

        let rng = SystemRandom::new();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &cert.private_key, &rng)
                .unwrap();
        assert_eq!(pair.public_key().as_ref(), point);
    }

    #[test]
    fn test_fingerprint_formatting() {
        let test_fingerprint = vec![0xAF, 0x12, 0xF6, 0x38, 0x2A];
        let formatted = format_fingerprint(&test_fingerprint);
        assert_eq!(formatted, "AF:12:F6:38:2A");

        // Test with an actual generated certificate
        let cert = generate_self_signed_certificate().unwrap();
        let formatted = format_fingerprint(&cert.fingerprint());

        // Verify the format
        assert_eq!(formatted.len(), 95); // 32 bytes * 3 - 1 = 95 (32 hex pairs with : between them)
        assert!(formatted.contains(':'));

        // Each segment should be 2 hex chars
        for segment in formatted.split(':') {
            assert_eq!(segment.len(), 2);
            // Verify it's valid hex
            assert!(u8::from_str_radix(segment, 16).is_ok());
        }
    }
}
