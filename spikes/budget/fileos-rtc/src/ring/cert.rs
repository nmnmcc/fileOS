// SPDX-License-Identifier: AGPL-3.0-only

//! The DTLS certificate with ring only: a small DER writer and reader in
//! place of x509-cert, der and spki.
//!
//! ring can not make a key from given bytes (it needs the public key too,
//! and it does not show the curve math), and its ECDSA signatures are
//! random. So the key and the certificate can NOT come from the node seed.
//! The node makes them once and keeps both (about 400 bytes); then the
//! fingerprint stays the same.

use dimpl::CryptoError;
use dimpl::crypto::NamedGroup;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use str0m::config::DtlsCert;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const VERSION_TAG: u8 = 0xa0;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// Makes a new key and a self-signed DTLS certificate for it.
///
/// # Panics
///
/// Only when the system has no random numbers.
pub fn new_dtls_cert() -> DtlsCert {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("system random numbers");
    dtls_cert_from_pkcs8(pkcs8.as_ref()).expect("ring's own PKCS#8")
}

/// Makes a self-signed DTLS certificate for a P-256 key in PKCS#8.
///
/// # Errors
///
/// When the key is not a P-256 PKCS#8 key that ring takes.
pub fn dtls_cert_from_pkcs8(pkcs8: &[u8]) -> Result<DtlsCert, CryptoError> {
    let rng = SystemRandom::new();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
        .map_err(|_| CryptoError::InvalidPrivateKey)?;

    let spki = tlv(
        SEQUENCE,
        &[
            tlv(
                SEQUENCE,
                &[tlv(OID, &[OID_EC_PUBLIC_KEY]), tlv(OID, &[OID_P256])],
            ),
            tlv(BIT_STRING, &[&[0], pair.public_key().as_ref()]),
        ],
    );
    // Firefox wants serials to differ between certificates, so the serial
    // comes from the key. WebRTC does not check the dates.
    let h = ring::digest::digest(&ring::digest::SHA256, &spki);
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&h.as_ref()[..16]);
    serial[0] = (serial[0] & 0x7f) | 0x40;

    let name = tlv(
        SEQUENCE,
        &[tlv(
            SET,
            &[tlv(
                SEQUENCE,
                &[tlv(OID, &[OID_COMMON_NAME]), tlv(UTF8_STRING, &[b"fileos"])],
            )],
        )],
    );
    let sig_alg = tlv(SEQUENCE, &[tlv(OID, &[OID_ECDSA_SHA256])]);
    let tbs = tlv(
        SEQUENCE,
        &[
            tlv(VERSION_TAG, &[tlv(INTEGER, &[&[2]])]),
            tlv(INTEGER, &[&serial]),
            sig_alg.clone(),
            name.clone(),
            tlv(
                SEQUENCE,
                &[
                    tlv(UTC_TIME, &[b"260101000000Z"]),
                    tlv(GENERALIZED_TIME, &[b"21000101000000Z"]),
                ],
            ),
            name,
            spki,
        ],
    );
    let sig = pair
        .sign(&rng, &tbs)
        .map_err(|_| CryptoError::OperationFailed(dimpl::CryptoOperation::Sign))?;
    let cert = tlv(
        SEQUENCE,
        &[tbs, sig_alg, tlv(BIT_STRING, &[&[0], sig.as_ref()])],
    );
    Ok(DtlsCert {
        certificate: cert,
        private_key: pkcs8.to_vec(),
    })
}

/// The EC public key in a certificate.
#[derive(Debug)]
pub(crate) struct EcPublicKey<'a> {
    pub group: NamedGroup,
    /// The uncompressed point.
    pub point: &'a [u8],
}

/// Reads the EC public key from an X.509 certificate (v1 or v3).
pub(crate) fn ec_public_key(cert: &[u8]) -> Result<EcPublicKey<'_>, CryptoError> {
    let bad = |_| CryptoError::CertificateParseFailed;
    let mut c = read(&mut &cert[..], SEQUENCE).map_err(bad)?;
    let mut tbs = read(&mut c, SEQUENCE).map_err(bad)?;
    if tbs.first() == Some(&VERSION_TAG) {
        read(&mut tbs, VERSION_TAG).map_err(bad)?;
    }
    read(&mut tbs, INTEGER).map_err(bad)?; // serial
    read(&mut tbs, SEQUENCE).map_err(bad)?; // signature algorithm
    read(&mut tbs, SEQUENCE).map_err(bad)?; // issuer
    read(&mut tbs, SEQUENCE).map_err(bad)?; // validity
    read(&mut tbs, SEQUENCE).map_err(bad)?; // subject
    let mut spki = read(&mut tbs, SEQUENCE).map_err(bad)?;
    let mut alg = read(&mut spki, SEQUENCE).map_err(bad)?;
    if read(&mut alg, OID).map_err(bad)? != OID_EC_PUBLIC_KEY {
        return Err(CryptoError::UnsupportedPublicKeyAlgorithm);
    }
    let curve = read(&mut alg, OID).map_err(|()| CryptoError::MissingEcCurveParameter)?;
    let group = match curve {
        OID_P256 => NamedGroup::Secp256r1,
        OID_P384 => NamedGroup::Secp384r1,
        _ => return Err(CryptoError::UnsupportedEcCurve),
    };
    match read(&mut spki, BIT_STRING).map_err(bad)? {
        [0, point @ ..] if !point.is_empty() => Ok(EcPublicKey { group, point }),
        _ => Err(CryptoError::InvalidSubjectPublicKey),
    }
}

/// One DER value: tag, length, and the parts of the body.
fn tlv(tag: u8, parts: &[impl AsRef<[u8]>]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.as_ref().len()).sum();
    let mut out = Vec::with_capacity(len + 4);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    for p in parts {
        out.extend_from_slice(p.as_ref());
    }
    out
}

/// Takes one DER value with this tag from the front, and gives its body.
fn read<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], ()> {
    let &[t, first, ref rest @ ..] = *input else {
        return Err(());
    };
    if t != tag {
        return Err(());
    }
    let (len, rest) = match first {
        n if n < 0x80 => (usize::from(n), rest),
        0x81 => match rest {
            [n, rest @ ..] if *n >= 0x80 => (usize::from(*n), rest),
            _ => return Err(()),
        },
        0x82 => match rest {
            [a, b, rest @ ..] if *a != 0 => (usize::from(*a) << 8 | usize::from(*b), rest),
            _ => return Err(()),
        },
        _ => return Err(()),
    };
    if rest.len() < len {
        return Err(());
    }
    let (body, rest) = rest.split_at(len);
    *input = rest;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_in_a_new_certificate_reads_back() {
        let cert = new_dtls_cert();
        let key = ec_public_key(&cert.certificate).expect("reads");
        assert_eq!(key.group, NamedGroup::Secp256r1);
        assert_eq!(key.point.len(), 65);
        assert_eq!(key.point[0], 4);
    }

    #[test]
    fn a_cut_certificate_is_refused() {
        let cert = new_dtls_cert();
        for n in [0, 1, 10, 100, cert.certificate.len() - 1] {
            assert!(ec_public_key(&cert.certificate[..n]).is_err(), "cut at {n}");
        }
    }
}
