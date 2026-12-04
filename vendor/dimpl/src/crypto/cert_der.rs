//! The EC key of an X.509 certificate, read with a small DER reader.
//!
//! fileOS fork: upstream reads certificates with x509-cert, der and spki,
//! which only come with its `_crypto-common` feature (the aws-lc-rs and
//! RustCrypto back ends). The fork has neither back end, so this reader takes
//! their place. With it the DTLS 1.3 scheme-curve check (RFC 8446
//! section 4.4.3) runs in every build, and the ring provider gets the key to
//! check signatures with.
//!
//! The reader walks only as far as the subject public key. It does not check
//! the signature, the dates or the names of the certificate: WebRTC trusts a
//! certificate by its fingerprint, not by a chain.

use crate::types::NamedGroup;
use crate::{CertificateError, CryptoError};

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const VERSION_TAG: u8 = 0xa0;

/// id-ecPublicKey, 1.2.840.10045.2.1.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// secp256r1, 1.2.840.10045.3.1.7.
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// secp384r1, 1.3.132.0.34.
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// The EC public key in a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcPublicKey<'a> {
    /// The curve of the key.
    pub group: NamedGroup,
    /// The point, as it is in the certificate (uncompressed: `04 || x || y`).
    pub point: &'a [u8],
}

/// Why a certificate key could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bad {
    Parse,
    NotEc,
    MissingCurve,
    InvalidCurve,
    UnsupportedCurve,
    InvalidKey,
}

impl From<Bad> for CertificateError {
    fn from(bad: Bad) -> Self {
        match bad {
            Bad::Parse => CertificateError::ParseFailed,
            Bad::NotEc | Bad::InvalidKey => CertificateError::InvalidSubjectPublicKey,
            Bad::MissingCurve => CertificateError::MissingEcCurveParameter,
            Bad::InvalidCurve => CertificateError::InvalidEcCurveParameter,
            Bad::UnsupportedCurve => CertificateError::UnsupportedEcCurve,
        }
    }
}

impl From<Bad> for CryptoError {
    fn from(bad: Bad) -> Self {
        match bad {
            Bad::Parse => CryptoError::CertificateParseFailed,
            Bad::NotEc => CryptoError::UnsupportedPublicKeyAlgorithm,
            Bad::MissingCurve => CryptoError::MissingEcCurveParameter,
            Bad::InvalidCurve => CryptoError::InvalidEcCurveParameter,
            Bad::UnsupportedCurve => CryptoError::UnsupportedEcCurve,
            Bad::InvalidKey => CryptoError::InvalidSubjectPublicKey,
        }
    }
}

/// Extract the EC curve ([`NamedGroup`]) from a DER-encoded X.509 certificate.
///
/// Used by DTLS 1.3 to verify that the [`SignatureScheme`](crate::types::SignatureScheme)
/// in `CertificateVerify` is consistent with the peer's certificate key.
pub fn cert_named_group(cert_der: &[u8]) -> Result<NamedGroup, CertificateError> {
    Ok(read_key(cert_der)?.group)
}

/// The EC public key (P-256 or P-384) of a DER-encoded X.509 certificate.
pub fn ec_public_key(cert_der: &[u8]) -> Result<EcPublicKey<'_>, CryptoError> {
    Ok(read_key(cert_der)?)
}

fn read_key(cert: &[u8]) -> Result<EcPublicKey<'_>, Bad> {
    let parse = |()| Bad::Parse;
    let mut input = cert;
    let mut c = read(&mut input, SEQUENCE).map_err(parse)?;
    if !input.is_empty() {
        return Err(Bad::Parse);
    }
    let mut tbs = read(&mut c, SEQUENCE).map_err(parse)?;
    if tbs.first() == Some(&VERSION_TAG) {
        read(&mut tbs, VERSION_TAG).map_err(parse)?;
    }
    read(&mut tbs, INTEGER).map_err(parse)?; // serial
    read(&mut tbs, SEQUENCE).map_err(parse)?; // signature algorithm
    read(&mut tbs, SEQUENCE).map_err(parse)?; // issuer
    read(&mut tbs, SEQUENCE).map_err(parse)?; // validity
    read(&mut tbs, SEQUENCE).map_err(parse)?; // subject
    let mut spki = read(&mut tbs, SEQUENCE).map_err(parse)?;
    let mut alg = read(&mut spki, SEQUENCE).map_err(parse)?;
    if read(&mut alg, OID).map_err(parse)? != OID_EC_PUBLIC_KEY {
        return Err(Bad::NotEc);
    }
    if alg.is_empty() {
        return Err(Bad::MissingCurve);
    }
    let curve = read(&mut alg, OID).map_err(|()| Bad::InvalidCurve)?;
    let group = match curve {
        OID_P256 => NamedGroup::Secp256r1,
        OID_P384 => NamedGroup::Secp384r1,
        _ => return Err(Bad::UnsupportedCurve),
    };
    match read(&mut spki, BIT_STRING).map_err(parse)? {
        // No unused bits, and a point.
        [0, point @ ..] if !point.is_empty() => Ok(EcPublicKey { group, point }),
        _ => Err(Bad::InvalidKey),
    }
}

/// Takes one DER value with this tag from the front, and gives its body.
/// Short and long lengths up to 3 bytes, in their shortest form; no
/// indefinite length.
fn read<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], ()> {
    let [t, first, rest @ ..] = *input else {
        return Err(());
    };
    if *t != tag {
        return Err(());
    }
    let (len, rest) = match *first {
        n if n < 0x80 => (usize::from(n), rest),
        0x81 => match rest {
            [n, rest @ ..] if *n >= 0x80 => (usize::from(*n), rest),
            _ => return Err(()),
        },
        0x82 => match rest {
            [a, b, rest @ ..] if *a != 0 => ((usize::from(*a) << 8) | usize::from(*b), rest),
            _ => return Err(()),
        },
        0x83 => match rest {
            [a, b, c, rest @ ..] if *a != 0 => (
                (usize::from(*a) << 16) | (usize::from(*b) << 8) | usize::from(*c),
                rest,
            ),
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

    const P256: &[u8] = include_bytes!("validation/p256_cert.der");
    const P384: &[u8] = include_bytes!("validation/p384_cert.der");

    #[test]
    fn reads_the_curve() {
        assert_eq!(cert_named_group(P256), Ok(NamedGroup::Secp256r1));
        assert_eq!(cert_named_group(P384), Ok(NamedGroup::Secp384r1));
    }

    #[test]
    fn reads_the_point() {
        let key = ec_public_key(P256).unwrap();
        assert_eq!((key.point.len(), key.point[0]), (65, 4));
        let key = ec_public_key(P384).unwrap();
        assert_eq!((key.point.len(), key.point[0]), (97, 4));
    }

    #[test]
    fn cut_or_long_input_is_refused() {
        for cert in [P256, P384] {
            for n in 0..cert.len() {
                assert!(cert_named_group(&cert[..n]).is_err(), "cut at {n}");
                assert!(ec_public_key(&cert[..n]).is_err(), "cut at {n}");
            }
            let mut long = cert.to_vec();
            long.push(0);
            assert!(cert_named_group(&long).is_err());
        }
    }

    #[test]
    fn another_curve_is_refused() {
        // The P-384 certificate with the curve OID changed to secp256k1
        // (1.3.132.0.10), which has the same length.
        let mut cert = P384.to_vec();
        let at = cert
            .windows(OID_P384.len())
            .position(|w| w == OID_P384)
            .unwrap();
        cert[at + 4] = 0x0a;
        assert_eq!(
            cert_named_group(&cert),
            Err(CertificateError::UnsupportedEcCurve)
        );
        assert_eq!(ec_public_key(&cert), Err(CryptoError::UnsupportedEcCurve));
    }
}
