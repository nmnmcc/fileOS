// SPDX-License-Identifier: AGPL-3.0-only

//! A DTLS certificate (ECDSA P-256, the kind browsers and dimpl both take),
//! made from the node seed with HKDF, so the fingerprint stays the same and
//! nothing has to be saved. p256 signs with RFC 6979, so the signature, and
//! with it the whole certificate, is the same every time.

use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use hkdf::Hkdf;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use sha2::Sha256;
use str0m::config::DtlsCert;
use x509_cert::builder::{Builder, CertificateBuilder, profile};
use x509_cert::der::Encode;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::time::{Time, Validity};

/// Makes the DTLS certificate of a node from its seed.
///
/// # Panics
///
/// Never for a 32-byte seed: every step works on fixed, valid input.
pub fn dtls_cert_from_seed(seed: &[u8; 32]) -> DtlsCert {
    let hk = Hkdf::<Sha256>::new(Some(b"fileos dtls key v1"), seed);
    let mut ctr = 0u8;
    let key = loop {
        let mut okm = [0u8; 32];
        hk.expand(&[ctr], &mut okm)
            .expect("32 bytes is a valid length");
        if let Ok(k) = SigningKey::from_slice(&okm) {
            break k;
        }
        ctr += 1;
    };
    let spki = SubjectPublicKeyInfo::from_key(key.verifying_key()).expect("P-256 key");
    // Firefox wants serials to differ between certificates, so the serial
    // comes from the key. WebRTC does not check the dates.
    let h: [u8; 32] = <Sha256 as sha2::Digest>::digest(spki.to_der().expect("DER")).into();
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s[0] = (s[0] & 0x7f) | 0x40;
    let serial = SerialNumber::new(&s).expect("16 bytes");
    let t0 = Time::try_from(UNIX_EPOCH + Duration::from_secs(1_767_225_600)).expect("2026");
    let t1 = Time::try_from(UNIX_EPOCH + Duration::from_secs(4_102_444_800)).expect("2100");
    let subject = Name::from_str("CN=fileos,O=fileos,C=ZZ").expect("name");
    let prof = profile::cabf::Root::new(false, subject).expect("profile");
    let b = CertificateBuilder::new(prof, serial, Validity::new(t0, t1), spki).expect("builder");
    let cert = b.build::<_, DerSignature>(&key).expect("sign");
    DtlsCert {
        certificate: cert.to_der().expect("DER"),
        private_key: key.to_pkcs8_der().expect("PKCS#8").as_bytes().to_vec(),
    }
}
