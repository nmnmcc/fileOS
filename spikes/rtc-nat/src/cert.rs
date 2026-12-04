// SPDX-License-Identifier: AGPL-3.0-only

//! A DTLS certificate made from the node's ed25519 seed.
//!
//! The key is ECDSA P-256: browsers and dimpl both take it, and neither takes
//! an ed25519 certificate. Key, serial and dates all come from the seed, so the
//! same seed gives the same certificate and the same fingerprint every time.

use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use hkdf::Hkdf;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};
use str0m::config::DtlsCert;
use x509_cert::TbsCertificate;
use x509_cert::builder::{Builder, CertificateBuilder, profile::BuilderProfile};
use x509_cert::der::Encode;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::{Time, Validity};

pub fn dtls_cert(seed: &[u8; 32]) -> DtlsCert {
    let hk = Hkdf::<Sha256>::new(Some(b"fileos dtls key v1"), seed);
    let mut counter = 0u8;
    let key = loop {
        let mut okm = [0u8; 32];
        hk.expand(&[counter], &mut okm)
            .expect("32 bytes is a good length");
        if let Ok(k) = SigningKey::from_slice(&okm) {
            break k;
        }
        counter += 1;
    };
    let spki = SubjectPublicKeyInfo::from_key(key.verifying_key()).expect("a P-256 key");
    // Firefox wants serials to be different on different certificates.
    let h: [u8; 32] = Sha256::digest(spki.to_der().expect("der")).into();
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s[0] &= 0x7f;
    let serial = SerialNumber::new(&s).expect("16 bytes");
    // WebRTC does not check the dates; the fingerprint is what counts.
    let t0 = Time::try_from(UNIX_EPOCH + Duration::from_secs(1_767_225_600)).expect("2026");
    let t1 = Time::try_from(UNIX_EPOCH + Duration::from_secs(4_102_444_800)).expect("2100");
    let prof = Plain(Name::from_str("CN=fileos").expect("name"));
    let b = CertificateBuilder::new(prof, serial, Validity::new(t0, t1), spki).expect("builder");
    let cert = b.build::<_, DerSignature>(&key).expect("sign");
    DtlsCert {
        certificate: cert.to_der().expect("der"),
        private_key: key.to_pkcs8_der().expect("pkcs8").as_bytes().to_vec(),
    }
}

/// A self-signed certificate with no extensions, like the ones browsers make
/// for WebRTC. A CA profile (as x509-cert's `cabf::Root`) is wrong here: its
/// keyUsage has no digitalSignature, and BoringSSL (Chrome, Safari) then ends
/// DTLS with KEY_USAGE_BIT_INCORRECT (found in this spike).
struct Plain(Name);

impl BuilderProfile for Plain {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.0.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// SHA-256 of the certificate: what `a=fingerprint:sha-256` carries.
pub fn fingerprint(cert: &DtlsCert) -> [u8; 32] {
    Sha256::digest(&cert.certificate).into()
}
