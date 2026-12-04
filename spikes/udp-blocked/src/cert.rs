// SPDX-License-Identifier: AGPL-3.0-only

// A DTLS certificate (ECDSA P-256, the kind browsers and dimpl both take),
// made from the node's ed25519 seed, so the fingerprint stays the same.
use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use hkdf::Hkdf;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use sha2::Sha256;
use str0m::config::DtlsCert;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::Encode;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfo;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::{Time, Validity};

/// The same as `dtls_cert_from_node_seed`, kept per thread (fuzzing makes
/// many peers and the ECDSA signing is the slow part).
pub fn cached(seed: u8) -> DtlsCert {
    thread_local! {
        static C: std::cell::RefCell<std::collections::HashMap<u8, DtlsCert>> = Default::default();
    }
    C.with(|c| {
        c.borrow_mut()
            .entry(seed)
            .or_insert_with(|| dtls_cert_from_node_seed(&[seed; 32]))
            .clone()
    })
}

pub fn dtls_cert_from_node_seed(seed: &[u8; 32]) -> DtlsCert {
    let hk = Hkdf::<Sha256>::new(Some(b"fileos dtls key v1"), seed);
    let mut ctr = 0u8;
    let key = loop {
        let mut okm = [0u8; 32];
        hk.expand(&[ctr], &mut okm).unwrap();
        if let Ok(k) = SigningKey::from_slice(&okm) {
            break k;
        }
        ctr += 1;
    };
    let spki = SubjectPublicKeyInfo::from_key(key.verifying_key()).unwrap();
    // Browsers and str0m do not check validity dates of a WebRTC certificate;
    // the fingerprint is what counts. Firefox wants serials to differ.
    // Serial and dates come from the key too, so the same seed always gives
    // the same certificate and the same fingerprint.
    let h: [u8; 32] = <Sha256 as sha2::Digest>::digest(spki.to_der().unwrap()).into();
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s[0] &= 0x7f;
    let serial = SerialNumber::new(&s).unwrap();
    let t0 = Time::try_from(UNIX_EPOCH + Duration::from_secs(1_767_225_600)).unwrap(); // 2026-01-01
    let t1 = Time::try_from(UNIX_EPOCH + Duration::from_secs(4_102_444_800)).unwrap(); // 2100-01-01
    let validity = Validity::new(t0, t1);
    let subject = Name::from_str("CN=fileos").unwrap();
    let b = CertificateBuilder::new(WebRtc(subject), serial, validity, spki).unwrap();
    let cert = b.build::<_, DerSignature>(&key).unwrap();
    DtlsCert {
        certificate: cert.to_der().unwrap(),
        private_key: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    }
}

/// A self-signed certificate with no extensions, like the ones browsers make
/// for WebRTC. The earlier probe used `profile::cabf::Root`: its key usage
/// (keyCertSign and cRLSign, no digitalSignature) makes BoringSSL in Chrome
/// and Safari stop the handshake with KEY_USAGE_BIT_INCORRECT. Firefox (NSS)
/// did not mind.
struct WebRtc(Name);

impl BuilderProfile for WebRtc {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.0.clone()
    }
    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        _: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}
