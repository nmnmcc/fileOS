// SPDX-License-Identifier: AGPL-3.0-only

//! A str0m crypto provider with only RustCrypto in it: dimpl with its
//! `rust-crypto` back end, no aws-lc-rs and no OpenSSL.
//!
//! str0m's own `rust-crypto` feature is not enough: `str0m-rust-crypto` 0.7
//! turns on dimpl's `rcgen` feature, and that turns on `aws-lc-rs`. dimpl then
//! does its AES-GCM with AWS-LC at run time. This was seen in a profile.
//!
//! There is no SRTP cipher here, as fileOS sends no media: those ciphers
//! refuse all work. Only the SRTP key round is real, as str0m calls it.

use std::sync::Arc;
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::crypto::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, ProtocolVersion};
use str0m::crypto::{
    AeadAes128GcmCipher, AeadAes256GcmCipher, Aes128CmSha1_80Cipher, CryptoError, Sha1HmacProvider,
    Sha1Provider, Sha256Provider, SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm,
    SupportedAes128CmSha1_80,
};

#[derive(Debug)]
struct S1;
#[derive(Debug)]
struct H1;
#[derive(Debug)]
struct S256;
#[derive(Debug)]
struct Dtls;
#[derive(Debug)]
struct NoSrtp;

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
        let mut m = <Hmac<Sha1>>::new_from_slice(key).expect("any key size");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }
}

impl SrtpProvider for NoSrtp {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &NoSrtp
    }
    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &NoSrtp
    }
    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &NoSrtp
    }
    // str0m derives SRTP keys after every DTLS handshake, media or not, so
    // these two must work. One AES block, then a PKCS7 padding block.
    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb::<aes::Aes128>(key, input, output)
    }
    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb::<aes::Aes256>(key, input, output)
    }
}

fn ecb<
    C: aes::cipher::BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16> + aes::cipher::KeyInit,
>(
    key: &[u8],
    input: &[u8],
    output: &mut [u8],
) {
    let c = C::new_from_slice(key).expect("an AES key");
    let mut b1 = aes::Block::try_from(&input[..16]).unwrap();
    c.encrypt_block(&mut b1);
    output[..16].copy_from_slice(&b1);
    let mut b2 = aes::Block::from([0x10u8; 16]);
    c.encrypt_block(&mut b2);
    output[16..32].copy_from_slice(&b2);
}

// str0m makes SRTP contexts after every DTLS handshake too. They get
// ciphers that refuse all work, as no media ever comes.
impl SupportedAes128CmSha1_80 for NoSrtp {
    fn create_cipher(&self, _: [u8; 16], _: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(NoSrtp)
    }
}

impl SupportedAeadAes128Gcm for NoSrtp {
    fn create_cipher(&self, _: [u8; 16], _: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(NoSrtp)
    }
}

impl SupportedAeadAes256Gcm for NoSrtp {
    fn create_cipher(&self, _: [u8; 32], _: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(NoSrtp)
    }
}

fn no_media() -> CryptoError {
    CryptoError::Other("no SRTP: fileOS sends no media".into())
}

impl Aes128CmSha1_80Cipher for NoSrtp {
    fn encrypt(&mut self, _: &[u8; 16], _: &[u8], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(no_media())
    }
    fn decrypt(&mut self, _: &[u8; 16], _: &[u8], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(no_media())
    }
}

impl AeadAes128GcmCipher for NoSrtp {
    fn encrypt(
        &mut self,
        _: &[u8; 12],
        _: &[u8],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<(), CryptoError> {
        Err(no_media())
    }
    fn decrypt(
        &mut self,
        _: &[u8; 12],
        _: &[&[u8]],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        Err(no_media())
    }
}

impl AeadAes256GcmCipher for NoSrtp {
    fn encrypt(
        &mut self,
        _: &[u8; 12],
        _: &[u8],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<(), CryptoError> {
        Err(no_media())
    }
    fn decrypt(
        &mut self,
        _: &[u8; 12],
        _: &[&[u8]],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, CryptoError> {
        Err(no_media())
    }
}

impl DtlsProvider for Dtls {
    // The caller always gives a certificate (see `cert`).
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        v: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let mut b = dimpl::Config::builder()
            .use_server_cookie(false)
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider());
        if let Some(mtu) = mtu {
            b = b.mtu(mtu);
        }
        let cfg = Arc::new(b.build().map_err(|e| CryptoError::Other(e.to_string()))?);
        let c = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let d = match v {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(cfg, c, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(cfg, c, now),
            _ => dimpl::Dtls::new_auto(cfg, c, now),
        };
        Ok(Box::new(Inst(d)))
    }
}

struct Inst(dimpl::Dtls);

impl std::fmt::Debug for Inst {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inst")
    }
}

impl DtlsInstance for Inst {
    fn set_active(&mut self, a: bool) {
        self.0.set_active(a)
    }
    fn handle_packet(&mut self, p: &[u8]) -> Result<(), DtlsImplError> {
        self.0.handle_packet(p)
    }
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.0.poll_output(buf)
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.0.handle_timeout(now)
    }
    fn send_application_data(&mut self, d: &[u8]) -> Result<usize, DtlsImplError> {
        self.0.send_application_data(d)
    }
    fn is_active(&self) -> bool {
        self.0.is_active()
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0.protocol_version()
    }
    fn is_closing(&self) -> bool {
        self.0.is_closing()
    }
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.0.close()
    }
}

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        srtp_provider: &NoSrtp,
        sha1_hmac_provider: &H1,
        sha1_provider: &S1,
        sha256_provider: &S256,
        dtls_provider: &Dtls,
    }
}

/// A new ECDSA P-256 certificate (rcgen on ring), the kind browsers take.
pub fn cert() -> DtlsCert {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let c = rcgen::CertificateParams::new(vec!["fileos".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    DtlsCert {
        certificate: c.der().to_vec(),
        private_key: key.serialize_der(),
    }
}
