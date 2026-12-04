// SPDX-License-Identifier: AGPL-3.0-only

//! The str0m crypto provider on ring: DTLS with our own dimpl provider on
//! ring, SHA-1, SHA-256 and HMAC-SHA1 from ring, and SRTP from ring (AES-GCM)
//! and the small `aes` crate (one AES block, for AES-CM and the SRTP key
//! steps). ring has no AES-CTR and no single AES block.
//!
//! Data channels use no SRTP, but str0m still makes the SRTP keys after
//! every DTLS handshake, so the SRTP part must work.

mod cert;
mod dimpl_provider;

use std::sync::Arc;
use std::time::Instant;

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
pub use cert::{dtls_cert_from_pkcs8, new_dtls_cert};
pub use dimpl_provider::provider as dimpl_provider;
use ring::aead::{self, AES_128_GCM, AES_256_GCM, LessSafeKey, UnboundKey};
use ring::{digest, hmac};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::crypto::dtls::{DtlsInstance, DtlsProvider};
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
struct Srtp;

impl Sha1Provider for S1 {
    fn sha1(&self, d: &[u8]) -> [u8; 20] {
        let h = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, d);
        h.as_ref().try_into().expect("20 bytes")
    }
}

impl Sha256Provider for S256 {
    fn sha256(&self, d: &[u8]) -> [u8; 32] {
        let h = digest::digest(&digest::SHA256, d);
        h.as_ref().try_into().expect("32 bytes")
    }
}

impl Sha1HmacProvider for H1 {
    fn sha1_hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
        let mut c =
            hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key));
        for p in parts {
            c.update(p);
        }
        c.sign().as_ref().try_into().expect("20 bytes")
    }
}

impl DtlsProvider for Dtls {
    // fileOS always gives its own certificate.
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let mut b = dimpl::Config::builder()
            // ICE has already checked the return path.
            .use_server_cookie(false)
            .with_crypto_provider(dimpl_provider::provider());
        if let Some(mtu) = mtu {
            b = b.mtu(mtu);
        }
        let cfg = Arc::new(b.build().map_err(|e| CryptoError::Other(e.to_string()))?);
        crate::dtls::new_instance(cfg, cert, now, version)
    }
}

/// The str0m crypto provider on ring.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        srtp_provider: &Srtp,
        sha1_hmac_provider: &H1,
        sha1_provider: &S1,
        sha256_provider: &S256,
        dtls_provider: &Dtls,
    }
}

// ---------------------------------------------------------------------------
// SRTP
// ---------------------------------------------------------------------------

/// AES-128 in counter mode, one block at a time with the `aes` crate.
struct Cm(aes::Aes128);

impl std::fmt::Debug for Cm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cm")
    }
}

impl Aes128CmSha1_80Cipher for Cm {
    fn encrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let mut counter = u128::from_be_bytes(*iv);
        for (i, chunk) in input.chunks(16).enumerate() {
            let mut block = Array::from(counter.to_be_bytes());
            self.0.encrypt_block(&mut block);
            for (j, b) in chunk.iter().enumerate() {
                output[i * 16 + j] = b ^ block[j];
            }
            counter = counter.wrapping_add(1);
        }
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.encrypt(iv, input, output)
    }
}

/// AES-GCM for SRTP, with ring.
struct Gcm(LessSafeKey);

impl std::fmt::Debug for Gcm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gcm")
    }
}

impl Gcm {
    fn new(alg: &'static aead::Algorithm, key: &[u8]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(alg, key).expect("the key length fits the algorithm"),
        ))
    }

    fn seal(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let n = input.len();
        output[..n].copy_from_slice(input);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(*iv),
                aead::Aad::from(aad),
                &mut output[..n],
            )
            .map_err(|_| CryptoError::Other("AES-GCM encrypt failed".into()))?;
        output[n..n + tag.as_ref().len()].copy_from_slice(tag.as_ref());
        Ok(())
    }

    fn open(
        &self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let aad = aads.concat();
        let mut buf = input.to_vec();
        let plain = self
            .0
            .open_in_place(
                aead::Nonce::assume_unique_for_key(*iv),
                aead::Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| CryptoError::Other("AES-GCM decrypt failed".into()))?;
        output[..plain.len()].copy_from_slice(plain);
        Ok(plain.len())
    }
}

impl AeadAes128GcmCipher for Gcm {
    fn encrypt(
        &mut self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.seal(iv, aad, input, output)
    }
    fn decrypt(
        &mut self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open(iv, aads, input, output)
    }
}

impl AeadAes256GcmCipher for Gcm {
    fn encrypt(
        &mut self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.seal(iv, aad, input, output)
    }
    fn decrypt(
        &mut self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open(iv, aads, input, output)
    }
}

impl SupportedAes128CmSha1_80 for Srtp {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(Cm(aes::Aes128::new(&key.into())))
    }
}

impl SupportedAeadAes128Gcm for Srtp {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(Gcm::new(&AES_128_GCM, &key))
    }
}

impl SupportedAeadAes256Gcm for Srtp {
    fn create_cipher(&self, key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(Gcm::new(&AES_256_GCM, &key))
    }
}

impl SrtpProvider for Srtp {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &Srtp
    }
    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &Srtp
    }
    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &Srtp
    }

    // The same output as the RustCrypto provider: the block, then the block
    // of PKCS#7 padding (str0m asks for 32 bytes).
    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let c = aes::Aes128::new(key.try_into().expect("a 16-byte AES key"));
        ecb_round(|b| c.encrypt_block(b), input, output);
    }

    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        let c = aes::Aes256::new(key.try_into().expect("a 32-byte AES key"));
        ecb_round(|b| c.encrypt_block(b), input, output);
    }
}

fn ecb_round(
    enc: impl Fn(&mut Array<u8, aes::cipher::consts::U16>),
    input: &[u8],
    output: &mut [u8],
) {
    assert!(input.len() == 16 && output.len() >= 32);
    let mut b1 = Array::try_from(input).expect("16 bytes");
    enc(&mut b1);
    output[..16].copy_from_slice(&b1);
    let mut b2 = Array::from([0x10u8; 16]);
    enc(&mut b2);
    output[16..32].copy_from_slice(&b2);
}
