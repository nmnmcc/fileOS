// SPDX-License-Identifier: MIT OR Apache-2.0
//
// A dimpl crypto provider on ring. It is a port of dimpl 0.9.0
// src/crypto/aws_lc_rs/*.rs (by Martin Algesten and the dimpl authors, under
// MIT OR Apache-2.0) from aws-lc-rs to ring, whose API is almost the same.
//
// What changed against the aws-lc-rs provider:
// - No PSK_AES128_CCM_8 suite: ring has no CCM, and WebRTC does not use PSK.
// - No SEC1 or PEM private keys: fileOS always gives PKCS#8 DER.
// - The certificate is read with the small DER reader in cert.rs, not with
//   x509-cert, so der, spki and x509-cert are not needed.
// - The DTLS 1.3 record number mask is one AES block, from the small `aes`
//   crate: ring has no single AES block. ring's QUIC header protection key
//   gives only the first 5 bytes, and dimpl's provider check wants all 16
//   for AES (it failed with "encrypt_sn produced wrong mask"). For ChaCha20
//   the 5 bytes of ring's QUIC key are what dimpl checks.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use dimpl::crypto::{
    Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider, Dtls12CipherSuite, Dtls13CipherSuite,
    HashAlgorithm, HashContext, HashProvider, HmacProvider, KeyProvider, NamedGroup, Nonce,
    SecureRandom, SignatureAlgorithm, SignatureVerifier, SigningKey, SupportedDtls12CipherSuite,
    SupportedDtls13CipherSuite, SupportedKxGroup, TmpBuf, check_verify_scheme,
};
use dimpl::{CryptoError, CryptoOperation};
use ring::aead::quic::{self, HeaderProtectionKey};
use ring::aead::{self, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305, LessSafeKey, UnboundKey};
use ring::agreement::{self, ECDH_P256, ECDH_P384, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair};
use ring::{digest, hmac};

/// The dimpl crypto provider on ring.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: ALL_KX_GROUPS,
        signature_verification: &Verifier,
        key_provider: &Keys,
        secure_random: &Random,
        hash_provider: &Hashes,
        hmac_provider: &Hmacs,
        cipher_suites: ALL_CIPHER_SUITES,
        dtls13_cipher_suites: ALL_DTLS13_CIPHER_SUITES,
    }
}

// ---------------------------------------------------------------------------
// Random, hashes, HMAC
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        use ring::rand::SecureRandom as _;
        SystemRandom::new()
            .fill(buf)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}

struct Hash(digest::Context);

impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hash")
    }
}

impl HashContext for Hash {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn clone_and_finalize(&self, out: &mut Buf) {
        let d = self.0.clone().finish();
        out.clear();
        out.extend_from_slice(d.as_ref());
    }
}

#[derive(Debug)]
struct Hashes;

impl HashProvider for Hashes {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Box<dyn HashContext> {
        let alg = match algorithm {
            HashAlgorithm::SHA256 => &digest::SHA256,
            HashAlgorithm::SHA384 => &digest::SHA384,
            // The same as the aws-lc-rs provider: dimpl only asks for these.
            _ => panic!("hash {algorithm:?} is not supported"),
        };
        Box::new(Hash(digest::Context::new(alg)))
    }
}

#[derive(Debug)]
struct Hmacs;

impl HmacProvider for Hmacs {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let alg = match hash {
            HashAlgorithm::SHA256 => hmac::HMAC_SHA256,
            HashAlgorithm::SHA384 => hmac::HMAC_SHA384,
            _ => return Err(CryptoError::UnsupportedHmacHash(hash)),
        };
        let tag = hmac::sign(&hmac::Key::new(alg, key), data);
        let len = tag.as_ref().len();
        out[..len].copy_from_slice(tag.as_ref());
        Ok(len)
    }
}

// ---------------------------------------------------------------------------
// AEAD ciphers
// ---------------------------------------------------------------------------

struct Aead(LessSafeKey);

impl std::fmt::Debug for Aead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Aead")
    }
}

impl Aead {
    fn gcm(key: &[u8]) -> Result<Self, CryptoError> {
        let alg = match key.len() {
            16 => &AES_128_GCM,
            32 => &AES_256_GCM,
            n => {
                return Err(CryptoError::InvalidAesGcmKeySize {
                    actual: u16::try_from(n).unwrap_or(u16::MAX),
                });
            }
        };
        Self::new(alg, key)
    }

    fn chacha(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 32 {
            return Err(CryptoError::InvalidChacha20Poly1305KeySize {
                actual: u16::try_from(key.len()).unwrap_or(u16::MAX),
            });
        }
        Self::new(&CHACHA20_POLY1305, key)
    }

    fn new(alg: &'static aead::Algorithm, key: &[u8]) -> Result<Self, CryptoError> {
        let k = UnboundKey::new(alg, key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CreateCipher))?;
        Ok(Self(LessSafeKey::new(k)))
    }
}

impl Cipher for Aead {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let n = aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| CryptoError::InvalidNonce)?;
        self.0
            .seal_in_place_append_tag(n, aead::Aad::from(&aad[..]), plaintext)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Encrypt))
    }

    fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        if ciphertext.len() < 16 {
            return Err(CryptoError::CiphertextTooShort {
                minimum: 16,
                actual: ciphertext.len() as u8,
            });
        }
        let n = aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| CryptoError::InvalidNonce)?;
        let len = self
            .0
            .open_in_place(n, aead::Aad::from(&aad[..]), ciphertext.as_mut())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Decrypt))?
            .len();
        ciphertext.truncate(len);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DTLS 1.2 cipher suites
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Suite12 {
    suite: Dtls12CipherSuite,
    hash: HashAlgorithm,
    key_len: usize,
    fixed_iv_len: usize,
    explicit_nonce_len: usize,
    chacha: bool,
}

impl SupportedDtls12CipherSuite for Suite12 {
    fn suite(&self) -> Dtls12CipherSuite {
        self.suite
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash
    }
    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, self.key_len, self.fixed_iv_len)
    }
    fn explicit_nonce_len(&self) -> usize {
        self.explicit_nonce_len
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(if self.chacha {
            Aead::chacha(key)?
        } else {
            Aead::gcm(key)?
        }))
    }
}

static AES_128_GCM_SHA256: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
    hash: HashAlgorithm::SHA256,
    key_len: 16,
    fixed_iv_len: 4,
    explicit_nonce_len: 8,
    chacha: false,
};
static AES_256_GCM_SHA384: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
    hash: HashAlgorithm::SHA384,
    key_len: 32,
    fixed_iv_len: 4,
    explicit_nonce_len: 8,
    chacha: false,
};
static CHACHA20_POLY1305_SHA256: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
    hash: HashAlgorithm::SHA256,
    key_len: 32,
    fixed_iv_len: 12,
    explicit_nonce_len: 0,
    chacha: true,
};

static ALL_CIPHER_SUITES: &[&dyn SupportedDtls12CipherSuite] = &[
    &AES_128_GCM_SHA256,
    &AES_256_GCM_SHA384,
    &CHACHA20_POLY1305_SHA256,
];

// ---------------------------------------------------------------------------
// DTLS 1.3 cipher suites
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Suite13 {
    suite: Dtls13CipherSuite,
    hash: HashAlgorithm,
    key_len: usize,
    chacha: bool,
}

impl SupportedDtls13CipherSuite for Suite13 {
    fn suite(&self) -> Dtls13CipherSuite {
        self.suite
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash
    }
    fn key_len(&self) -> usize {
        self.key_len
    }
    fn iv_len(&self) -> usize {
        12
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(if self.chacha {
            Aead::chacha(key)?
        } else {
            Aead::gcm(key)?
        }))
    }
    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        // dimpl checks the key length before it calls this.
        let mut block = Array::from(*sample);
        match sn_key.len() {
            _ if self.chacha => {
                let hp = HeaderProtectionKey::new(&quic::CHACHA20, sn_key).expect("a 32-byte key");
                let mask = hp.new_mask(sample).expect("a 16-byte sample");
                let mut out = [0u8; 16];
                out[..5].copy_from_slice(&mask);
                return out;
            }
            16 => aes::Aes128::new(sn_key.try_into().expect("16 bytes")).encrypt_block(&mut block),
            _ => aes::Aes256::new(sn_key.try_into().expect("32 bytes")).encrypt_block(&mut block),
        }
        block.into()
    }
}

static TLS13_AES_128_GCM_SHA256: Suite13 = Suite13 {
    suite: Dtls13CipherSuite::AES_128_GCM_SHA256,
    hash: HashAlgorithm::SHA256,
    key_len: 16,
    chacha: false,
};
static TLS13_AES_256_GCM_SHA384: Suite13 = Suite13 {
    suite: Dtls13CipherSuite::AES_256_GCM_SHA384,
    hash: HashAlgorithm::SHA384,
    key_len: 32,
    chacha: false,
};
static TLS13_CHACHA20_POLY1305_SHA256: Suite13 = Suite13 {
    suite: Dtls13CipherSuite::CHACHA20_POLY1305_SHA256,
    hash: HashAlgorithm::SHA256,
    key_len: 32,
    chacha: true,
};

static ALL_DTLS13_CIPHER_SUITES: &[&dyn SupportedDtls13CipherSuite] = &[
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    &TLS13_CHACHA20_POLY1305_SHA256,
];

// ---------------------------------------------------------------------------
// Key exchange
// ---------------------------------------------------------------------------

struct Exchange {
    group: NamedGroup,
    alg: &'static agreement::Algorithm,
    private: EphemeralPrivateKey,
    public: Buf,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let group = self.group;
        // ring refuses a peer key that is not on the curve, and an all-zero
        // X25519 result (RFC 7748, 6.1).
        agreement::agree_ephemeral(
            self.private,
            &UnparsedPublicKey::new(self.alg, peer_pub),
            |secret| {
                out.clear();
                out.extend_from_slice(secret);
            },
        )
        .map_err(|_| CryptoError::InvalidPublicKey(group))
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

#[derive(Debug)]
struct Kx(NamedGroup, &'static agreement::Algorithm);

impl SupportedKxGroup for Kx {
    fn name(&self) -> NamedGroup {
        self.0
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let private = EphemeralPrivateKey::generate(self.1, &SystemRandom::new())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let public = private
            .compute_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        buf.clear();
        buf.extend_from_slice(public.as_ref());
        Ok(Box::new(Exchange {
            group: self.0,
            alg: self.1,
            private,
            public: buf,
        }))
    }
}

static KX_X25519: Kx = Kx(NamedGroup::X25519, &X25519);
static KX_P256: Kx = Kx(NamedGroup::Secp256r1, &ECDH_P256);
static KX_P384: Kx = Kx(NamedGroup::Secp384r1, &ECDH_P384);

static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[&KX_X25519, &KX_P256, &KX_P384];

// ---------------------------------------------------------------------------
// Signing and checking signatures
// ---------------------------------------------------------------------------

struct Key {
    pair: EcdsaKeyPair,
    hash: HashAlgorithm,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

impl SigningKey for Key {
    fn sign(
        &mut self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        buf: &mut Buf,
    ) -> Result<(), CryptoError> {
        if hash_alg != self.hash {
            return Err(CryptoError::SigningKeyHashMismatch {
                key_hash: self.hash,
                requested: hash_alg,
            });
        }
        let sig = self
            .pair
            .sign(&SystemRandom::new(), data)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Sign))?;
        buf.clear();
        buf.extend_from_slice(sig.as_ref());
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        // ring fixes the hash when the key is loaded.
        match self.hash {
            HashAlgorithm::SHA384 => &[HashAlgorithm::SHA384],
            _ => &[HashAlgorithm::SHA256],
        }
    }
}

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key_der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        let rng = SystemRandom::new();
        for (alg, hash) in [
            (
                &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                HashAlgorithm::SHA256,
            ),
            (
                &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                HashAlgorithm::SHA384,
            ),
        ] {
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(alg, key_der, &rng) {
                return Ok(Box::new(Key { pair, hash }));
            }
        }
        Err(CryptoError::InvalidPrivateKey)
    }
}

#[derive(Debug)]
struct Verifier;

impl SignatureVerifier for Verifier {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        data: &[u8],
        sig: &[u8],
        hash_alg: HashAlgorithm,
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        if sig_alg != SignatureAlgorithm::ECDSA {
            return Err(CryptoError::UnsupportedSignatureAlgorithm(sig_alg));
        }
        let key = super::cert::ec_public_key(cert_der)?;
        check_verify_scheme(sig_alg, hash_alg, key.group)?;
        let alg: &'static signature::EcdsaVerificationAlgorithm = match (key.group, hash_alg) {
            (NamedGroup::Secp256r1, HashAlgorithm::SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
            (NamedGroup::Secp256r1, HashAlgorithm::SHA384) => &signature::ECDSA_P256_SHA384_ASN1,
            (NamedGroup::Secp384r1, HashAlgorithm::SHA256) => &signature::ECDSA_P384_SHA256_ASN1,
            (NamedGroup::Secp384r1, HashAlgorithm::SHA384) => &signature::ECDSA_P384_SHA384_ASN1,
            (group, hash) => {
                return Err(CryptoError::UnsupportedSignatureVerification {
                    signature: sig_alg,
                    hash,
                    group,
                });
            }
        };
        signature::UnparsedPublicKey::new(alg, key.point)
            .verify(data, sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed {
                signature: sig_alg,
                hash: hash_alg,
                group: key.group,
            })
    }
}
