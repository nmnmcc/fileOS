// SPDX-License-Identifier: AGPL-3.0-only

//! The cipher of content and keys, and the public commitment to a key.
//!
//! Chunks and wrapped keys are encrypted with XChaCha20-Poly1305. How keys
//! are wrapped (under which key, for which file or dir) is part of the data
//! model, not of this crate.
//!
//! Nothing here has a source of randomness of its own: nonces come from the
//! caller.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

/// A secret key of 32 bytes.
pub type Key = [u8; 32];

/// Encrypts with XChaCha20-Poly1305.
///
/// # Panics
///
/// Never: encryption with a key of the right size does not fail.
pub fn seal(key: &Key, nonce: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    cipher
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encryption does not fail")
}

/// Decrypts with XChaCha20-Poly1305. `None` when the key is wrong or the
/// bytes were changed.
pub fn open(key: &Key, nonce: &[u8; 24], ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

/// The public commitment to a key: a BLAKE3 hash of it, with its own
/// purpose. It shows nothing about the key.
pub fn commit(key: &Key) -> fileos_core::Hash {
    fileos_core::Hash(blake3::derive_key("fileOS key commit", key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_bytes_open_only_with_the_same_key_nonce_and_aad() {
        let (key, nonce) = ([5; 32], [6; 24]);
        let sealed = seal(&key, &nonce, b"secret", b"aad");
        assert_eq!(
            open(&key, &nonce, &sealed, b"aad").as_deref(),
            Some(&b"secret"[..])
        );
        assert_eq!(open(&[7; 32], &nonce, &sealed, b"aad"), None);
        assert_eq!(open(&key, &[0; 24], &sealed, b"aad"), None);
        assert_eq!(open(&key, &nonce, &sealed, b"other"), None);
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert_eq!(open(&key, &nonce, &changed, b"aad"), None);
        assert_ne!(commit(&key), commit(&[7; 32]));
        assert_ne!(commit(&key).0, key, "the commitment is not the key");
    }
}
