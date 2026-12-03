// SPDX-License-Identifier: AGPL-3.0-only

//! Keys that follow dirs, and the ciphers under them.
//!
//! - Each **epoch** of a log has a random root key: the key of its top dir.
//! - Each other **dir** has a random key in each epoch, kept **wrapped** with
//!   the key of the dir it is in. Whoever has the key of a dir can open the
//!   keys of every dir under it, but not of the dirs above it or beside it
//!   (as in Cryptree). Moving a dir wraps only its own key again.
//! - Each file has a random **data key**. Its chunks are encrypted with it
//!   (XChaCha20-Poly1305), and it is kept wrapped with the key of the dir
//!   the file is in.
//! - A wrap says whose key it holds, and it has a public **commitment** to
//!   the key. Only the act that makes a key (the `Create` of the file or
//!   dir, a `Change` of a file, or the `Keys` act that starts an epoch)
//!   says what the key is; every other wrap must have the same commitment.
//! - Keys go to each device with **HPKE** (RFC 9180: DHKEM X25519 with
//!   HKDF-SHA256, and ChaCha20-Poly1305), to a recipient key of the device.
//!
//! Nothing here has a source of randomness of its own: [`Random`] is made
//! from a seed that the caller gives, so the simulation is the same every
//! time.

use std::convert::Infallible;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fileos_core::{Bytes, PublicKey, SecretKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use serde::{Deserialize, Serialize};

use crate::entry::Id;

/// A secret key of 32 bytes.
pub type Key = [u8; 32];

/// The HPKE suite: ChaCha20-Poly1305 and HKDF-SHA256, with DHKEM X25519.
type HpkeAead = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;

/// Random bytes from a secret seed: BLAKE3 in keyed mode over a counter.
#[derive(Clone)]
pub struct Random {
    seed: Key,
    counter: u64,
}

impl std::fmt::Debug for Random {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Random")
    }
}

impl Random {
    pub fn new(seed: Key) -> Self {
        Self { seed, counter: 0 }
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        let mut reader = blake3::Hasher::new_keyed(&self.seed)
            .update(&self.counter.to_le_bytes())
            .finalize_xof();
        reader.fill(out);
        self.counter += 1;
    }

    pub fn key(&mut self) -> Key {
        let mut key = [0; 32];
        self.fill(&mut key);
        key
    }
}

impl hpke::rand_core::TryRng for Random {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for Random {}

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

/// What a wrapped key is the key of. It is in the associated data of the
/// wrap, so a wrap cannot be copied to another file or dir.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub enum For {
    /// The file or dir with this ID.
    Node(Id),
    /// The file or dir that an [`Act::Create`](crate::entry::Act::Create)
    /// by this author makes. Its ID is not known before the entry is signed.
    New(PublicKey),
}

/// A key (the key of a dir, or the data key of a file), wrapped with the
/// key of a dir in an epoch.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Wrapped {
    pub epoch: fileos_core::Hash,
    /// The dir whose key wraps it.
    pub dir: Id,
    /// The file or dir it is the key of.
    pub to: For,
    /// The commitment to the key (see [`commit`]). It is public, so every
    /// node can check, with no keys, that two wraps hold the same key.
    pub commit: fileos_core::Hash,
    pub nonce: Bytes,
    pub sealed: Bytes,
    /// Kept only in memory: when `dir` names a dir made in the same entry
    /// (see [`Id::this_entry`]), the state puts its full ID in `dir`, and
    /// this is the `dir` that the wrap was made with.
    #[serde(skip)]
    pub made_with: Option<Id>,
}

impl Wrapped {
    /// This wrap of the key of `child`, with a dir of the same entry named
    /// by its full ID, as the state keeps it.
    #[must_use]
    pub fn in_entry_of(&self, child: Id) -> Self {
        let mut w = self.clone();
        if w.dir.is_this_entry() {
            w.made_with = Some(w.dir);
            w.dir = w.dir.in_entry(child.entry);
        }
        w
    }

    /// This wrap as it is written, for a summary.
    #[must_use]
    pub fn as_written(&self) -> Self {
        let mut w = self.clone();
        if let Some(dir) = w.made_with.take() {
            w.dir = dir;
        }
        w
    }
}

/// The public commitment to a key: a BLAKE3 hash of it, with its own
/// purpose. It shows nothing about the key.
pub fn commit(key: &Key) -> fileos_core::Hash {
    fileos_core::Hash(blake3::derive_key("fileOS key commit", key))
}

fn wrap_aad(epoch: &fileos_core::Hash, dir: &Id, to: &For) -> Vec<u8> {
    fileos_core::encode(&("fileOS wrapped key", epoch, dir, to))
}

/// Wraps `key`, the key of `to`, with `kek`, the key of the dir `dir` in
/// `epoch`.
pub fn wrap(
    kek: &Key,
    epoch: fileos_core::Hash,
    dir: Id,
    to: For,
    key: &Key,
    random: &mut Random,
) -> Wrapped {
    let mut nonce = [0; 24];
    random.fill(&mut nonce);
    Wrapped {
        epoch,
        dir,
        to,
        commit: commit(key),
        nonce: Bytes(nonce.to_vec()),
        sealed: Bytes(seal(kek, &nonce, key, &wrap_aad(&epoch, &dir, &to))),
        made_with: None,
    }
}

/// Unwraps a key with `kek`, the key of its dir in its epoch. `None` also
/// when the key is not the one its commitment says.
pub fn unwrap(kek: &Key, wrapped: &Wrapped) -> Option<Key> {
    let nonce: [u8; 24] = wrapped.nonce.0.as_slice().try_into().ok()?;
    let key = open(
        kek,
        &nonce,
        &wrapped.sealed.0,
        &wrap_aad(
            &wrapped.epoch,
            &wrapped.made_with.unwrap_or(wrapped.dir),
            &wrapped.to,
        ),
    )?;
    let key: Key = key.try_into().ok()?;
    (commit(&key) == wrapped.commit).then_some(key)
}

/// A key pair that a device uses only to get keys (an HPKE recipient key).
///
/// The device changes it from time to time and destroys the old secret, so
/// keys sealed to an old one cannot be opened if the device is stolen later.
#[derive(Clone)]
pub struct Recipient {
    /// The X25519 public key.
    pub public: Key,
    secret: Key,
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Recipient({:02x?})", &self.public[..4])
    }
}

impl Recipient {
    /// Makes a new key pair.
    pub fn new(random: &mut Random) -> Self {
        Self::from_secret(random.key())
    }

    /// The key pair whose secret was kept, as [`Recipient::secret`] gives.
    ///
    /// # Panics
    ///
    /// Never: every 32 bytes are good keying material.
    pub fn from_secret(ikm: Key) -> Self {
        let (sk, pk) = X25519HkdfSha256::derive_keypair(&ikm);
        let _ = sk;
        Self {
            public: pk.to_bytes().into(),
            secret: ikm,
        }
    }

    /// The bytes to keep, to make the same key pair again.
    pub fn secret(&self) -> Key {
        self.secret
    }

    fn private(&self) -> <X25519HkdfSha256 as hpke::Kem>::PrivateKey {
        X25519HkdfSha256::derive_keypair(&self.secret).0
    }
}

/// Seals `plaintext` to the recipient key `to` (an X25519 public key).
pub fn seal_to_recipient(
    to: &Key,
    info: &[u8],
    plaintext: &[u8],
    random: &mut Random,
) -> Option<(Bytes, Bytes)> {
    let pk = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(to).ok()?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<HpkeAead, Kdf, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        b"",
        random,
    )
    .ok()?;
    Some((Bytes(enc.to_bytes().to_vec()), Bytes(ct)))
}

/// Opens what [`seal_to_recipient`] sealed to `me`.
pub fn open_with_recipient(me: &Recipient, info: &[u8], enc: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let enc = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<HpkeAead, Kdf, X25519HkdfSha256>(
        &OpModeR::Base,
        &me.private(),
        &enc,
        info,
        ct,
        b"",
    )
    .ok()
}

/// Seals `plaintext` to the device key `to` with HPKE. Gives back the
/// encapsulated key and the ciphertext. `None` when `to` is not a key.
pub fn seal_to(
    to: PublicKey,
    info: &[u8],
    plaintext: &[u8],
    random: &mut Random,
) -> Option<(Bytes, Bytes)> {
    let pk = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&to.x25519()?).ok()?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<HpkeAead, Kdf, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        b"",
        random,
    )
    .ok()?;
    Some((Bytes(enc.to_bytes().to_vec()), Bytes(ct)))
}

/// Opens what [`seal_to`] sealed to `me`.
pub fn open_with(me: &SecretKey, info: &[u8], enc: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let sk = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&me.x25519()).ok()?;
    let enc = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<HpkeAead, Kdf, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        ct,
        b"",
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_and_hpke() {
        let mut random = Random::new([1; 32]);
        let kek = random.key();
        let dk = random.key();
        let epoch = fileos_core::Hash::of(b"e");
        let dir = Id {
            entry: fileos_core::Hash::of(b"d"),
            index: 1,
        };
        let w = wrap(&kek, epoch, dir, For::Node(dir), &dk, &mut random);
        assert_eq!(unwrap(&kek, &w), Some(dk));
        assert_eq!(unwrap(&random.key(), &w), None);
        let mut moved = w.clone();
        moved.dir.index = 2;
        assert_eq!(unwrap(&kek, &moved), None, "the dir is bound to the wrap");
        let mut copied = w.clone();
        copied.to = For::Node(moved.dir);
        assert_eq!(unwrap(&kek, &copied), None, "the key's file is bound too");
        let mut other = w.clone();
        other.commit = commit(&kek);
        assert_eq!(unwrap(&kek, &other), None, "the commitment is checked");

        let me = SecretKey::from_seed(&[3; 32]);
        let (enc, ct) = seal_to(me.public(), b"info", b"secret", &mut random).unwrap();
        assert_eq!(
            open_with(&me, b"info", &enc.0, &ct.0).as_deref(),
            Some(&b"secret"[..])
        );
        let r = Recipient::new(&mut random);
        let (enc, ct) = seal_to_recipient(&r.public, b"i", b"k", &mut random).unwrap();
        let again = Recipient::from_secret(r.secret());
        assert_eq!(
            open_with_recipient(&again, b"i", &enc.0, &ct.0).as_deref(),
            Some(&b"k"[..])
        );
        let other_r = Recipient::new(&mut random);
        assert_eq!(open_with_recipient(&other_r, b"i", &enc.0, &ct.0), None);
        let other = SecretKey::from_seed(&[4; 32]);
        assert_eq!(open_with(&other, b"info", &enc.0, &ct.0), None);
        assert_eq!(open_with(&me, b"other", &enc.0, &ct.0), None);
    }
}
