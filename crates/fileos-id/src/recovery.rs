// SPDX-License-Identifier: AGPL-3.0-only

//! A recovery key kept on paper.
//!
//! A recovery key is a rotation key of an identity that no device keeps. It
//! is written down as 24 words, with [BIP-39], as many wallets do. The key
//! comes from the words with BIP-39 (PBKDF2 with HMAC-SHA512, no
//! passphrase) and then [SLIP-10] (the ed25519 master key, path `m`). So
//! other tools that know these standards make the same key from the words.
//!
//! The list of words is the English list of BIP-39 (MIT license).
//!
//! [BIP-39]: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
//! [SLIP-10]: https://github.com/satoshilabs/slips/blob/master/slip-0010.md

use fileos_core::{Error, SecretKey};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256, Sha512};

/// The English list of BIP-39: 2048 words, one on each line.
const WORDS: &str = include_str!("bip39-english.txt");

/// The number of words of a recovery key: 256 bits and an 8-bit check.
pub const WORD_COUNT: usize = 24;

fn words() -> impl Iterator<Item = &'static str> {
    WORDS.lines()
}

/// The 24 words for 32 random bytes.
pub fn words_of(entropy: &[u8; 32]) -> String {
    let check = Sha256::digest(entropy)[0];
    let mut bits = entropy.to_vec();
    bits.push(check);
    let list: Vec<&str> = words().collect();
    (0..WORD_COUNT)
        .map(|i| {
            let mut index = 0usize;
            for bit in i * 11..i * 11 + 11 {
                index = (index << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1);
            }
            list[index]
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reads the 24 words back, and checks them. Case and spaces do not count,
/// and the first four letters of a word are enough.
///
/// # Errors
///
/// When a word is not in the list, there are not 24 words, or the check
/// does not match (a word is wrong).
pub fn read_words(text: &str) -> Result<String, Error> {
    let list: Vec<&str> = words().collect();
    let mut found = Vec::new();
    for given in text.split_whitespace() {
        let given = given.to_lowercase();
        let index = list
            .iter()
            .position(|w| *w == given)
            .or_else(|| {
                let mut matches = list
                    .iter()
                    .enumerate()
                    .filter(|(_, w)| given.len() >= 4 && w.starts_with(&given));
                let first = matches.next()?;
                matches.next().is_none().then_some(first.0)
            })
            .ok_or_else(|| Error::invalid(format!("{given:?} is not a recovery word")))?;
        found.push(index);
    }
    if found.len() != WORD_COUNT {
        return Err(Error::invalid(format!(
            "a recovery key has {WORD_COUNT} words, not {}",
            found.len()
        )));
    }
    let mut bits = [0u8; 33];
    for (i, index) in found.iter().enumerate() {
        for b in 0..11 {
            if (index >> (10 - b)) & 1 == 1 {
                let bit = i * 11 + b;
                bits[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
    }
    let entropy: [u8; 32] = bits[..32].try_into().unwrap_or([0; 32]);
    if Sha256::digest(entropy)[0] != bits[32] {
        return Err(Error::invalid(
            "the recovery words do not check: one of them is wrong".into(),
        ));
    }
    Ok(found.iter().map(|i| list[*i]).collect::<Vec<_>>().join(" "))
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The BIP-39 seed of the words: PBKDF2 with HMAC-SHA512, 2048 rounds.
fn bip39_seed(words: &str, passphrase: &str) -> [u8; 64] {
    let salt = format!("mnemonic{passphrase}");
    let mut u = hmac_sha512(words.as_bytes(), &[salt.as_bytes(), &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..2048 {
        u = hmac_sha512(words.as_bytes(), &[&u]);
        for (o, b) in out.iter_mut().zip(u) {
            *o ^= b;
        }
    }
    out
}

/// The SLIP-10 ed25519 master key of a seed.
fn slip10_master(seed: &[u8]) -> SecretKey {
    let i = hmac_sha512(b"ed25519 seed", &[seed]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    SecretKey::from_seed(&key)
}

/// The recovery key that the words give.
///
/// # Errors
///
/// When the words are not good (see [`read_words`]).
pub fn key_of(text: &str) -> Result<SecretKey, Error> {
    let words = read_words(text)?;
    Ok(slip10_master(&bip39_seed(&words, "")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_list_has_2048_words() {
        assert_eq!(words().count(), 2048);
    }

    #[test]
    fn bip39_test_vectors() {
        // From the test vectors of BIP-39 (passphrase "TREZOR").
        let words = words_of(&[0; 32]);
        assert_eq!(words, format!("{}art", "abandon ".repeat(23)));
        assert_eq!(
            hex(&bip39_seed(&words, "TREZOR")),
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
        );
        let words = words_of(&[0x7f; 32]);
        assert_eq!(
            words,
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
             sausage worth useful legal winner thank year wave sausage worth title"
        );
    }

    #[test]
    fn slip10_test_vector() {
        // Test vector 1 for ed25519 of SLIP-10, the master key.
        let seed: Vec<u8> = (0..16).collect();
        let key = slip10_master(&seed);
        assert_eq!(
            hex(&key.seed()),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex(&key.public().0),
            "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed"
        );
    }

    #[test]
    fn words_go_to_a_key_and_back() {
        let entropy = [42u8; 32];
        let words = words_of(&entropy);
        let key = key_of(&words).unwrap();
        // Upper case, more spaces and four letters of each word are enough.
        let short: Vec<String> = words
            .split(' ')
            .map(|w| w.chars().take(4).collect::<String>().to_uppercase())
            .collect();
        assert_eq!(key_of(&short.join("   ")).unwrap().public(), key.public());
        // One wrong word fails the check.
        let mut wrong: Vec<&str> = words.split(' ').collect();
        wrong[3] = if wrong[3] == "zoo" { "abandon" } else { "zoo" };
        key_of(&wrong.join(" ")).unwrap_err();
        key_of("abandon abandon").unwrap_err();
        key_of(&words.replace(words.split(' ').next().unwrap(), "notaword")).unwrap_err();
    }
}
