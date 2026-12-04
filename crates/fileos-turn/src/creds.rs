// SPDX-License-Identifier: AGPL-3.0-only

//! TURN REST credentials, and stateless nonces.
//!
//! The authority mints short-lived credentials and gives them to a
//! browser or a node (in `SignalPayload::Ice`). A TURN server with the
//! same secret checks them with no list of users:
//!
//! - username: `<unix expiry>:<family hash, 8 hex>:<device hash, 8 hex>`
//! - password: base64(HMAC-SHA1(secret, username))
//!
//! This is the form of draft-uberti-behave-turn-rest (coturn's
//! `use-auth-secret`), with the family and device in the name. The family
//! hash is what quotas count by. The long-term key of RFC 8489 is then
//! MD5(username ":" realm ":" password) ([`crate::codec::long_term_key`]).
//!
//! Nonces need no state either: a nonce is a time slot and an HMAC of the
//! slot and the client's address. It is good in its slot and the next
//! one; after that the server answers 438 (Stale Nonce) with a new one.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use ring::hmac;

/// How long one nonce slot is: a nonce is good for 10 to 20 minutes.
pub const NONCE_SLOT_MS: u64 = 600_000;

/// The parts of a REST username.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Username {
    /// When the credentials stop working, in Unix seconds.
    pub expiry: u64,
    /// The first 4 bytes of the family's hash.
    pub family: u32,
    /// The first 4 bytes of the device's hash.
    pub device: u32,
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{:08x}:{:08x}", self.expiry, self.family, self.device)
    }
}

/// Why credentials are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredError {
    /// The username is not in the REST form.
    Format,
    /// The expiry time has passed.
    Expired,
}

impl fmt::Display for CredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CredError::Format => f.write_str("the username is not in the REST form"),
            CredError::Expired => f.write_str("the credentials are too old"),
        }
    }
}

impl std::error::Error for CredError {}

fn hex8(s: &str) -> Option<u32> {
    if s.len() != 8 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

impl FromStr for Username {
    type Err = CredError;

    /// Strict: decimal digits with no sign, and lowercase hex of 8 digits.
    fn from_str(s: &str) -> Result<Username, CredError> {
        let mut parts = s.split(':');
        let (Some(e), Some(f), Some(d), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CredError::Format);
        };
        if e.is_empty() || e.len() > 19 || !e.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CredError::Format);
        }
        Ok(Username {
            expiry: e.parse().map_err(|_err| CredError::Format)?,
            family: hex8(f).ok_or(CredError::Format)?,
            device: hex8(d).ok_or(CredError::Format)?,
        })
    }
}

/// A username and its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creds {
    /// The username.
    pub username: String,
    /// The password.
    pub password: String,
}

/// The password of a username: base64(HMAC-SHA1(secret, username)).
pub fn password(secret: &[u8], username: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    base64(hmac::sign(&key, username.as_bytes()).as_ref())
}

/// Mints credentials for one device of a family, good until `expiry`
/// (Unix seconds).
pub fn mint(secret: &[u8], family: u32, device: u32, expiry: u64) -> Creds {
    let username = Username {
        expiry,
        family,
        device,
    }
    .to_string();
    let password = password(secret, &username);
    Creds { username, password }
}

/// Checks a username at a time (Unix milliseconds), and gives its parts
/// and its password.
///
/// # Errors
///
/// When the username is not in the REST form, or it has expired.
pub fn check(secret: &[u8], username: &str, now_ms: u64) -> Result<(Username, String), CredError> {
    let parsed: Username = username.parse()?;
    if parsed.expiry.saturating_mul(1000) <= now_ms {
        return Err(CredError::Expired);
    }
    Ok((parsed, password(secret, username)))
}

/// Standard base64 with padding.
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// What a nonce check says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceCheck {
    /// The nonce is good.
    Good,
    /// The nonce is old, or not ours, or for another client: answer 438.
    Stale,
}

/// Makes and checks stateless nonces.
pub struct Nonces {
    key: hmac::Key,
}

impl fmt::Debug for Nonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonces")
    }
}

impl Nonces {
    /// Nonces with a key made from the secret (not the secret itself).
    pub fn new(secret: &[u8]) -> Nonces {
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let derived = hmac::sign(&root, b"fileos turn nonce v1");
        Nonces {
            key: hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()),
        }
    }

    fn tag(&self, slot: u64, client: SocketAddr) -> String {
        let ip = match client.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(&slot.to_be_bytes());
        ctx.update(&ip);
        ctx.update(&client.port().to_be_bytes());
        let tag = ctx.sign();
        tag.as_ref()[..12]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A nonce for a client now.
    pub fn make(&self, now_ms: u64, client: SocketAddr) -> String {
        let slot = now_ms / NONCE_SLOT_MS;
        format!("{slot:016x}{}", self.tag(slot, client))
    }

    /// Checks a nonce of a client.
    pub fn check(&self, nonce: &str, now_ms: u64, client: SocketAddr) -> NonceCheck {
        if nonce.len() != 40 || !nonce.is_ascii() {
            return NonceCheck::Stale;
        }
        let Ok(slot) = u64::from_str_radix(&nonce[..16], 16) else {
            return NonceCheck::Stale;
        };
        let now = now_ms / NONCE_SLOT_MS;
        if slot > now || now - slot > 1 {
            return NonceCheck::Stale;
        }
        let want = self.tag(slot, client);
        let mut diff = 0u8;
        for (a, b) in want.bytes().zip(nonce[16..].bytes()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            NonceCheck::Good
        } else {
            NonceCheck::Stale
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn usernames_are_strict() {
        let u: Username = "1800000000:0a0b0c0d:01020304".parse().unwrap();
        assert_eq!(u.family, 0x0a0b_0c0d);
        assert_eq!(u.to_string(), "1800000000:0a0b0c0d:01020304");
        for bad in [
            "1800000000:0A0B0C0D:01020304",
            "+1800000000:0a0b0c0d:01020304",
            "1800000000:0a0b0c0d",
            "1800000000:0a0b0c0d:01020304:",
            "1800000000:0a0b0c0:01020304",
            ":0a0b0c0d:01020304",
            "1796346423:s5browser",
        ] {
            assert_eq!(bad.parse::<Username>(), Err(CredError::Format), "{bad}");
        }
    }

    #[test]
    fn nonces_are_good_for_two_slots() {
        let n = Nonces::new(&[1; 32]);
        let c: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let t = 1_800_000_000_000;
        let nonce = n.make(t, c);
        assert_eq!(n.check(&nonce, t, c), NonceCheck::Good);
        assert_eq!(n.check(&nonce, t + NONCE_SLOT_MS, c), NonceCheck::Good);
        assert_eq!(n.check(&nonce, t + 2 * NONCE_SLOT_MS, c), NonceCheck::Stale);
        let other: SocketAddr = "192.0.2.1:5001".parse().unwrap();
        assert_eq!(n.check(&nonce, t, other), NonceCheck::Stale);
    }
}
