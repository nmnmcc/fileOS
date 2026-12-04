// SPDX-License-Identifier: AGPL-3.0-only

//! TURN REST credentials (draft-uberti-behave-turn-rest), the kind coturn
//! takes with `use-auth-secret`: user = "<expiry unix time>:<name>",
//! password = base64(HMAC-SHA1(secret, user)).

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub fn credentials(secret: &str, name: &str, expiry_unix: u64) -> (String, String) {
    let user = format!("{expiry_unix}:{name}");
    let mut m = <Hmac<Sha1>>::new_from_slice(secret.as_bytes()).expect("any key size");
    m.update(user.as_bytes());
    let tag: [u8; 20] = m.finalize().into_bytes().into();
    (user, base64(&tag))
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_matches_known_values() {
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foo"), "Zm9v");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
    }
}
