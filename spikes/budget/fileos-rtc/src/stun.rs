// SPDX-License-Identifier: AGPL-3.0-only

//! The small STUN and TURN parts that fileos-turn would need, so that `is`
//! and md-5 are in the build.

use std::net::SocketAddr;

use hmac::{Hmac, KeyInit, Mac};
use is::stun::{StunMessage, TransId};
use md5::{Digest, Md5};
use sha2::Sha256;

/// The TURN long-term key: MD5 of "user:realm:password" (RFC 8489, 9.2.2).
pub fn long_term_key(user: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(user.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

/// A TURN REST password: HMAC of the user name (draft-uberti-behave-turn-rest).
/// The spike uses SHA-256 to have something to call; coturn uses SHA-1.
pub fn rest_password(secret: &[u8], user: &str) -> [u8; 32] {
    let mut m = <Hmac<Sha256>>::new_from_slice(secret).expect("HMAC takes any key size");
    m.update(user.as_bytes());
    m.finalize().into_bytes().into()
}

/// Makes an ICE-style STUN Binding request (USERNAME, PRIORITY,
/// ICE-CONTROLLING, MESSAGE-INTEGRITY and FINGERPRINT).
///
/// `is` 0.12.1 only reads Binding requests that have MESSAGE-INTEGRITY,
/// USERNAME and PRIORITY, and Binding answers that have MESSAGE-INTEGRITY:
/// it is an ICE codec. A plain RFC 8489 Binding request to a STUN server,
/// and the answer of a public STUN server, have none of them. So the STUN
/// server and the STUN client of fileOS can not use `StunMessage::parse`
/// for those. See RESULTS.md.
///
/// # Panics
///
/// Never: the buffer is large enough for this message.
pub fn binding_request(
    trans_id: TransId,
    password: &[u8],
    sha1_hmac: impl Fn(&[u8], &[&[u8]]) -> [u8; 20],
) -> Vec<u8> {
    let msg = StunMessage::binding_request("a:b", trans_id, true, 1, 100, false);
    let mut buf = vec![0u8; 256];
    let n = msg
        .to_bytes(Some(password), &mut buf, sha1_hmac)
        .expect("a binding request fits in 256 bytes");
    buf.truncate(n);
    buf
}

/// Reads the mapped address from a STUN Binding answer.
pub fn mapped_address(answer: &[u8]) -> Option<SocketAddr> {
    StunMessage::parse(answer).ok()?.mapped_address()
}

#[cfg(test)]
mod tests {
    use super::*;
    use is::stun::StunMessageBuilder;

    #[test]
    fn the_long_term_key_is_md5_of_user_realm_password() {
        // MD5("user:realm:pass") from Python's hashlib.
        let key = long_term_key("user", "realm", "pass");
        let want = [
            0x84, 0x93, 0xfb, 0xc5, 0x3b, 0xa5, 0x82, 0xfb, 0x4c, 0x04, 0x4c, 0x45, 0x6b, 0xdc,
            0x40, 0xeb,
        ];
        assert_eq!(key, want);
    }

    fn hmac() -> impl Fn(&[u8], &[&[u8]]) -> [u8; 20] {
        #[cfg(feature = "ring")]
        let p = crate::ring::provider();
        #[cfg(all(feature = "rust-crypto", not(feature = "ring")))]
        let p = crate::rust_crypto::provider();
        move |key, parts| p.sha1_hmac_provider.sha1_hmac(key, parts)
    }

    #[test]
    fn a_binding_request_with_integrity_parses_back() {
        let id = TransId::new();
        let bytes = binding_request(id, b"pw", hmac());
        let msg = StunMessage::parse(&bytes).expect("parses");
        assert!(msg.is_binding_request());
        assert_eq!(msg.trans_id(), id);
        assert!(msg.verify(b"pw", hmac()));
        let reply = StunMessage::binding_reply(id, "192.0.2.1:3478".parse().unwrap());
        let mut buf = vec![0u8; 256];
        let n = reply.to_bytes(Some(b"pw"), &mut buf, hmac()).unwrap();
        assert_eq!(
            mapped_address(&buf[..n]),
            Some("192.0.2.1:3478".parse().unwrap())
        );
    }

    #[test]
    fn is_does_not_read_a_binding_request_or_answer_with_no_integrity() {
        // This is what a browser sends to a STUN server, and what a public
        // STUN server sends back. `is` refuses both.
        let id = TransId::new();
        let mut buf = vec![0u8; 256];
        let n = StunMessageBuilder::new()
            .binding()
            .request()
            .build(id)
            .to_bytes(None, &mut buf, hmac())
            .unwrap();
        assert!(StunMessage::parse(&buf[..n]).is_err());
        let reply = StunMessage::binding_reply(id, "192.0.2.1:3478".parse().unwrap());
        let n = reply.to_bytes(None, &mut buf, hmac()).unwrap();
        assert!(StunMessage::parse(&buf[..n]).is_err());
    }
}
