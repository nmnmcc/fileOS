// SPDX-License-Identifier: AGPL-3.0-only

//! JSON Web Signatures (RFC 7515) in the compact form, made with a node
//! key: `EdDSA` with Ed25519 (RFC 8037).
//!
//! Signed URLs and ID tokens are JWTs (RFC 7519) of this form. The `kid` in
//! the header is the node key, in hex, so that any node of the person can
//! find the key and check the signature.
//!
//! Every part must be base64url in its one normal form, with no padding and
//! no bits set that are not used, so that no one can change the text of a
//! JWS and keep it good.

use fileos_core::{PublicKey, SecretKey, Signature};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::{Error, b64};

/// The only algorithm: Ed25519 (RFC 8037).
pub const ALG: &str = "EdDSA";

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// Signs `claims` with a node key. `typ` is the `typ` of the header, such as
/// `JWT`.
///
/// # Panics
///
/// Never: the claims are JSON.
pub fn sign(claims: &serde_json::Value, typ: &str, key: &SecretKey) -> String {
    let header = serde_json::json!({ "alg": ALG, "kid": key.public().to_string(), "typ": typ });
    let input = format!(
        "{}.{}",
        b64::encode(header.to_string().as_bytes()),
        b64::encode(claims.to_string().as_bytes())
    );
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", b64::encode(&sig.0))
}

/// Checks a JWS that one of `keys` signed, with `typ` in its header when
/// `typ` is given. Gives back the claims and the key that signed it.
///
/// # Errors
///
/// When it is not a JWS of `EdDSA`, has a header parameter that must be
/// understood (`crit`), or was not signed by one of `keys`.
pub fn verify<T: DeserializeOwned>(
    jws: &str,
    typ: Option<&str>,
    keys: &[PublicKey],
) -> Result<(T, PublicKey), Error> {
    let bad = |why: &str| Error::invalid(format!("a JWS that is not good: {why}"));
    let mut parts = jws.split('.');
    let (Some(h), Some(c), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("not three parts"));
    };
    let header: Header = b64::decode_strict(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| bad("the header"))?;
    if header.alg != ALG {
        return Err(bad("the algorithm"));
    }
    // No extension is understood here (RFC 7515, section 4.1.11).
    if header.crit.is_some() {
        return Err(bad("an extension that must be understood"));
    }
    if typ.is_some_and(|t| header.typ.as_deref() != Some(t)) {
        return Err(bad("the type"));
    }
    let key: PublicKey = header.kid.parse().map_err(|_e| bad("the key ID"))?;
    if !keys.contains(&key) {
        return Err(bad("a key that is not one of the person's nodes"));
    }
    let sig: [u8; 64] = b64::decode_strict(s)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| bad("the signature"))?;
    if !key.verify(format!("{h}.{c}").as_bytes(), &Signature(sig)) {
        return Err(bad("the signature"));
    }
    let claims = b64::decode_strict(c)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| bad("the claims"))?;
    Ok((claims, key))
}

/// A node key as a JWK (RFC 8037), with its `kid`, for a JWK Set.
pub fn jwk(key: PublicKey) -> serde_json::Value {
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64::encode(&key.0),
        "kid": key.to_string(),
        "alg": ALG,
        "use": "sig",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SecretKey::from_seed(&[3; 32]);
        let other = SecretKey::from_seed(&[4; 32]);
        let jws = sign(&serde_json::json!({ "a": 1 }), "JWT", &key);
        let (claims, by): (serde_json::Value, _) =
            verify(&jws, Some("JWT"), &[other.public(), key.public()]).unwrap();
        assert_eq!(claims["a"], 1);
        assert_eq!(by, key.public());
        // Not one of the keys, another type, a changed claim.
        verify::<serde_json::Value>(&jws, None, &[other.public()]).unwrap_err();
        verify::<serde_json::Value>(&jws, Some("at+jwt"), &[key.public()]).unwrap_err();
        let parts: Vec<&str> = jws.split('.').collect();
        let changed = format!("{}.{}.{}", parts[0], b64::encode(br#"{"a":2}"#), parts[2]);
        verify::<serde_json::Value>(&changed, None, &[key.public()]).unwrap_err();
        // The key of another node, with this node's key ID.
        let theirs = sign(&serde_json::json!({ "a": 1 }), "JWT", &other);
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            theirs.rsplit('.').next().unwrap()
        );
        verify::<serde_json::Value>(&forged, None, &[key.public(), other.public()]).unwrap_err();
    }

    #[test]
    fn a_jws_has_one_text_only() {
        let key = SecretKey::from_seed(&[3; 32]);
        let jws = sign(&serde_json::json!({ "a": 1 }), "JWT", &key);
        verify::<serde_json::Value>(&jws, None, &[key.public()]).unwrap();
        // The last character of a signature has 4 bits that are not used:
        // the 15 other characters with the same 2 bits give the same bytes,
        // and are not taken.
        let (rest, last) = jws.split_at(jws.len() - 1);
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let at = alphabet.find(last).unwrap();
        let mut same = 0;
        for (i, c) in alphabet.chars().enumerate() {
            if i != at && i >> 4 == at >> 4 {
                same += 1;
                let other = format!("{rest}{c}");
                assert_eq!(
                    b64::decode(other.rsplit('.').next().unwrap()),
                    b64::decode(last_part(&jws))
                );
                verify::<serde_json::Value>(&other, None, &[key.public()]).unwrap_err();
            }
        }
        assert_eq!(same, 15);
        // Padding is not taken either.
        verify::<serde_json::Value>(&format!("{jws}=="), None, &[key.public()]).unwrap_err();
    }

    fn last_part(jws: &str) -> &str {
        jws.rsplit('.').next().unwrap()
    }

    #[test]
    fn other_algorithms_and_extensions_are_not_taken() {
        let key = SecretKey::from_seed(&[3; 32]);
        for header in [
            serde_json::json!({ "alg": "none", "kid": key.public().to_string() }),
            serde_json::json!({ "alg": "HS256", "kid": key.public().to_string() }),
            serde_json::json!({ "alg": "EdDSA", "kid": key.public().to_string(), "crit": ["x"], "x": 1 }),
        ] {
            let input = format!(
                "{}.{}",
                b64::encode(header.to_string().as_bytes()),
                b64::encode(b"{}")
            );
            let jws = format!("{input}.{}", b64::encode(&key.sign(input.as_bytes()).0));
            verify::<serde_json::Value>(&jws, None, &[key.public()]).unwrap_err();
        }
    }

    #[test]
    fn a_jwk_of_rfc_8037() {
        // RFC 8037, appendix A.2: the public key of A.1.
        let x = b64::decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();
        let key = PublicKey(x.try_into().unwrap());
        let jwk = jwk(key);
        assert_eq!(jwk["x"], "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        assert_eq!(jwk["crv"], "Ed25519");
        // RFC 8037, appendix A.3: the thumbprint.
        let thumb = crate::dpop::Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: jwk["x"].as_str().unwrap().into(),
            y: None,
        }
        .thumbprint();
        assert_eq!(thumb, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }
}
