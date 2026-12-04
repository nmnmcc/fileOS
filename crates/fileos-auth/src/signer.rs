// SPDX-License-Identifier: AGPL-3.0-only

//! The keys that sign ID tokens, behind one trait.
//!
//! - [`EdDsa`]: the node key (Ed25519), as before. Its `kid` is the node
//!   key in hex, as in [`crate::jws`]. Signed URLs use it too.
//! - [`Es256`]: a P-256 key, because many OpenID Connect libraries do not
//!   take `EdDSA`. The caller makes its PKCS#8 one time ([`Es256::pkcs8`])
//!   and keeps it. Its `kid` is its JWK thumbprint (RFC 7638), so it is not
//!   the node key.
//!
//! [`sign`] makes a JWS in the compact form with any [`Signer`], and
//! [`verify`] checks one with a JWK Set, as a relying party does.

use fileos_core::{Bytes, SecretKey};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use serde::Deserialize;

/// The source of random bytes of `ring`. ECDSA needs a random number for
/// every signature, and `ring` takes it only from here, so the caller (the
/// edge) makes one and gives it in.
pub use ring::rand::SystemRandom;

use crate::{Error, b64, dpop, jws};

/// A key that signs JWTs.
pub trait Signer {
    /// The JWS algorithm, such as `EdDSA` or `ES256`.
    fn alg(&self) -> &'static str;
    /// The key ID, for the `kid` of the header and the JWK Set.
    fn kid(&self) -> &str;
    /// The public key, as a JWK with its `kid`, `alg` and `use`.
    fn jwk(&self) -> serde_json::Value;
    /// The signature of `msg`, in the form JWS uses.
    fn sign(&self, msg: &[u8]) -> Vec<u8>;
}

/// `EdDSA` with a node key.
#[derive(Debug)]
pub struct EdDsa {
    key: SecretKey,
    kid: String,
}

impl EdDsa {
    pub fn new(key: SecretKey) -> Self {
        let kid = key.public().to_string();
        Self { key, kid }
    }
}

impl Signer for EdDsa {
    fn alg(&self) -> &'static str {
        jws::ALG
    }

    fn kid(&self) -> &str {
        &self.kid
    }

    fn jwk(&self) -> serde_json::Value {
        jws::jwk(self.key.public())
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg).0.to_vec()
    }
}

/// `ES256` with a P-256 key.
pub struct Es256 {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    kid: String,
    x: String,
    y: String,
}

impl std::fmt::Debug for Es256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Es256({})", self.kid)
    }
}

impl Es256 {
    /// A new P-256 key, in PKCS#8, to keep.
    ///
    /// # Errors
    ///
    /// When `rng` gives no random bytes.
    pub fn pkcs8(rng: &SystemRandom) -> Result<Bytes, Error> {
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
            .map(|d| Bytes(d.as_ref().to_vec()))
            .map_err(|_e| Error::internal("could not make a P-256 key".into()))
    }

    /// The signer of a key that [`Es256::pkcs8`] made.
    ///
    /// # Errors
    ///
    /// When `pkcs8` is not a P-256 key.
    pub fn new(pkcs8: &[u8], rng: SystemRandom) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_e| Error::invalid("not a P-256 key in PKCS#8".into()))?;
        let point = pair.public_key().as_ref();
        let (x, y) = (b64::encode(&point[1..33]), b64::encode(&point[33..65]));
        let kid = dpop::Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: x.clone(),
            y: Some(y.clone()),
        }
        .thumbprint();
        Ok(Self {
            pair,
            rng,
            kid,
            x,
            y,
        })
    }
}

impl Signer for Es256 {
    fn alg(&self) -> &'static str {
        "ES256"
    }

    fn kid(&self) -> &str {
        &self.kid
    }

    fn jwk(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": self.x,
            "y": self.y,
            "kid": self.kid,
            "alg": "ES256",
            "use": "sig",
        })
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        // It fails only when the system gives no random bytes, and then
        // nothing can be signed: an empty signature is never good.
        self.pair
            .sign(&self.rng, msg)
            .map(|s| s.as_ref().to_vec())
            .unwrap_or_default()
    }
}

/// Signs `claims` as a JWS in the compact form. `typ` is the `typ` of the
/// header, such as `JWT`. With [`EdDsa`] it is the same as [`jws::sign`].
pub fn sign(claims: &serde_json::Value, typ: &str, signer: &dyn Signer) -> String {
    let header = serde_json::json!({ "alg": signer.alg(), "kid": signer.kid(), "typ": typ });
    let input = format!(
        "{}.{}",
        b64::encode(header.to_string().as_bytes()),
        b64::encode(claims.to_string().as_bytes())
    );
    let sig = signer.sign(input.as_bytes());
    format!("{input}.{}", b64::encode(&sig))
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// Checks a JWS with the keys of a JWK Set, as a relying party does.
///
/// The key is the one with the `kid` of the header, and its kind must go
/// with the algorithm (`EdDSA` with an Ed25519 key, `ES256` with a P-256
/// key). Gives back the claims and the `kid`.
///
/// # Errors
///
/// When it is not a good JWS of one of `keys`, or of another `typ`.
pub fn verify(
    jws: &str,
    typ: Option<&str>,
    keys: &[serde_json::Value],
) -> Result<(serde_json::Value, String), Error> {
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
    if header.crit.is_some() {
        return Err(bad("an extension that must be understood"));
    }
    if typ.is_some_and(|t| header.typ.as_deref() != Some(t)) {
        return Err(bad("the type"));
    }
    let key = keys
        .iter()
        .find(|k| k["kid"].as_str() == Some(header.kid.as_str()))
        .ok_or_else(|| bad("no key with this ID"))?;
    let sig = b64::decode_strict(s).ok_or_else(|| bad("the signature"))?;
    let input = format!("{h}.{c}");
    let field = |name: &str| key[name].as_str().and_then(b64::decode_strict);
    let good = match (
        header.alg.as_str(),
        key["kty"].as_str(),
        key["crv"].as_str(),
    ) {
        ("EdDSA", Some("OKP"), Some("Ed25519")) => {
            field("x").filter(|x| x.len() == 32).is_some_and(|x| {
                UnparsedPublicKey::new(&ED25519, x)
                    .verify(input.as_bytes(), &sig)
                    .is_ok()
            })
        }
        ("ES256", Some("EC"), Some("P-256")) => match (field("x"), field("y")) {
            (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                let point = [&[4][..], &x, &y].concat();
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(input.as_bytes(), &sig)
                    .is_ok()
            }
            _ => false,
        },
        _ => return Err(bad("the algorithm, or a key of another kind")),
    };
    if !good {
        return Err(bad("the signature"));
    }
    let claims = b64::decode_strict(c)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| bad("the claims"))?;
    Ok((claims, header.kid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn es256() -> Es256 {
        let rng = SystemRandom::new();
        Es256::new(&Es256::pkcs8(&rng).unwrap().0, rng).unwrap()
    }

    #[test]
    fn es256_signs_and_a_jwks_checks_it() {
        let es = es256();
        let ed = EdDsa::new(SecretKey::from_seed(&[3; 32]));
        let jwks = [ed.jwk(), es.jwk()];
        let jwt = sign(&serde_json::json!({ "a": 1 }), "JWT", &es);
        let (claims, kid) = verify(&jwt, Some("JWT"), &jwks).unwrap();
        assert_eq!((claims["a"].as_i64(), kid.as_str()), (Some(1), es.kid()));
        // The kid is the thumbprint, not the node key.
        assert_eq!(es.kid().len(), 43);
        // Another P-256 key, another type, a changed claim.
        verify(&jwt, None, &[es256().jwk()]).unwrap_err();
        verify(&jwt, Some("at+jwt"), &jwks).unwrap_err();
        let parts: Vec<&str> = jwt.split('.').collect();
        let changed = format!("{}.{}.{}", parts[0], b64::encode(br#"{"a":2}"#), parts[2]);
        verify(&changed, None, &jwks).unwrap_err();
        // The ES256 signature with the kid of the Ed25519 key, or with the
        // header changed to EdDSA, is not taken.
        let header = serde_json::json!({ "alg": "EdDSA", "kid": es.kid(), "typ": "JWT" });
        let forged = format!(
            "{}.{}.{}",
            b64::encode(header.to_string().as_bytes()),
            parts[1],
            parts[2]
        );
        verify(&forged, None, &jwks).unwrap_err();
    }

    #[test]
    fn eddsa_is_the_same_as_before() {
        let key = SecretKey::from_seed(&[3; 32]);
        let claims = serde_json::json!({ "a": 1 });
        let ed = EdDsa::new(key.clone());
        assert_eq!(sign(&claims, "JWT", &ed), jws::sign(&claims, "JWT", &key));
        let (c, by): (serde_json::Value, _) =
            jws::verify(&sign(&claims, "JWT", &ed), None, &[key.public()]).unwrap();
        assert_eq!((c, by), (claims.clone(), key.public()));
        let (c, kid) = verify(&sign(&claims, "JWT", &ed), None, &[ed.jwk()]).unwrap();
        assert_eq!((c, kid), (claims, key.public().to_string()));
    }

    #[test]
    fn a_kept_key_is_the_same_key() {
        let rng = SystemRandom::new();
        let pkcs8 = Es256::pkcs8(&rng).unwrap();
        let a = Es256::new(&pkcs8.0, SystemRandom::new()).unwrap();
        let b = Es256::new(&pkcs8.0, SystemRandom::new()).unwrap();
        assert_eq!(a.jwk(), b.jwk());
        Es256::new(b"not a key", rng).unwrap_err();
    }
}
