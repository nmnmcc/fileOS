// SPDX-License-Identifier: AGPL-3.0-only

//! The clients that may sign people in (OAuth 2.0 clients).
//!
//! - **fileOS apps** and **the origins of outside services** are public
//!   clients in the browser: they have no secret, so they need PKCE and
//!   `DPoP`. The `client_id` of an app is its origin. A service origin keeps
//!   its own device key, and its sign-in registers that key as a device of
//!   the account.
//! - **The back ends of outside services** (OpenID Connect relying
//!   parties) are confidential clients: they have a secret, which they send
//!   with `client_secret_basic` or `client_secret_post` (RFC 6749, section
//!   2.3.1). The redirect URI must be one of theirs exactly. `DPoP` is
//!   optional, as most of their libraries do not do it. A client may be
//!   only for some groups.

use fileos_core::Hash;
use serde::{Deserialize, Serialize};

use crate::accounts::AccountView;
use crate::b64;

/// A client, as the accounts keep it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub kind: ClientKind,
    pub dpop: Dpop,
    /// The algorithm of its ID tokens: `EdDSA` or `ES256`.
    pub id_token_alg: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientKind {
    /// A fileOS app, at its origin.
    App { origin: String },
    /// The origin of an outside service, as fileos.app gives it: the small
    /// fileOS page around the service. It signs in to get a device key.
    ServiceOrigin { origin: String },
    /// The back end of an outside service, with a secret.
    Service {
        /// The BLAKE3 hash of the secret.
        secret_hash: Hash,
        /// The redirect URIs it may use, matched exactly.
        redirects: Vec<String>,
        /// Only accounts in one of these groups may sign in to it; with no
        /// groups, every account.
        groups: Vec<String>,
    },
}

/// Whether tokens must be bound to a `DPoP` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dpop {
    Required,
    Optional,
}

impl Client {
    /// A fileOS app at `origin`: public, with `DPoP`, and `EdDSA` ID tokens.
    pub fn app(origin: &str) -> Self {
        Self {
            id: origin.into(),
            kind: ClientKind::App {
                origin: origin.into(),
            },
            dpop: Dpop::Required,
            id_token_alg: "EdDSA".into(),
        }
    }

    /// The origin of an outside service: public, with `DPoP`.
    pub fn service_origin(origin: &str) -> Self {
        Self {
            id: origin.into(),
            kind: ClientKind::ServiceOrigin {
                origin: origin.into(),
            },
            dpop: Dpop::Required,
            id_token_alg: "EdDSA".into(),
        }
    }

    /// The back end of an outside service, with its secret: `DPoP` is
    /// optional, and ID tokens are `ES256`, which most libraries take.
    pub fn service(id: &str, secret: &str, redirects: Vec<String>, groups: Vec<String>) -> Self {
        Self {
            id: id.into(),
            kind: ClientKind::Service {
                secret_hash: Hash::of(secret.as_bytes()),
                redirects,
                groups,
            },
            dpop: Dpop::Optional,
            id_token_alg: "ES256".into(),
        }
    }

    /// A client in the browser, with no secret.
    pub fn is_public(&self) -> bool {
        !matches!(self.kind, ClientKind::Service { .. })
    }

    /// The origin of a client in the browser.
    pub fn origin(&self) -> Option<&str> {
        match &self.kind {
            ClientKind::App { origin } | ClientKind::ServiceOrigin { origin } => Some(origin),
            ClientKind::Service { .. } => None,
        }
    }

    /// Says if the browser may be sent back to `uri`: a path on the origin
    /// of a public client, or one of the URIs of a confidential one.
    pub fn redirect_ok(&self, uri: &str) -> bool {
        match &self.kind {
            ClientKind::App { origin } | ClientKind::ServiceOrigin { origin } => {
                uri.starts_with(&format!("{origin}/"))
            }
            ClientKind::Service { redirects, .. } => redirects.iter().any(|r| r == uri),
        }
    }

    /// Says if `secret` is the secret of the client. Public clients have
    /// none, and must not send one.
    pub fn secret_ok(&self, secret: Option<&str>) -> bool {
        match (&self.kind, secret) {
            (ClientKind::Service { secret_hash, .. }, Some(s)) => {
                Hash::of(s.as_bytes()) == *secret_hash
            }
            (ClientKind::Service { .. }, None) => false,
            (_, secret) => secret.is_none(),
        }
    }

    /// Says if `account` may sign in to the client.
    pub fn group_ok(&self, account: &AccountView) -> bool {
        match &self.kind {
            ClientKind::Service { groups, .. } if !groups.is_empty() => {
                groups.iter().any(|g| account.groups.contains(g))
            }
            _ => true,
        }
    }
}

/// Reads `Authorization: Basic …` (RFC 7617) as a client ID and secret,
/// which are form-encoded in it (RFC 6749, section 2.3.1).
pub fn basic(authorization: &str) -> Option<(String, String)> {
    let (scheme, value) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    // Standard base64 is base64url with two other characters.
    let value = value.trim().replace('+', "-").replace('/', "_");
    let text = String::from_utf8(b64::decode(&value)?).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((form_decode(id)?, form_decode(secret)?))
}

/// Reads `application/x-www-form-urlencoded` text.
fn form_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials() {
        // RFC 7617, section 2: "Aladdin:open sesame".
        assert_eq!(
            basic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
            Some(("Aladdin".into(), "open sesame".into()))
        );
        // Form-encoded parts.
        let value = b64::encode(b"a%3Ab:c%2B+d");
        assert_eq!(
            basic(&format!("basic {value}")),
            Some(("a:b".into(), "c+ d".into()))
        );
        assert_eq!(basic("Bearer x"), None);
        assert_eq!(basic("Basic !!!"), None);
        assert_eq!(basic(&format!("Basic {}", b64::encode(b"no-colon"))), None);
    }

    #[test]
    fn redirects_and_secrets() {
        let app = Client::app("https://photos--ming.example");
        assert!(app.redirect_ok("https://photos--ming.example/cb"));
        assert!(!app.redirect_ok("https://photos--ming.example.evil/cb"));
        assert!(app.secret_ok(None) && !app.secret_ok(Some("x")));
        let s = Client::service(
            "immich",
            "s3cret",
            vec!["https://i.example/cb".into()],
            vec![],
        );
        assert!(s.redirect_ok("https://i.example/cb"));
        assert!(!s.redirect_ok("https://i.example/cb2"));
        assert!(!s.redirect_ok("https://i.example/cb/x"));
        assert!(s.secret_ok(Some("s3cret")));
        assert!(!s.secret_ok(Some("s3cre")) && !s.secret_ok(None));
    }
}
