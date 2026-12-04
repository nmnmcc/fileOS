// SPDX-License-Identifier: AGPL-3.0-only

//! Sessions: the refresh tokens of each sign-in.
//!
//! A sign-in makes a family of refresh tokens: each use gives a new one
//! and uses up the old one, and a second use of one takes back the whole
//! family. A family is a session. It is bound to a device key: the
//! thumbprint of its `DPoP` key, or an Ed25519 device key that the account
//! has (the key of a service origin). The account can list its sessions,
//! with their label and the times they were made and last used, and take
//! one back.
//!
//! Only the hashes of refresh tokens are kept, and they are a cache: the
//! records of the account are its passkeys, devices and app passwords.

use fileos_core::{Bytes, Hash, PublicKey};
use serde::{Deserialize, Serialize};

use crate::b64;

/// One refresh token, by its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Refresh {
    /// The SHA-256 of the token; the token itself is not kept.
    pub hash: Hash,
    /// The account.
    pub sub: String,
    /// The client.
    pub aud: String,
    /// The thumbprint of the `DPoP` key, or [`bearer`] of the family.
    pub jkt: String,
    /// All the refresh tokens of one sign-in.
    pub family: Hash,
    pub exp: u64,
    /// Used already: a second use takes back the family.
    pub used: bool,
    /// The sign-in had the `openid` scope.
    pub openid: bool,
    /// When the person signed in with the passkey, for `auth_time`.
    pub auth_time: u64,
    /// The Ed25519 device key of the session, when it has one.
    #[serde(default)]
    pub device: Option<PublicKey>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub last_used: u64,
    /// The passkey of the sign-in.
    #[serde(default)]
    pub credential: Option<Bytes>,
}

/// The `jkt` of a family that is not bound to a key. A thumbprint is
/// base64url, which has no `:`, so the two are never the same.
pub(crate) fn bearer(family: &Hash) -> String {
    format!("bearer:{}", b64::encode(&family.0[..16]))
}

pub(crate) fn is_bearer(jkt: &str) -> bool {
    jkt.starts_with("bearer:")
}

/// The ID of a session, from its family.
pub(crate) fn session_id(family: &Hash) -> String {
    b64::encode(&family.0[..16])
}

/// The key a session is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceKey {
    /// The thumbprint (RFC 7638) of a `DPoP` key in the browser.
    Thumbprint(String),
    /// An Ed25519 device key of the account.
    Key(PublicKey),
    /// No key: a confidential client with bearer tokens.
    None,
}

/// A session, as the account sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    /// The `client_id`.
    pub client: String,
    pub device: DeviceKey,
    pub label: String,
    /// When it was made and last used, in seconds since 1970.
    pub created: u64,
    pub last_used: u64,
}

/// The sessions of `account` in `rows`, one for each family, the newest
/// first.
pub(crate) fn list(rows: &[Refresh], account: &str) -> Vec<Session> {
    let mut out: Vec<(Hash, Session)> = Vec::new();
    for r in rows.iter().filter(|r| r.sub == account) {
        let device = match r.device {
            Some(key) => DeviceKey::Key(key),
            None if is_bearer(&r.jkt) => DeviceKey::None,
            None => DeviceKey::Thumbprint(r.jkt.clone()),
        };
        match out.iter_mut().find(|(f, _)| *f == r.family) {
            Some((_, s)) => {
                s.created = s.created.min(r.created);
                s.last_used = s.last_used.max(r.last_used);
            }
            None => out.push((
                r.family,
                Session {
                    id: session_id(&r.family),
                    client: r.aud.clone(),
                    device,
                    label: r.label.clone(),
                    created: r.created,
                    last_used: r.last_used,
                },
            )),
        }
    }
    let mut out: Vec<Session> = out.into_iter().map(|(_, s)| s).collect();
    out.sort_by(|a, b| b.last_used.cmp(&a.last_used).then(a.id.cmp(&b.id)));
    out
}
