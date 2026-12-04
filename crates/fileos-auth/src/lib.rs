// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in for people, with no I/O and no clock: the caller gives the time
//! and the random bytes.
//!
//! The kernel does all sign-in, with standard protocols, and apps never see
//! passwords, sessions or keys (see the docs page "HTTP and the browser"):
//!
//! - [`accounts`]: what sign-in reads about accounts (`&dyn Accounts`), and
//!   the records it gives back for the authority to keep.
//! - [`webauthn`]: passkeys (WebAuthn Level 2), to show that the person is
//!   there.
//! - [`invites`]: one-time codes to make a passkey: invites and pairing.
//! - [`clients`]: fileOS apps, the origins of outside services, and their
//!   back ends with a secret.
//! - [`sessions`]: the refresh tokens of each sign-in, bound to a device
//!   key.
//! - [`pkce`]: OAuth 2.0 PKCE (RFC 7636), so that only the app that asked
//!   gets the token.
//! - [`dpop`]: `DPoP` proofs (RFC 9449), so that a token is good only with a
//!   key that the browser cannot give out.
//! - [`token`]: access tokens, signed by the node key.
//! - [`jws`]: JSON Web Signatures made with a node key (`EdDSA`).
//! - [`signer`]: the keys that sign ID tokens (`EdDSA` and `ES256`).
//! - [`link`]: signed URLs (URI Signing, RFC 9246), for `<img>` and
//!   download links, which cannot send a token.
//! - [`Auth`]: the authorization server: codes, refresh tokens that change
//!   at each use, take-backs (RFC 7009), app passwords and the session of
//!   fileos.app.

pub mod accounts;
pub mod b64;
pub mod clients;
pub mod dpop;
pub mod invites;
pub mod jws;
pub mod link;
pub mod pkce;
pub mod sessions;
pub mod signer;
pub mod token;
pub mod webauthn;

mod server;

pub use accounts::{AccountView, Accounts, Act, Ceremony, Registered, StoredPasskey};
pub use clients::{Client, ClientKind, Dpop};
pub use server::{
    ACCESS_TTL, Auth, AuthConfig, AuthState, Authorize, ID_TTL, NewAccount, PasskeyAnswer,
    REFRESH_TTL, SessionProof, TokenClient, Tokens,
};
pub use signer::Signer;

/// An error, with a message for people. It never says more than the caller
/// should know: a failed sign-in does not say which check failed to the
/// browser, only to the log.
pub use fileos_core::Error;

/// SHA-256.
///
/// # Panics
///
/// Never: SHA-256 gives 32 bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref().try_into().expect("SHA-256 has 32 bytes")
}
