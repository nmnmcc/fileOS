// SPDX-License-Identifier: AGPL-3.0-only

//! The authorization server of the authority, with no I/O.
//!
//! The flow is OAuth 2.0 for browser-based apps: the authorization code
//! grant with PKCE, a passkey to sign the person in, and `DPoP`-bound access
//! tokens and refresh tokens. Refresh tokens change at each use; a refresh
//! token that is used a second time takes back all the tokens that came
//! from the same sign-in, because one of the two users stole it.
//!
//! Accounts, passkeys, devices, app passwords and clients are read through
//! `&dyn` [`Accounts`]. The credentials that a flow makes are given back as
//! [`Registered`] records ([`Auth::take_registered`]), for the authority to
//! keep. The account ID is the `sub` of every token.
//!
//! With the `openid` scope, the server is an OpenID Provider (OpenID
//! Connect Core 1.0): `/token` also gives an ID token, signed with the key
//! of the client's algorithm (`EdDSA` or `ES256`, see [`crate::signer`]).

use std::collections::BTreeMap;

use fileos_core::{Bytes, Hash, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::accounts::{
    AccountView, Accounts, Act, AppPassword, Ceremony, Device, Registered, secret_hash,
};
use crate::clients::{Client, ClientKind, Dpop};
use crate::invites::{Invite, Invites};
use crate::sessions::{self, Refresh, Session, bearer, is_bearer};
use crate::signer::{self, Signer};
use crate::webauthn::{self, Passkey};
use crate::{Error, b64, dpop, pkce, sha256, token};

/// How long an access token lasts, in seconds (the default).
pub const ACCESS_TTL: u64 = 10 * 60;
/// How long a refresh token lasts, in seconds, if it is not used.
pub const REFRESH_TTL: u64 = 30 * 24 * 60 * 60;
/// How long an ID token lasts, in seconds.
pub const ID_TTL: u64 = 10 * 60;
/// The longest `nonce` that is taken.
const MAX_NONCE: usize = 512;
/// The most passkey counters that are kept (a policy, with a default). The
/// one used longest ago goes first.
const MAX_COUNTERS: usize = 4096;

/// What the server is, and how long things last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthConfig {
    /// The issuer of ID tokens.
    pub issuer: String,
    /// The relying party ID of passkeys.
    pub rp_id: String,
    /// The one origin whose passkey answers are taken, exactly. Passkeys
    /// made or used on any other origin, the origins of apps too, are
    /// refused.
    pub webauthn_origin: String,
    pub access_ttl: u64,
    pub refresh_ttl: u64,
    pub id_ttl: u64,
    /// Authorization codes.
    pub code_ttl: u64,
    /// Challenges for passkeys.
    pub challenge_ttl: u64,
    /// Pairing codes.
    pub setup_ttl: u64,
}

impl AuthConfig {
    /// The defaults, with the passkeys of `fileos.app`.
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.into(),
            rp_id: "fileos.app".into(),
            webauthn_origin: "https://fileos.app".into(),
            access_ttl: ACCESS_TTL,
            refresh_ttl: REFRESH_TTL,
            id_ttl: ID_TTL,
            code_ttl: 60,
            challenge_ttl: 5 * 60,
            setup_ttl: 10 * 60,
        }
    }
}

/// What the node keeps on disk.
///
/// The refresh tokens, invites and passkey counters are the state of the
/// server. The passkeys, devices, app passwords and clients are records of
/// the accounts: the node keeps them here until the journal of the
/// authority keeps them. The PKCS#8 of the `ES256` key is here too.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthState {
    /// The passkeys of the one account of a node.
    pub passkeys: Vec<Passkey>,
    refresh: Vec<Refresh>,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub app_passwords: Vec<AppPassword>,
    /// Clients other than apps: outside services.
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    invites: Invites,
    /// The newest counter of each passkey, by its credential ID in
    /// base64url, with the time it was used.
    #[serde(default)]
    counters: BTreeMap<String, (u32, u64)>,
    #[serde(default)]
    pub es256: Option<Bytes>,
}

/// A request to `/authorize`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authorize {
    /// The client: for an app, its origin, such as
    /// `http://photos.localhost:7341`.
    pub client_id: String,
    /// Where the browser goes back to.
    pub redirect_uri: String,
    /// The PKCE challenge (`S256`). Confidential clients may send none.
    pub code_challenge: String,
    /// Given back to the client as it is.
    pub state: String,
    /// The scopes, with spaces between them. With `openid`, the client gets
    /// an ID token too.
    pub scope: String,
    /// Put in the ID token as it is (OpenID Connect).
    pub nonce: Option<String>,
    /// The thumbprint of the `DPoP` key that must change the code for
    /// tokens (RFC 9449, section 10).
    pub dpop_jkt: Option<String>,
}

/// What `navigator.credentials.get` gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasskeyAnswer {
    /// The credential ID (`rawId`).
    pub credential: Vec<u8>,
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// `userHandle`, for a discoverable passkey: see
    /// [`user_handle`](crate::accounts::user_handle).
    pub user_handle: Option<Vec<u8>>,
}

/// The account that a pairing code or an invite for a new person makes.
/// The caller makes the ID: the authority makes account IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAccount {
    pub id: String,
    pub name: String,
}

/// Who calls `/token` or `/revoke`, and how.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokenClient<'a> {
    pub client_id: &'a str,
    /// The secret, from `client_secret_basic` or `client_secret_post`.
    pub secret: Option<&'a str>,
    /// The `Origin` header.
    pub origin: Option<&'a str>,
    /// The `DPoP` header.
    pub proof: Option<&'a str>,
    /// The URL of the endpoint, as the proof names it.
    pub url: &'a str,
}

/// The session of fileos.app in a request: its access token and a `DPoP`
/// proof for `method` and `url`.
#[derive(Clone, Copy, Debug)]
pub struct SessionProof<'a> {
    pub access_token: &'a str,
    pub proof: &'a str,
    pub method: &'a str,
    pub url: &'a str,
}

/// The answer of `/token`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tokens {
    pub access_token: String,
    /// `DPoP`, or `Bearer` for a confidential client with no `DPoP` key.
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: String,
    /// With the `openid` scope: the ID token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// With the `openid` scope: `openid`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Clone, Debug)]
struct Code {
    client: String,
    sub: String,
    redirect: String,
    challenge: String,
    exp: u64,
    openid: bool,
    nonce: Option<String>,
    auth_time: u64,
    credential: Option<Bytes>,
    dpop_jkt: Option<String>,
}

/// What a new pair of tokens is for.
struct Grant {
    sub: String,
    aud: String,
    jkt: String,
    device: Option<PublicKey>,
    family: Hash,
    openid: bool,
    auth_time: u64,
    label: String,
    created: u64,
    credential: Option<Bytes>,
}

/// Who a code is for: an account that is there, or one to make.
enum Target {
    Existing(AccountView),
    New {
        id: String,
        name: String,
        admin: bool,
    },
}

/// Says if `scope` has `openid` in it.
fn has_openid(scope: &str) -> bool {
    scope.split(' ').any(|s| s == "openid")
}

fn invalid(why: &str) -> Error {
    Error::invalid(why.into())
}

/// The authorization server.
pub struct Auth {
    config: AuthConfig,
    state: AuthState,
    /// Signs access tokens.
    key: SecretKey,
    /// Sign ID tokens, one for each algorithm.
    signers: Vec<Box<dyn Signer + Send + Sync>>,
    seed: [u8; 32],
    counter: u64,
    challenges: BTreeMap<String, u64>,
    codes: BTreeMap<String, Code>,
    /// The IDs of `DPoP` proofs taken, with the time they may be dropped.
    jtis: BTreeMap<String, u64>,
    /// Records that the authority has not taken yet.
    registered: Vec<Registered>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Auth({}, {} refresh tokens)",
            self.config.issuer,
            self.state.refresh.len()
        )
    }
}

impl Auth {
    /// `key` signs access tokens; `signers` sign ID tokens. `seed` must be
    /// random: codes and tokens come from it.
    pub fn new(
        config: AuthConfig,
        key: SecretKey,
        signers: Vec<Box<dyn Signer + Send + Sync>>,
        state: AuthState,
        seed: [u8; 32],
    ) -> Self {
        Self {
            config,
            state,
            key,
            signers,
            seed,
            counter: 0,
            challenges: BTreeMap::new(),
            codes: BTreeMap::new(),
            jtis: BTreeMap::new(),
            registered: Vec::new(),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// What to keep on disk after a change.
    pub fn state(&self) -> &AuthState {
        &self.state
    }

    /// For the node, which keeps the records of its one account here.
    pub fn state_mut(&mut self) -> &mut AuthState {
        &mut self.state
    }

    /// The issuer of ID tokens.
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// The records that flows made since the last call, for the authority
    /// to keep.
    pub fn take_registered(&mut self) -> Vec<Registered> {
        std::mem::take(&mut self.registered)
    }

    /// The keys that sign ID tokens, as a JWK Set has them.
    pub fn jwks(&self) -> Vec<serde_json::Value> {
        self.signers.iter().map(|s| s.jwk()).collect()
    }

    /// The algorithms of ID tokens, for Discovery.
    pub fn id_token_algs(&self) -> Vec<&'static str> {
        self.signers.iter().map(|s| s.alg()).collect()
    }

    /// The invites and pairing codes that have not ended.
    pub fn invites(&self) -> &[Invite] {
        self.state.invites.list()
    }

    fn random(&mut self) -> String {
        self.counter += 1;
        let mut input = self.seed.to_vec();
        input.extend(self.counter.to_le_bytes());
        b64::encode(&sha256(&input))
    }

    /// Drops what has ended, so that nothing grows without a limit.
    fn prune(&mut self, now: u64) {
        self.challenges.retain(|_, exp| *exp > now);
        self.codes.retain(|_, c| c.exp > now);
        self.jtis.retain(|_, exp| *exp > now);
        self.state.refresh.retain(|r| r.exp > now);
        self.state.invites.prune(now);
        while self.state.counters.len() > MAX_COUNTERS {
            let oldest = self
                .state
                .counters
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.state.counters.remove(&k);
            }
        }
    }

    /// The client with this ID. fileos.app itself (the WebAuthn origin) is
    /// a client too, for its own session.
    fn client(&self, accounts: &dyn Accounts, id: &str) -> Option<Client> {
        if id == self.config.webauthn_origin {
            return Some(Client::app(id));
        }
        accounts.client(id)
    }

    /// The account `id`, if it may sign in: it is there and not off.
    fn live_account(accounts: &dyn Accounts, id: &str) -> Result<AccountView, Error> {
        accounts
            .account(id)
            .filter(|a| !a.off)
            .ok_or_else(|| invalid("the account is not there, or is off"))
    }

    /// Checks that a session of `sub` may still act: the account is not off,
    /// and its device key, if it has one, is not taken back.
    fn still_good(
        accounts: &dyn Accounts,
        sub: &str,
        device: Option<PublicKey>,
    ) -> Result<(), Error> {
        Self::live_account(accounts, sub)?;
        if let Some(key) = device
            && accounts.device(&key) != Some((sub.to_string(), false))
        {
            return Err(invalid("the device was taken back"));
        }
        Ok(())
    }
}

/// Codes, passkeys and sign-in.
impl Auth {
    /// A one-time pairing code, for the owner of the box. It makes the
    /// first admin account, or adds a passkey to it.
    pub fn setup_code(&mut self, now: u64) -> String {
        self.prune(now);
        let code = self.random();
        let ttl = self.config.setup_ttl;
        if self
            .state
            .invites
            .add(&code, now, ttl, None, true, true)
            .is_err()
        {
            // Full: the code that ends first makes room.
            if let Some(first) = self
                .state
                .invites
                .list()
                .iter()
                .min_by_key(|i| i.expires)
                .map(|i| i.hash)
            {
                self.state.invites.take_back(&first);
            }
            let _ = self.state.invites.add(&code, now, ttl, None, true, true);
        }
        code
    }

    /// An invite that lasts `ttl` seconds, made from 16 random bytes of the
    /// caller. With `account`, it resets the sign-in of that account;
    /// with none, it makes a new account (an admin with `admin`).
    ///
    /// # Errors
    ///
    /// When the account is not there, `ttl` is 0, or there are too many
    /// invites.
    pub fn invite(
        &mut self,
        accounts: &dyn Accounts,
        now: u64,
        ttl: u64,
        random: &[u8; 16],
        account: Option<&str>,
        admin: bool,
    ) -> Result<String, Error> {
        if let Some(id) = account
            && accounts.account(id).is_none()
        {
            return Err(invalid("no such account"));
        }
        self.state
            .invites
            .invite(now, ttl, random, account.map(str::to_string), admin)
    }

    /// A challenge for a passkey, which the page gives the browser. Each
    /// is good for one answer.
    pub fn challenge(&mut self, now: u64) -> String {
        self.prune(now);
        let c = self.random();
        self.challenges
            .insert(c.clone(), now + self.config.challenge_ttl);
        c
    }

    fn take_challenge(&mut self, challenge: &str, now: u64) -> Result<Vec<u8>, Error> {
        self.prune(now);
        self.challenges
            .remove(challenge)
            .and_then(|_| b64::decode(challenge))
            .ok_or_else(|| invalid("the challenge is not good, or has ended"))
    }

    fn target(accounts: &dyn Accounts, invite: &Invite, new: &NewAccount) -> Result<Target, Error> {
        match (&invite.account, invite.pairing) {
            (Some(id), _) => Self::live_account(accounts, id).map(Target::Existing),
            (None, true) => match accounts.account(&new.id) {
                Some(a) if a.off => Err(invalid("the account is off")),
                Some(a) => Ok(Target::Existing(a)),
                None => Ok(Target::New {
                    id: new.id.clone(),
                    name: new.name.clone(),
                    admin: true,
                }),
            },
            (None, false) if accounts.account(&new.id).is_some() => {
                Err(invalid("an account with this ID is there already"))
            }
            (None, false) => Ok(Target::New {
                id: new.id.clone(),
                name: new.name.clone(),
                admin: invite.admin,
            }),
        }
    }

    /// The account (ID and name) that a passkey made with `code` is for,
    /// for `user` of `navigator.credentials.create`. The code is not used
    /// up. `new` is the account to make if the code makes one.
    ///
    /// # Errors
    ///
    /// When the code is not good, or its account cannot sign in.
    pub fn register_account(
        &self,
        accounts: &dyn Accounts,
        code: &str,
        new: &NewAccount,
        now: u64,
    ) -> Result<(String, String), Error> {
        let invite = self.state.invites.peek(code, now)?;
        Ok(match Self::target(accounts, invite, new)? {
            Target::Existing(a) => (a.id, a.name),
            Target::New { id, name, .. } => (id, name),
        })
    }

    /// Registers a passkey with a pairing code or an invite, and a
    /// challenge. The code is used up. Gives back the account; the records
    /// are in [`Auth::take_registered`].
    ///
    /// # Errors
    ///
    /// When the code or the answer is not good, or the passkey is of
    /// another account.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one WebAuthn answer"
    )]
    pub fn register(
        &mut self,
        accounts: &dyn Accounts,
        code: &str,
        new: &NewAccount,
        challenge: &str,
        client_data: &[u8],
        attestation: &[u8],
        now: u64,
    ) -> Result<String, Error> {
        self.prune(now);
        let invite = self.state.invites.peek(code, now)?.clone();
        let target = Self::target(accounts, &invite, new)?;
        let c = self.take_challenge(challenge, now)?;
        let key = webauthn::register(
            client_data,
            attestation,
            &c,
            &self.config.webauthn_origin,
            &self.config.rp_id,
        )?;
        let (account, make) = match target {
            Target::Existing(a) => (a.id, None),
            Target::New { id, name, admin } => (id.clone(), Some((id, name, admin))),
        };
        if accounts
            .by_credential(&key.id.0)
            .is_some_and(|p| p.account != account)
        {
            return Err(invalid("the passkey is of another account"));
        }
        self.state.invites.redeem(code, now)?;
        let ceremony = if invite.pairing {
            Ceremony::Pairing
        } else {
            Ceremony::Invite { code: invite.hash }
        };
        if let Some((account, name, admin)) = make {
            self.registered.push(Registered {
                act: Act::NewAccount {
                    account,
                    name,
                    admin,
                },
                ceremony: Some(ceremony.clone()),
            });
        }
        self.state
            .counters
            .insert(b64::encode(&key.id.0), (key.count, now));
        self.registered.push(Registered {
            act: Act::AddPasskey {
                account: account.clone(),
                credential: key.id,
                public_key: key.public,
                alg: key.alg,
            },
            ceremony: Some(ceremony),
        });
        Ok(account)
    }

    /// Checks a passkey answer to `challenge`. Gives back the account and
    /// the credential.
    fn passkey(
        &mut self,
        accounts: &dyn Accounts,
        answer: &PasskeyAnswer,
        challenge: &str,
        now: u64,
    ) -> Result<(AccountView, Bytes), Error> {
        let c = self.take_challenge(challenge, now)?;
        let stored = accounts
            .by_credential(&answer.credential)
            .ok_or_else(|| invalid("no such passkey"))?;
        // WebAuthn Level 2, section 7.2, step 6: the user handle must be of
        // the owner of the passkey. It is checked when the accounts know the
        // handle of this passkey.
        if let (Some(h), Some(want)) = (answer.user_handle.as_deref(), stored.handle.as_ref())
            && h != want
        {
            return Err(invalid("the passkey is of another account"));
        }
        let account = Self::live_account(accounts, &stored.account)?;
        let id = b64::encode(&stored.credential.0);
        let seen = self.state.counters.get(&id).map_or(0, |(n, _)| *n);
        let key = Passkey {
            id: stored.credential.clone(),
            alg: stored.alg,
            public: stored.public_key,
            count: stored.count.max(seen),
        };
        let count = webauthn::verify(
            &key,
            &answer.client_data,
            &answer.auth_data,
            &answer.signature,
            &c,
            &self.config.webauthn_origin,
            &self.config.rp_id,
        )?;
        self.state.counters.insert(id, (count, now));
        Ok((account, stored.credential))
    }

    /// Checks a request to `/authorize`: the client, the redirect URI, PKCE
    /// and the nonce. Gives back the client.
    ///
    /// # Errors
    ///
    /// When the request is not good. Then the browser must not be sent to
    /// the redirect URI.
    pub fn check_authorize(
        &self,
        accounts: &dyn Accounts,
        req: &Authorize,
    ) -> Result<Client, Error> {
        let client = self
            .client(accounts, &req.client_id)
            .filter(|c| c.id != self.config.webauthn_origin)
            .ok_or_else(|| invalid("no such client"))?;
        if !client.redirect_ok(&req.redirect_uri) {
            return Err(invalid("the redirect URI is not one of the client's"));
        }
        let pkce = req.code_challenge.len() == 43
            || (!client.is_public() && req.code_challenge.is_empty());
        if !pkce {
            return Err(invalid("a PKCE challenge (S256) is needed"));
        }
        if req.nonce.as_ref().is_some_and(|n| n.len() > MAX_NONCE) {
            return Err(invalid("the nonce is too long"));
        }
        // The code of a service origin makes its key a device of the
        // account, so it must be bound to that key from the start (RFC
        // 9449, section 10): one who gets the code and the verifier cannot
        // use it with a key of their own.
        let jkt_ok = req.dpop_jkt.as_ref().is_some_and(|j| j.len() == 43);
        if matches!(client.kind, ClientKind::ServiceOrigin { .. }) && !jkt_ok {
            return Err(invalid(
                "a service origin binds its code to its key with dpop_jkt",
            ));
        }
        if req.dpop_jkt.as_ref().is_some_and(|j| j.len() != 43) {
            return Err(invalid("dpop_jkt is not a SHA-256 thumbprint"));
        }
        Ok(client)
    }

    /// The redirect URI with `query` and the state.
    fn back(req: &Authorize, query: &str) -> String {
        let sep = if req.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{sep}{query}&state={}",
            req.redirect_uri,
            percent(&req.state)
        )
    }

    /// Makes a code for `account`, and gives the URL to send the browser
    /// to.
    fn code_for(
        &mut self,
        client: &Client,
        req: &Authorize,
        account: &AccountView,
        auth_time: u64,
        credential: Option<Bytes>,
        now: u64,
    ) -> Result<String, Error> {
        if !client.group_ok(account) {
            return Err(Error::denied(
                "the account is not in a group of this client".into(),
            ));
        }
        let code = self.random();
        self.codes.insert(
            code.clone(),
            Code {
                client: client.id.clone(),
                sub: account.id.clone(),
                redirect: req.redirect_uri.clone(),
                challenge: req.code_challenge.clone(),
                exp: now + self.config.code_ttl,
                openid: has_openid(&req.scope),
                nonce: req.nonce.clone(),
                auth_time,
                credential,
                dpop_jkt: req.dpop_jkt.clone(),
            },
        );
        Ok(Self::back(req, &format!("code={code}")))
    }

    /// Signs the person in with a passkey, and lets the client act for
    /// them. Gives back the URL to send the browser to, with the code.
    ///
    /// # Errors
    ///
    /// When the request or the passkey answer is not good, or the account
    /// may not use the client.
    pub fn authorize(
        &mut self,
        accounts: &dyn Accounts,
        req: &Authorize,
        answer: &PasskeyAnswer,
        challenge: &str,
        now: u64,
    ) -> Result<String, Error> {
        let client = self.check_authorize(accounts, req)?;
        let (account, credential) = self.passkey(accounts, answer, challenge, now)?;
        self.code_for(&client, req, &account, now, Some(credential), now)
    }

    /// `/authorize` with `prompt=none` (OpenID Connect Core 1.0, section
    /// 3.1.2.1): with a live session of fileos.app, a code at once, with no
    /// passkey; with none, the redirect URI with `error=login_required`.
    ///
    /// # Errors
    ///
    /// When the request is not good: then there is no redirect.
    pub fn authorize_silently(
        &mut self,
        accounts: &dyn Accounts,
        req: &Authorize,
        session: Option<&SessionProof<'_>>,
        now: u64,
    ) -> Result<String, Error> {
        let client = self.check_authorize(accounts, req)?;
        let signed_in = session.map(|s| self.session(accounts, s, now));
        match signed_in {
            Some(Ok((account, auth_time, credential))) => {
                match self.code_for(&client, req, &account, auth_time, credential, now) {
                    Ok(url) => Ok(url),
                    Err(e) if e.is_denied() => Ok(Self::back(req, "error=access_denied")),
                    Err(e) => Err(e),
                }
            }
            _ => Ok(Self::back(req, "error=login_required")),
        }
    }

    /// Checks a session of fileos.app. Gives back the account, the time it
    /// signed in, and the passkey it used.
    fn session(
        &mut self,
        accounts: &dyn Accounts,
        s: &SessionProof<'_>,
        now: u64,
    ) -> Result<(AccountView, u64, Option<Bytes>), Error> {
        let claims = token::check(s.access_token, self.key.public(), now)?;
        if claims.aud != self.config.webauthn_origin || is_bearer(&claims.jkt) {
            return Err(invalid("not a session of fileos.app"));
        }
        let row = self.live_row(&claims)?.clone();
        Self::still_good(accounts, &claims.sub, row.device)?;
        let (jkt, _) = self.proof(s.proof, s.url, now, Some(s.access_token), s.method)?;
        if jkt != claims.jkt {
            return Err(invalid("the session is bound to another key"));
        }
        let account = Self::live_account(accounts, &claims.sub)?;
        Ok((account, row.auth_time, row.credential))
    }

    /// Signs fileos.app itself in, with a passkey: a session, bound to the
    /// `DPoP` key of `proof` (made for `POST` to `url`), which lets
    /// [`Auth::authorize_silently`] give codes.
    ///
    /// # Errors
    ///
    /// When the passkey answer or the proof is not good.
    pub fn sign_in_session(
        &mut self,
        accounts: &dyn Accounts,
        answer: &PasskeyAnswer,
        challenge: &str,
        proof: &str,
        url: &str,
        now: u64,
    ) -> Result<Tokens, Error> {
        let (account, credential) = self.passkey(accounts, answer, challenge, now)?;
        let (jkt, _) = self.proof(proof, url, now, None, "POST")?;
        let family = Hash(sha256(format!("session{}", self.random()).as_bytes()));
        let grant = Grant {
            sub: account.id,
            aud: self.config.webauthn_origin.clone(),
            jkt,
            device: None,
            family,
            openid: false,
            auth_time: now,
            label: "fileos.app".into(),
            created: now,
            credential: Some(credential),
        };
        Ok(self.tokens(grant, None, now))
    }
}

/// Tokens.
impl Auth {
    /// Checks a `DPoP` proof, and that it was not used before. Gives back
    /// the thumbprint of its key, and the key when it is Ed25519.
    fn proof(
        &mut self,
        proof: &str,
        url: &str,
        now: u64,
        token: Option<&str>,
        method: &str,
    ) -> Result<(String, Option<PublicKey>), Error> {
        let p = dpop::check(proof, method, url, now, token)?;
        if self.jtis.contains_key(&p.jti) {
            return Err(invalid("a DPoP proof that was used before"));
        }
        self.jtis.insert(p.jti, now + 2 * dpop::SKEW);
        // The proof is good, so its header is a JWK whose thumbprint this
        // is.
        let key = proof
            .split('.')
            .next()
            .and_then(b64::decode)
            .and_then(|h| serde_json::from_slice::<serde_json::Value>(&h).ok())
            .and_then(|h| serde_json::from_value::<dpop::Jwk>(h["jwk"].clone()).ok())
            .filter(|j| j.kty == "OKP" && j.crv == "Ed25519" && j.thumbprint() == p.jkt)
            .and_then(|j| b64::decode(&j.x))
            .and_then(|x| PublicKey::try_from(x.as_slice()).ok());
        Ok((p.jkt, key))
    }

    /// Checks who calls `/token` or `/revoke`.
    fn authenticate(&self, accounts: &dyn Accounts, tc: &TokenClient<'_>) -> Result<Client, Error> {
        let denied = |why: &str| Error::denied(why.into());
        let client = self
            .client(accounts, tc.client_id)
            .ok_or_else(|| denied("no such client"))?;
        if !client.secret_ok(tc.secret) {
            return Err(denied("the client secret is not good"));
        }
        if let Some(origin) = client.origin()
            && tc.origin != Some(origin)
        {
            return Err(denied("the request is not from the client's origin"));
        }
        Ok(client)
    }

    /// An ID token (OpenID Connect Core 1.0, section 2), with the key of
    /// the client's algorithm.
    fn id_token(
        &self,
        client: &Client,
        sub: &str,
        auth_time: u64,
        nonce: Option<&str>,
        now: u64,
    ) -> Result<String, Error> {
        let signer = self
            .signers
            .iter()
            .find(|s| s.alg() == client.id_token_alg)
            .ok_or_else(|| {
                Error::unavailable(format!("no key signs {} ID tokens", client.id_token_alg))
            })?;
        let mut claims = serde_json::json!({
            "iss": self.config.issuer,
            "sub": sub,
            "aud": client.id,
            "exp": now + self.config.id_ttl,
            "iat": now,
            "auth_time": auth_time,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        Ok(signer::sign(&claims, "JWT", signer.as_ref()))
    }

    fn tokens(&mut self, grant: Grant, id_token: Option<String>, now: u64) -> Tokens {
        let access_token = token::issue(
            &token::Claims {
                sub: grant.sub.clone(),
                aud: grant.aud.clone(),
                jkt: grant.jkt.clone(),
                sign_in: grant.family,
                exp: now + self.config.access_ttl,
                openid: grant.openid,
            },
            &self.key,
        );
        let refresh_token = self.random();
        let token_type = if is_bearer(&grant.jkt) {
            "Bearer"
        } else {
            "DPoP"
        };
        self.state.refresh.push(Refresh {
            hash: Hash(sha256(refresh_token.as_bytes())),
            sub: grant.sub,
            aud: grant.aud,
            jkt: grant.jkt,
            family: grant.family,
            exp: now + self.config.refresh_ttl,
            used: false,
            openid: grant.openid,
            auth_time: grant.auth_time,
            device: grant.device,
            label: grant.label,
            created: grant.created,
            last_used: now,
            credential: grant.credential,
        });
        Tokens {
            access_token,
            token_type,
            expires_in: self.config.access_ttl,
            refresh_token,
            scope: id_token.is_some().then(|| "openid".to_string()),
            id_token,
        }
    }

    /// The key a new grant is bound to: the key of the proof, or none for
    /// a client that may have bearer tokens.
    fn bind(
        &mut self,
        client: &Client,
        tc: &TokenClient<'_>,
        family: &Hash,
        now: u64,
    ) -> Result<(String, Option<PublicKey>), Error> {
        match tc.proof {
            Some(p) => self.proof(p, tc.url, now, None, "POST"),
            None if client.dpop == Dpop::Optional => Ok((bearer(family), None)),
            None => Err(invalid("a DPoP proof is needed")),
        }
    }

    /// Changes a code for tokens (`grant_type=authorization_code`). For a
    /// service origin, the Ed25519 key of the proof becomes a device of
    /// the account: see [`Auth::take_registered`].
    ///
    /// # Errors
    ///
    /// When the client, the code, the verifier or the proof is not good. A
    /// code is good for one try. An error about the client is
    /// [`Error::is_denied`] (`invalid_client`).
    pub fn token_from_code(
        &mut self,
        accounts: &dyn Accounts,
        tc: &TokenClient<'_>,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        now: u64,
    ) -> Result<Tokens, Error> {
        self.prune(now);
        let client = self.authenticate(accounts, tc)?;
        let c = self
            .codes
            .remove(code)
            .ok_or_else(|| invalid("the code is not good, or has ended"))?;
        let pkce = if c.challenge.is_empty() {
            !client.is_public()
        } else {
            pkce::check(verifier, &c.challenge)
        };
        if c.client != client.id || c.redirect != redirect_uri || !pkce {
            return Err(invalid("the code is not for this client"));
        }
        let family = Hash(sha256(format!("{code}{}", self.random()).as_bytes()));
        let (jkt, key) = self.bind(&client, tc, &family, now)?;
        if c.dpop_jkt.as_ref().is_some_and(|want| *want != jkt) {
            return Err(invalid("the code is bound to another key"));
        }
        let account = Self::live_account(accounts, &c.sub)?;
        let device = match client.kind {
            ClientKind::ServiceOrigin { .. } => {
                Some(self.service_device(accounts, &client, &account, key, c.credential.clone())?)
            }
            _ => None,
        };
        let id_token = if c.openid {
            Some(self.id_token(&client, &c.sub, c.auth_time, c.nonce.as_deref(), now)?)
        } else {
            None
        };
        let grant = Grant {
            sub: c.sub,
            aud: client.id.clone(),
            jkt,
            device,
            family,
            openid: c.openid,
            auth_time: c.auth_time,
            label: client.id,
            created: now,
            credential: c.credential,
        };
        Ok(self.tokens(grant, id_token, now))
    }

    /// The device key of a service origin: the Ed25519 key of its proof. A
    /// key that is new is registered for the account, by the passkey of
    /// the sign-in.
    fn service_device(
        &mut self,
        accounts: &dyn Accounts,
        client: &Client,
        account: &AccountView,
        key: Option<PublicKey>,
        credential: Option<Bytes>,
    ) -> Result<PublicKey, Error> {
        let key = key.ok_or_else(|| {
            invalid("a service origin proves itself with an Ed25519 key: its device key")
        })?;
        match accounts.device(&key) {
            Some((a, false)) if a == account.id => {}
            Some(_) => {
                return Err(invalid(
                    "the device key is of another account, or taken back",
                ));
            }
            None => {
                let credential =
                    credential.ok_or_else(|| invalid("a new device needs a passkey sign-in"))?;
                self.registered.push(Registered {
                    act: Act::AddDevice {
                        account: account.id.clone(),
                        key,
                        label: client.id.clone(),
                    },
                    ceremony: Some(Ceremony::Passkey { credential }),
                });
            }
        }
        Ok(key)
    }

    /// Changes a refresh token for new tokens (`grant_type=refresh_token`).
    /// The refresh token is used up.
    ///
    /// # Errors
    ///
    /// When the token is not good, is for another client or key, its
    /// account is off or its device taken back, or it was used before: then
    /// all the tokens of that sign-in are taken back.
    pub fn token_from_refresh(
        &mut self,
        accounts: &dyn Accounts,
        tc: &TokenClient<'_>,
        refresh: &str,
        now: u64,
    ) -> Result<Tokens, Error> {
        self.prune(now);
        let client = self.authenticate(accounts, tc)?;
        let hash = Hash(sha256(refresh.as_bytes()));
        let Some(r) = self.state.refresh.iter_mut().find(|r| r.hash == hash) else {
            return Err(invalid("the refresh token is not good"));
        };
        if r.used {
            let family = r.family;
            self.state.refresh.retain(|r| r.family != family);
            return Err(invalid(
                "the refresh token was used before; the sign-in is taken back",
            ));
        }
        r.used = true;
        let r = r.clone();
        if r.aud != client.id {
            return Err(invalid("the refresh token is not for this client"));
        }
        match tc.proof {
            None if is_bearer(&r.jkt) => {}
            Some(p) if !is_bearer(&r.jkt) => {
                if self.proof(p, tc.url, now, None, "POST")?.0 != r.jkt {
                    return Err(invalid("the refresh token is bound to another key"));
                }
            }
            _ => return Err(invalid("the refresh token is bound to a key, or to none")),
        }
        Self::still_good(accounts, &r.sub, r.device)?;
        // The same person and time of sign-in as the first ID token, and no
        // nonce (OpenID Connect Core 1.0, section 12.2).
        let id_token = if r.openid {
            Some(self.id_token(&client, &r.sub, r.auth_time, None, now)?)
        } else {
            None
        };
        let grant = Grant {
            sub: r.sub,
            aud: r.aud,
            jkt: r.jkt,
            device: r.device,
            family: r.family,
            openid: r.openid,
            auth_time: r.auth_time,
            label: r.label,
            created: r.created,
            credential: r.credential,
        };
        Ok(self.tokens(grant, id_token, now))
    }

    /// Takes back a refresh token and all the tokens of its sign-in (RFC
    /// 7009). Unknown tokens are not an error.
    pub fn revoke(&mut self, refresh: &str) {
        let hash = Hash(sha256(refresh.as_bytes()));
        if let Some(family) = self
            .state
            .refresh
            .iter()
            .find(|r| r.hash == hash)
            .map(|r| r.family)
        {
            self.state.refresh.retain(|r| r.family != family);
        }
    }

    /// [`Auth::revoke`] for a client that `tc` shows: only its own tokens
    /// (RFC 7009, section 2.1).
    ///
    /// # Errors
    ///
    /// When the client is not good ([`Error::is_denied`]).
    pub fn revoke_as(
        &mut self,
        accounts: &dyn Accounts,
        tc: &TokenClient<'_>,
        refresh: &str,
    ) -> Result<(), Error> {
        let client = self.authenticate(accounts, tc)?;
        let hash = Hash(sha256(refresh.as_bytes()));
        if self
            .state
            .refresh
            .iter()
            .any(|r| r.hash == hash && r.aud == client.id)
        {
            self.revoke(refresh);
        }
        Ok(())
    }

    /// Takes back every sign-in, for example when a passkey is lost.
    pub fn revoke_all(&mut self) {
        self.state.refresh.clear();
    }

    /// The sessions of an account, the newest first.
    pub fn sessions(&self, account: &str) -> Vec<Session> {
        sessions::list(&self.state.refresh, account)
    }

    /// Takes back a session of `account`. Says if there was one.
    pub fn revoke_session(&mut self, account: &str, id: &str) -> bool {
        let before = self.state.refresh.len();
        self.state
            .refresh
            .retain(|r| r.sub != account || sessions::session_id(&r.family) != id);
        self.state.refresh.len() != before
    }

    /// Takes back a device key: its sessions end, and a record says so.
    pub fn take_back_device(&mut self, key: PublicKey) {
        self.state.refresh.retain(|r| r.device != Some(key));
        self.registered.push(Registered {
            act: Act::RemoveDevice { key },
            ceremony: None,
        });
    }

    /// The live refresh row of an access token: its own sign-in was not
    /// taken back. Another sign-in with the same key does not count.
    fn live_row(&self, claims: &token::Claims) -> Result<&Refresh, Error> {
        self.state
            .refresh
            .iter()
            .find(|r| {
                r.family == claims.sign_in
                    && r.jkt == claims.jkt
                    && r.aud == claims.aud
                    && r.sub == claims.sub
            })
            .ok_or_else(|| invalid("the sign-in was taken back"))
    }

    /// Checks a request to an app: `Authorization: DPoP <token>` and the
    /// `DPoP` proof for this method and URL. Gives back the account.
    ///
    /// # Errors
    ///
    /// When the token or proof is not good, the token is for another app,
    /// or the sign-in, its account or its device was taken back.
    #[expect(clippy::too_many_arguments, reason = "the parts of one request")]
    pub fn check(
        &mut self,
        accounts: &dyn Accounts,
        access_token: &str,
        proof: &str,
        method: &str,
        url: &str,
        app_origin: &str,
        now: u64,
    ) -> Result<String, Error> {
        let claims = token::check(access_token, self.key.public(), now)?;
        if claims.aud != app_origin {
            return Err(invalid("the access token is for another app"));
        }
        if is_bearer(&claims.jkt) {
            return Err(invalid("a DPoP token is needed"));
        }
        // A token stays good only while its sign-in is not taken back.
        let device = self.live_row(&claims)?.device;
        Self::still_good(accounts, &claims.sub, device)?;
        if self.proof(proof, url, now, Some(access_token), method)?.0 != claims.jkt {
            return Err(invalid("the access token is bound to another key"));
        }
        Ok(claims.sub)
    }

    /// The `UserInfo` endpoint (OpenID Connect Core 1.0, section 5.3): the
    /// token and, for a token bound to a key, its proof, and a sign-in with
    /// the `openid` scope. With `origin` (a request from a browser), the
    /// token must be for that origin. Gives back the account.
    ///
    /// # Errors
    ///
    /// When the token or proof is not good, or the sign-in had no `openid`
    /// scope.
    #[expect(clippy::too_many_arguments, reason = "the parts of one request")]
    pub fn userinfo(
        &mut self,
        accounts: &dyn Accounts,
        access_token: &str,
        proof: Option<&str>,
        method: &str,
        url: &str,
        origin: Option<&str>,
        now: u64,
    ) -> Result<String, Error> {
        let claims = token::check(access_token, self.key.public(), now)?;
        if !claims.openid {
            return Err(Error::denied("the sign-in has no openid scope".into()));
        }
        if origin.is_some_and(|o| o != claims.aud) {
            return Err(invalid("the access token is for another client"));
        }
        let device = self.live_row(&claims)?.device;
        Self::still_good(accounts, &claims.sub, device)?;
        match (is_bearer(&claims.jkt), proof) {
            (true, None) => {}
            (false, Some(p)) => {
                if self.proof(p, url, now, Some(access_token), method)?.0 != claims.jkt {
                    return Err(invalid("the access token is bound to another key"));
                }
            }
            _ => return Err(invalid("a DPoP token needs a proof, a bearer token none")),
        }
        Ok(claims.sub)
    }
}

/// App passwords.
impl Auth {
    /// Makes an app password for `account`, from 16 random bytes of the
    /// caller. Gives back the secret, to show one time: only its hash is in
    /// the record. `id` is the ID of the record, which the authority makes.
    ///
    /// # Errors
    ///
    /// When the account cannot sign in.
    pub fn new_app_password(
        &mut self,
        accounts: &dyn Accounts,
        account: &str,
        id: &str,
        random: &[u8; 16],
        label: &str,
        scopes: &[String],
    ) -> Result<String, Error> {
        Self::live_account(accounts, account)?;
        let secret = b64::encode(random);
        self.registered.push(Registered {
            act: Act::AddAppPassword {
                account: account.into(),
                id: id.into(),
                hash: secret_hash(&secret),
                label: label.into(),
                scopes: scopes.to_vec(),
            },
            ceremony: None,
        });
        Ok(secret)
    }

    /// Takes back an app password.
    pub fn take_back_app_password(&mut self, id: &str) {
        self.registered.push(Registered {
            act: Act::RemoveAppPassword { id: id.into() },
            ceremony: None,
        });
    }

    /// The account of an app password, for clients such as `WebDAV` ones,
    /// with HTTP Basic: `user` is the account ID or name.
    pub fn check_app_password(
        &self,
        accounts: &dyn Accounts,
        user: &str,
        secret: &str,
    ) -> Option<String> {
        let account = accounts.app_password(user, secret)?;
        Self::live_account(accounts, &account).ok().map(|a| a.id)
    }
}

/// Percent-encodes text for a query.
fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::testing::Memory;
    use crate::accounts::user_handle;
    use crate::dpop::testing::Key;
    use crate::jws;
    use crate::signer::{EdDsa, Es256, SystemRandom};
    use crate::webauthn::testing::Authenticator;

    const KERNEL: &str = "http://fileos.localhost:7341";
    const RP: &str = "fileos.localhost";
    const APP: &str = "http://photos.localhost:7341";
    const TOKEN_URL: &str = "http://fileos.localhost:7341/token";
    const PERSON: &str = "did:fos:ming";

    /// The server and the accounts, which keep what the flows give back.
    struct T {
        auth: Auth,
        acc: Memory,
    }

    impl T {
        fn keep(&mut self) -> Vec<Registered> {
            let r = self.auth.take_registered();
            self.acc.keep(&r);
            r
        }

        /// `/token` with a code, from the origin of a public client.
        #[expect(clippy::too_many_arguments, reason = "as the old API had them")]
        fn token_from_code(
            &mut self,
            code: &str,
            verifier: &str,
            client_id: &str,
            redirect_uri: &str,
            proof: &str,
            url: &str,
            now: u64,
        ) -> Result<Tokens, Error> {
            let tc = public(client_id, Some(proof), url);
            let r = self
                .auth
                .token_from_code(&self.acc, &tc, code, verifier, redirect_uri, now);
            self.keep();
            r
        }

        fn token_from_refresh(
            &mut self,
            refresh: &str,
            client_id: &str,
            proof: &str,
            url: &str,
            now: u64,
        ) -> Result<Tokens, Error> {
            let tc = public(client_id, Some(proof), url);
            self.auth.token_from_refresh(&self.acc, &tc, refresh, now)
        }

        fn check(
            &mut self,
            token: &str,
            proof: &str,
            method: &str,
            url: &str,
            origin: &str,
            now: u64,
        ) -> Result<String, Error> {
            self.auth
                .check(&self.acc, token, proof, method, url, origin, now)
        }
    }

    fn public<'a>(client_id: &'a str, proof: Option<&'a str>, url: &'a str) -> TokenClient<'a> {
        TokenClient {
            client_id,
            secret: None,
            origin: Some(client_id),
            proof,
            url,
        }
    }

    fn signers() -> Vec<Box<dyn Signer + Send + Sync>> {
        let rng = SystemRandom::new();
        let es = Es256::new(&Es256::pkcs8(&rng).unwrap().0, rng).unwrap();
        vec![
            Box::new(EdDsa::new(SecretKey::from_seed(&[9; 32]))),
            Box::new(es),
        ]
    }

    /// A node as today: the kernel at `fileos.localhost`, and the photos
    /// app.
    fn auth() -> T {
        let config = AuthConfig {
            rp_id: RP.into(),
            webauthn_origin: KERNEL.into(),
            ..AuthConfig::new(KERNEL)
        };
        with_config(config)
    }

    fn with_config(config: AuthConfig) -> T {
        let auth = Auth::new(
            config,
            SecretKey::from_seed(&[9; 32]),
            signers(),
            AuthState::default(),
            [1; 32],
        );
        let mut acc = Memory::default();
        acc.clients.push(Client::app(APP));
        T { auth, acc }
    }

    fn ming() -> NewAccount {
        NewAccount {
            id: PERSON.into(),
            name: "ming".into(),
        }
    }

    fn answer(a: &mut Authenticator, challenge: &str, origin: &str, rp: &str) -> PasskeyAnswer {
        let ans = a.get(&b64::decode(challenge).unwrap(), origin, rp);
        PasskeyAnswer {
            credential: a.id.clone(),
            client_data: ans.client_data,
            auth_data: ans.auth_data,
            signature: ans.signature,
            user_handle: ans.user_handle,
        }
    }

    fn request(scope: &str, nonce: Option<&str>) -> Authorize {
        Authorize {
            client_id: APP.into(),
            redirect_uri: format!("{APP}/callback"),
            code_challenge: pkce::challenge(&"a".repeat(43)),
            state: "s 1".into(),
            scope: scope.into(),
            nonce: nonce.map(Into::into),
            dpop_jkt: None,
        }
    }

    fn code_of(url: &str) -> String {
        url.split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string()
    }

    /// Signs in for the photos app. Gives back the code and the verifier.
    fn sign_in(t: &mut T, a: &mut Authenticator) -> (String, String) {
        sign_in_with(t, a, "", None)
    }

    fn sign_in_with(
        t: &mut T,
        a: &mut Authenticator,
        scope: &str,
        nonce: Option<&str>,
    ) -> (String, String) {
        let verifier = "a".repeat(43);
        let req = request(scope, nonce);
        let c = t.auth.challenge(100);
        let ans = answer(a, &c, KERNEL, RP);
        let url = t.auth.authorize(&t.acc, &req, &ans, &c, 100).unwrap();
        assert!(url.starts_with(&format!("{APP}/callback?code=")));
        assert!(url.ends_with("&state=s%201"));
        (code_of(&url), verifier)
    }

    /// Registers a passkey for `new` with `code`.
    fn register_with(
        t: &mut T,
        a: &mut Authenticator,
        code: &str,
        new: &NewAccount,
    ) -> Result<String, Error> {
        let c = t.auth.challenge(0);
        let (client, object) = a.create(&b64::decode(&c).unwrap(), KERNEL, RP);
        let r = t.auth.register(&t.acc, code, new, &c, &client, &object, 1);
        t.keep();
        r
    }

    /// Registers a passkey with a pairing code.
    fn register(t: &mut T, a: &mut Authenticator) {
        let setup = t.auth.setup_code(0);
        assert_eq!(register_with(t, a, &setup, &ming()).unwrap(), PERSON);
        // A pairing code is good once.
        register_with(t, a, &setup, &ming()).unwrap_err();
    }

    #[test]
    fn the_whole_flow() {
        let (mut auth, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut auth, &mut a);
        let (code, verifier) = sign_in(&mut auth, &mut a);

        // A wrong verifier uses up the code.
        let p = browser.proof("POST", TOKEN_URL, 100, "j1", None);
        auth.token_from_code(
            &code,
            &"b".repeat(43),
            APP,
            &format!("{APP}/callback"),
            &p,
            TOKEN_URL,
            100,
        )
        .unwrap_err();
        let (code, verifier) = {
            let _ = verifier;
            sign_in(&mut auth, &mut a)
        };
        let p = browser.proof("POST", TOKEN_URL, 100, "j2", None);
        let t = auth
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        assert_eq!(t.token_type, "DPoP");

        // The app sends the token with a proof; the kernel says who it is.
        let url = format!("{APP}/photos");
        let p = browser.proof("GET", &url, 110, "j3", Some(&t.access_token));
        assert_eq!(
            auth.check(&t.access_token, &p, "GET", &url, APP, 110)
                .unwrap(),
            "did:fos:ming"
        );
        // The same proof again, another app, another key, or later.
        auth.check(&t.access_token, &p, "GET", &url, APP, 110)
            .unwrap_err();
        let p = browser.proof("GET", &url, 110, "j4", Some(&t.access_token));
        auth.check(
            &t.access_token,
            &p,
            "GET",
            &url,
            "http://chat.localhost:7341",
            110,
        )
        .unwrap_err();
        let thief = Key::new().proof("GET", &url, 110, "j5", Some(&t.access_token));
        auth.check(&t.access_token, &thief, "GET", &url, APP, 110)
            .unwrap_err();
        let p = browser.proof("GET", &url, 100 + ACCESS_TTL, "j6", Some(&t.access_token));
        auth.check(&t.access_token, &p, "GET", &url, APP, 100 + ACCESS_TTL)
            .unwrap_err();

        // Refresh: a new pair; the old refresh token used again takes back
        // the whole sign-in.
        let p = browser.proof("POST", TOKEN_URL, 200, "j7", None);
        let t2 = auth
            .token_from_refresh(&t.refresh_token, APP, &p, TOKEN_URL, 200)
            .unwrap();
        let p = browser.proof("POST", TOKEN_URL, 201, "j8", None);
        auth.token_from_refresh(&t.refresh_token, APP, &p, TOKEN_URL, 201)
            .unwrap_err();
        let p = browser.proof("POST", TOKEN_URL, 202, "j9", None);
        auth.token_from_refresh(&t2.refresh_token, APP, &p, TOKEN_URL, 202)
            .unwrap_err();
        let p = browser.proof("GET", &url, 203, "j10", Some(&t2.access_token));
        auth.check(&t2.access_token, &p, "GET", &url, APP, 203)
            .unwrap_err();
    }

    #[test]
    fn revoke_takes_back_the_sign_in() {
        let (mut auth, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut auth, &mut a);
        let (code, verifier) = sign_in(&mut auth, &mut a);
        let p = browser.proof("POST", TOKEN_URL, 100, "j1", None);
        let t = auth
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        auth.auth.revoke(&t.refresh_token);
        let url = format!("{APP}/x");
        let p = browser.proof("GET", &url, 101, "j2", Some(&t.access_token));
        auth.check(&t.access_token, &p, "GET", &url, APP, 101)
            .unwrap_err();
    }

    #[test]
    fn revoke_ends_only_its_own_sign_in_when_one_key_signs_in_twice() {
        let (mut auth, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut auth, &mut a);
        let mut tokens = Vec::new();
        for (i, jti) in ["j1", "j2"].into_iter().enumerate() {
            let (code, verifier) = sign_in(&mut auth, &mut a);
            let p = browser.proof("POST", TOKEN_URL, 100, jti, None);
            tokens.push(
                auth.token_from_code(
                    &code,
                    &verifier,
                    APP,
                    &format!("{APP}/callback"),
                    &p,
                    TOKEN_URL,
                    100 + i as u64,
                )
                .unwrap(),
            );
        }
        // The same browser key signed in twice; the first sign-in is taken
        // back.
        auth.auth.revoke(&tokens[0].refresh_token);
        let url = format!("{APP}/x");
        let p = browser.proof("GET", &url, 110, "j3", Some(&tokens[0].access_token));
        auth.check(&tokens[0].access_token, &p, "GET", &url, APP, 110)
            .unwrap_err();
        // The second sign-in still works.
        let p = browser.proof("GET", &url, 110, "j4", Some(&tokens[1].access_token));
        assert_eq!(
            auth.check(&tokens[1].access_token, &p, "GET", &url, APP, 110)
                .unwrap(),
            PERSON
        );
    }

    #[test]
    fn a_redirect_to_another_origin_is_not_taken() {
        let (mut auth, mut a) = (auth(), Authenticator::new());
        register(&mut auth, &mut a);
        let req = Authorize {
            client_id: APP.into(),
            redirect_uri: "http://evil.localhost:7341/x".into(),
            code_challenge: pkce::challenge(&"a".repeat(43)),
            ..Authorize::default()
        };
        let c = auth.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        auth.auth
            .authorize(&auth.acc, &req, &ans, &c, 100)
            .unwrap_err();
    }

    #[test]
    fn openid_connect_gives_id_tokens() {
        let (mut auth, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        let node = SecretKey::from_seed(&[9; 32]).public();
        register(&mut auth, &mut a);
        let callback = format!("{APP}/callback");

        // With no openid scope: no ID token, as before.
        let (code, verifier) = sign_in(&mut auth, &mut a);
        let p = browser.proof("POST", TOKEN_URL, 100, "o1", None);
        let t = auth
            .token_from_code(&code, &verifier, APP, &callback, &p, TOKEN_URL, 100)
            .unwrap();
        assert_eq!((t.id_token, t.scope), (None, None));

        // With it: an ID token for the app, with the nonce.
        let (code, verifier) = sign_in_with(&mut auth, &mut a, "openid profile", Some("n-0S6"));
        let p = browser.proof("POST", TOKEN_URL, 110, "o2", None);
        let t = auth
            .token_from_code(&code, &verifier, APP, &callback, &p, TOKEN_URL, 110)
            .unwrap();
        assert_eq!(t.scope.as_deref(), Some("openid"));
        let (claims, by): (serde_json::Value, _) =
            jws::verify(t.id_token.as_deref().unwrap(), Some("JWT"), &[node]).unwrap();
        assert_eq!(by, node);
        assert_eq!(claims["iss"], KERNEL);
        assert_eq!(claims["sub"], "did:fos:ming");
        assert_eq!(claims["aud"], APP);
        assert_eq!(claims["nonce"], "n-0S6");
        assert_eq!(claims["iat"], 110);
        assert_eq!(claims["exp"], 110 + ID_TTL);
        assert_eq!(claims["auth_time"], 100);
        // Another key did not sign it.
        jws::verify::<serde_json::Value>(
            t.id_token.as_deref().unwrap(),
            None,
            &[SecretKey::from_seed(&[8; 32]).public()],
        )
        .unwrap_err();

        // UserInfo: the person, with the token and a proof.
        let url = format!("{KERNEL}/userinfo");
        let p = browser.proof("GET", &url, 120, "o3", Some(&t.access_token));
        assert_eq!(
            auth.auth
                .userinfo(
                    &auth.acc,
                    &t.access_token,
                    Some(&p),
                    "GET",
                    &url,
                    Some(APP),
                    120
                )
                .unwrap(),
            "did:fos:ming"
        );

        // A refresh gives a new ID token: the same person and time of
        // sign-in, a new iat, and no nonce.
        let p = browser.proof("POST", TOKEN_URL, 200, "o4", None);
        let t2 = auth
            .token_from_refresh(&t.refresh_token, APP, &p, TOKEN_URL, 200)
            .unwrap();
        let (claims, _): (serde_json::Value, _) =
            jws::verify(t2.id_token.as_deref().unwrap(), None, &[node]).unwrap();
        assert_eq!(claims["sub"], "did:fos:ming");
        assert_eq!(claims["iat"], 200);
        assert_eq!(claims["auth_time"], 100);
        assert!(claims.get("nonce").is_none());
    }

    #[test]
    fn userinfo_needs_the_openid_scope() {
        let (mut auth, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut auth, &mut a);
        let (code, verifier) = sign_in(&mut auth, &mut a);
        let p = browser.proof("POST", TOKEN_URL, 100, "u1", None);
        let t = auth
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        let url = format!("{KERNEL}/userinfo");
        let p = browser.proof("GET", &url, 101, "u2", Some(&t.access_token));
        auth.auth
            .userinfo(
                &auth.acc,
                &t.access_token,
                Some(&p),
                "GET",
                &url,
                Some(APP),
                101,
            )
            .unwrap_err();
    }

    #[test]
    fn a_long_nonce_is_not_taken() {
        let (mut auth, mut a) = (auth(), Authenticator::new());
        register(&mut auth, &mut a);
        let req = Authorize {
            state: String::new(),
            ..request("openid", Some(&"n".repeat(MAX_NONCE + 1)))
        };
        let c = auth.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        auth.auth
            .authorize(&auth.acc, &req, &ans, &c, 100)
            .unwrap_err();
    }

    /// Makes an invite for a new person, and registers their passkey.
    fn invite_lan(t: &mut T, a: &mut Authenticator) {
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[7; 16], None, false)
            .unwrap();
        let lan = NewAccount {
            id: "lan-id".into(),
            name: "lan".into(),
        };
        assert_eq!(register_with(t, a, &code, &lan).unwrap(), "lan-id");
    }

    #[test]
    fn two_accounts_sign_in_with_their_own_passkeys() {
        let mut t = auth();
        let (mut ming, mut lan) = (Authenticator::new(), Authenticator::new());
        lan.id = b"credential-2".to_vec();
        register(&mut t, &mut ming);
        invite_lan(&mut t, &mut lan);
        ming.user = user_handle(PERSON).to_vec();
        lan.user = user_handle("lan-id").to_vec();
        let browser = Key::new();
        for (a, who, jti) in [(&mut ming, PERSON, "m"), (&mut lan, "lan-id", "l")] {
            let (code, verifier) = sign_in(&mut t, a);
            let p = browser.proof("POST", TOKEN_URL, 100, jti, None);
            let tokens = t
                .token_from_code(
                    &code,
                    &verifier,
                    APP,
                    &format!("{APP}/callback"),
                    &p,
                    TOKEN_URL,
                    100,
                )
                .unwrap();
            let url = format!("{APP}/x");
            let p = browser.proof(
                "GET",
                &url,
                100,
                &format!("{jti}2"),
                Some(&tokens.access_token),
            );
            assert_eq!(
                t.check(&tokens.access_token, &p, "GET", &url, APP, 100)
                    .unwrap(),
                who
            );
        }
        // A passkey that says it is of another account is refused, and so
        // is one with the account ID as its handle: the handle is the hash.
        ming.user = user_handle("lan-id").to_vec();
        let c = t.auth.challenge(100);
        let ans = answer(&mut ming, &c, KERNEL, RP);
        t.auth
            .authorize(&t.acc, &request("", None), &ans, &c, 100)
            .unwrap_err();
        ming.user = PERSON.as_bytes().to_vec();
        let c = t.auth.challenge(100);
        let ans = answer(&mut ming, &c, KERNEL, RP);
        t.auth
            .authorize(&t.acc, &request("", None), &ans, &c, 100)
            .unwrap_err();
        // An account that is off cannot sign in.
        lan.user = user_handle("lan-id").to_vec();
        t.acc.accounts.get_mut("lan-id").unwrap().off = true;
        let c = t.auth.challenge(100);
        let ans = answer(&mut lan, &c, KERNEL, RP);
        t.auth
            .authorize(&t.acc, &request("", None), &ans, &c, 100)
            .unwrap_err();
    }

    #[test]
    fn an_account_id_of_fileos_tree_fits_in_a_user_handle() {
        // The text form of an ID of fileos-tree: 64 hex digits, `-`, and
        // the index. WebAuthn takes a user handle of 64 bytes at most.
        let id = format!("{}-12", "ab".repeat(32));
        assert!(id.len() >= 66);
        assert_eq!(user_handle(&id).len(), 32);
        assert_ne!(
            user_handle(&id),
            user_handle(&format!("{}-13", "ab".repeat(32)))
        );

        let mut t = auth();
        let (mut ming, mut lan) = (Authenticator::new(), Authenticator::new());
        lan.id = b"credential-2".to_vec();
        register(&mut t, &mut ming);
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[8; 16], None, false)
            .unwrap();
        let new = NewAccount {
            id: id.clone(),
            name: "lan".into(),
        };
        assert_eq!(register_with(&mut t, &mut lan, &code, &new).unwrap(), id);
        lan.user = user_handle(&id).to_vec();
        let (code, verifier) = sign_in(&mut t, &mut lan);
        let browser = Key::new();
        let p = browser.proof("POST", TOKEN_URL, 100, "l", None);
        let tokens = t
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        let url = format!("{APP}/x");
        let p = browser.proof("GET", &url, 100, "l2", Some(&tokens.access_token));
        assert_eq!(
            t.check(&tokens.access_token, &p, "GET", &url, APP, 100)
                .unwrap(),
            id
        );
    }

    #[test]
    fn a_passkey_whose_handle_is_not_known_signs_in_by_its_credential() {
        // The passkeys that a node made before it had accounts have a
        // random user handle, and the node's one account gives no handle
        // for them: the credential ID says whose passkey it is.
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        for p in &mut t.acc.passkeys {
            p.handle = None;
        }
        a.user = vec![9; 16];
        sign_in(&mut t, &mut a);
        a.user = Vec::new();
        sign_in(&mut t, &mut a);
    }

    #[test]
    fn an_invite_is_used_once_and_expires() {
        let mut t = auth();
        let mut a = Authenticator::new();
        let new = |id: &str| NewAccount {
            id: id.into(),
            name: id.into(),
        };
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[1; 16], None, false)
            .unwrap();
        assert_eq!(
            t.auth
                .register_account(&t.acc, &code, &new("a"), 10)
                .unwrap(),
            ("a".into(), "a".into())
        );
        register_with(&mut t, &mut a, &code, &new("a")).unwrap();
        // Used: not again, not for another account.
        t.auth
            .register_account(&t.acc, &code, &new("b"), 10)
            .unwrap_err();
        register_with(&mut t, &mut a, &code, &new("b")).unwrap_err();
        // Ended at its time.
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[2; 16], None, false)
            .unwrap();
        t.auth
            .register_account(&t.acc, &code, &new("c"), 599)
            .unwrap();
        t.auth
            .register_account(&t.acc, &code, &new("c"), 600)
            .unwrap_err();
        // Only hashes are kept.
        assert!(t.auth.invites().iter().all(|i| i.hash != Hash([0; 32])));
        assert!(
            !format!("{:?}", t.auth.state()).contains(&code),
            "the code is kept"
        );
        // An invite for an account that is not there, or that lasts no time.
        t.auth
            .invite(&t.acc, 0, 600, &[3; 16], Some("nobody"), false)
            .unwrap_err();
        t.auth
            .invite(&t.acc, 0, 0, &[3; 16], None, false)
            .unwrap_err();
    }

    #[test]
    fn an_invite_gives_a_registered_account_with_its_ceremony() {
        let mut t = auth();
        let mut a = Authenticator::new();
        // Pairing makes the first admin.
        let setup = t.auth.setup_code(0);
        let c = t.auth.challenge(0);
        let (client, object) = a.create(&b64::decode(&c).unwrap(), KERNEL, RP);
        t.auth
            .register(&t.acc, &setup, &ming(), &c, &client, &object, 1)
            .unwrap();
        let records = t.keep();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0],
            Registered {
                act: Act::NewAccount {
                    account: PERSON.into(),
                    name: "ming".into(),
                    admin: true
                },
                ceremony: Some(Ceremony::Pairing),
            }
        );
        assert!(matches!(
            &records[1].act,
            Act::AddPasskey { account, credential, alg: -7, .. }
                if account == PERSON && credential.0 == a.id
        ));

        // An invite for a new person: an account that is not an admin.
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[7; 16], None, false)
            .unwrap();
        assert_eq!(code, b64::encode(&[7; 16]));
        let mut b = Authenticator::new();
        b.id = b"credential-2".to_vec();
        let lan = NewAccount {
            id: "lan-id".into(),
            name: "lan".into(),
        };
        let c = t.auth.challenge(0);
        let (client, object) = b.create(&b64::decode(&c).unwrap(), KERNEL, RP);
        t.auth
            .register(&t.acc, &code, &lan, &c, &client, &object, 1)
            .unwrap();
        let records = t.keep();
        let ceremony = Some(Ceremony::Invite {
            code: Hash::of(code.as_bytes()),
        });
        assert_eq!(
            records[0],
            Registered {
                act: Act::NewAccount {
                    account: "lan-id".into(),
                    name: "lan".into(),
                    admin: false
                },
                ceremony: ceremony.clone(),
            }
        );
        assert_eq!(records[1].ceremony, ceremony);
        assert_eq!(t.acc.by_credential(&b.id).unwrap().account, "lan-id");

        // An invite that resets the sign-in of an account: a passkey for it,
        // and no new account.
        let code = t
            .auth
            .invite(&t.acc, 0, 600, &[8; 16], Some("lan-id"), false)
            .unwrap();
        let mut c2 = Authenticator::new();
        c2.id = b"credential-3".to_vec();
        let c = t.auth.challenge(0);
        let (client, object) = c2.create(&b64::decode(&c).unwrap(), KERNEL, RP);
        let other = NewAccount {
            id: "ignored".into(),
            name: "ignored".into(),
        };
        assert_eq!(
            t.auth
                .register(&t.acc, &code, &other, &c, &client, &object, 1)
                .unwrap(),
            "lan-id"
        );
        let records = t.keep();
        assert_eq!(records.len(), 1);
        assert!(matches!(&records[0].act, Act::AddPasskey { account, .. } if account == "lan-id"));
        assert_eq!(
            records[0].ceremony,
            Some(Ceremony::Invite {
                code: Hash::of(code.as_bytes())
            })
        );
    }

    /// The defaults: passkeys of `https://fileos.app`. Registers ming.
    fn on_fileos_app() -> (T, Authenticator) {
        let mut t = with_config(AuthConfig::new("https://auth.example"));
        let mut a = Authenticator::new();
        let setup = t.auth.setup_code(0);
        let c = t.auth.challenge(0);
        let (client, object) = a.create(
            &b64::decode(&c).unwrap(),
            "https://fileos.app",
            "fileos.app",
        );
        t.auth
            .register(&t.acc, &setup, &ming(), &c, &client, &object, 1)
            .unwrap();
        t.keep();
        (t, a)
    }

    /// A passkey made or used on `origin`, with the relying party
    /// `fileos.app`, is refused; on fileos.app it works.
    fn refused_on(origin: &str) {
        let (mut t, mut a) = on_fileos_app();
        let setup = t.auth.setup_code(0);
        let c = t.auth.challenge(0);
        let mut b = Authenticator::new();
        b.id = b"credential-2".to_vec();
        let (client, object) = b.create(&b64::decode(&c).unwrap(), origin, "fileos.app");
        t.auth
            .register(&t.acc, &setup, &ming(), &c, &client, &object, 1)
            .unwrap_err();
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, origin, "fileos.app");
        t.auth
            .authorize(&t.acc, &request("", None), &ans, &c, 100)
            .unwrap_err();
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, "https://fileos.app", "fileos.app");
        t.auth
            .authorize(&t.acc, &request("", None), &ans, &c, 100)
            .unwrap();
    }

    #[test]
    fn a_passkey_from_another_origin_is_refused() {
        refused_on("https://evil.example");
        // Not a page under fileos.app either, nor fileos.app on http.
        refused_on("https://www.fileos.app");
        refused_on("http://fileos.app");
    }

    #[test]
    fn a_passkey_from_an_app_origin_is_refused() {
        refused_on("https://photos--ming.fileos.example");
        refused_on("https://immich--ming.fileos.example");
    }

    #[test]
    fn an_app_password_is_checked_by_hash_and_taken_back() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        let scopes = vec!["webdav".to_string()];
        let secret = t
            .auth
            .new_app_password(&t.acc, PERSON, "p1", &[5; 16], "phone", &scopes)
            .unwrap();
        // 128 bits, shown once: the record has only its hash.
        assert_eq!(b64::decode(&secret).unwrap(), [5; 16]);
        let records = t.keep();
        assert_eq!(
            records[0].act,
            Act::AddAppPassword {
                account: PERSON.into(),
                id: "p1".into(),
                hash: Hash::of(secret.as_bytes()),
                label: "phone".into(),
                scopes,
            }
        );
        assert!(!format!("{records:?}").contains(&secret));
        // Checked by ID or by name; another secret or user is not taken.
        assert_eq!(
            t.auth
                .check_app_password(&t.acc, PERSON, &secret)
                .as_deref(),
            Some(PERSON)
        );
        assert_eq!(
            t.auth
                .check_app_password(&t.acc, "ming", &secret)
                .as_deref(),
            Some(PERSON)
        );
        assert_eq!(t.auth.check_app_password(&t.acc, "ming", "x"), None);
        assert_eq!(t.auth.check_app_password(&t.acc, "lan", &secret), None);
        // An account that is not there cannot have one.
        t.auth
            .new_app_password(&t.acc, "nobody", "p2", &[6; 16], "x", &[])
            .unwrap_err();
        // An account that is off cannot use one.
        t.acc.accounts.get_mut(PERSON).unwrap().off = true;
        assert_eq!(t.auth.check_app_password(&t.acc, PERSON, &secret), None);
        t.acc.accounts.get_mut(PERSON).unwrap().off = false;
        // Taken back.
        t.auth.take_back_app_password("p1");
        assert_eq!(t.keep()[0].act, Act::RemoveAppPassword { id: "p1".into() });
        assert_eq!(t.auth.check_app_password(&t.acc, PERSON, &secret), None);
    }

    const SERVICE_CB: &str = "https://immich.home.example/auth/callback";

    /// A confidential client, `immich`, with its secret.
    fn with_service(t: &mut T, groups: &[&str]) {
        t.acc.clients.push(Client::service(
            "immich",
            "s3cret",
            vec![SERVICE_CB.into()],
            groups.iter().map(ToString::to_string).collect(),
        ));
    }

    fn service_request() -> Authorize {
        Authorize {
            client_id: "immich".into(),
            redirect_uri: SERVICE_CB.into(),
            state: "x".into(),
            scope: "openid".into(),
            nonce: Some("n1".into()),
            ..Authorize::default()
        }
    }

    fn back_end<'a>(secret: Option<&'a str>, proof: Option<&'a str>) -> TokenClient<'a> {
        TokenClient {
            client_id: "immich",
            secret,
            origin: None,
            proof,
            url: TOKEN_URL,
        }
    }

    #[test]
    fn a_confidential_client_needs_its_secret_and_its_redirect() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        with_service(&mut t, &[]);
        // Only its own redirect URI, exactly.
        for bad in [
            format!("{SERVICE_CB}/x"),
            "https://immich.home.example/".into(),
            format!("{APP}/callback"),
        ] {
            let req = Authorize {
                redirect_uri: bad,
                ..service_request()
            };
            t.auth.check_authorize(&t.acc, &req).unwrap_err();
        }
        // No PKCE is needed: the secret shows who it is.
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        let url = t
            .auth
            .authorize(&t.acc, &service_request(), &ans, &c, 100)
            .unwrap();
        assert!(url.starts_with(&format!("{SERVICE_CB}?code=")), "{url}");
        let code = code_of(&url);
        // No secret, or a wrong one: invalid_client, and the code stays.
        for secret in [None, Some("s3cre"), Some("s3cret ")] {
            let e = t
                .auth
                .token_from_code(&t.acc, &back_end(secret, None), &code, "", SERVICE_CB, 100)
                .unwrap_err();
            assert!(e.is_denied(), "{e}");
        }
        // Another redirect URI uses up the code.
        t.auth
            .token_from_code(
                &t.acc,
                &back_end(Some("s3cret"), None),
                &code,
                "",
                "https://immich.home.example/",
                100,
            )
            .unwrap_err();
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        let url = t
            .auth
            .authorize(&t.acc, &service_request(), &ans, &c, 100)
            .unwrap();
        // With its secret: bearer tokens (DPoP is optional) and an ES256 ID
        // token that the JWK Set checks.
        let tokens = t
            .auth
            .token_from_code(
                &t.acc,
                &back_end(Some("s3cret"), None),
                &code_of(&url),
                "",
                SERVICE_CB,
                101,
            )
            .unwrap();
        assert_eq!(tokens.token_type, "Bearer");
        let (claims, kid) = crate::signer::verify(
            tokens.id_token.as_deref().unwrap(),
            Some("JWT"),
            &t.auth.jwks(),
        )
        .unwrap();
        let header = b64::decode(
            tokens
                .id_token
                .as_deref()
                .unwrap()
                .split('.')
                .next()
                .unwrap(),
        )
        .unwrap();
        assert!(
            String::from_utf8(header)
                .unwrap()
                .contains(r#""alg":"ES256""#)
        );
        assert_ne!(kid, SecretKey::from_seed(&[9; 32]).public().to_string());
        assert_eq!(
            (&claims["sub"], &claims["aud"], &claims["nonce"]),
            (&PERSON.into(), &"immich".into(), &"n1".into())
        );
        // UserInfo with the bearer token, from the back end.
        let url = format!("{KERNEL}/userinfo");
        assert_eq!(
            t.auth
                .userinfo(&t.acc, &tokens.access_token, None, "GET", &url, None, 102)
                .unwrap(),
            PERSON
        );
        // A bearer token is not good at an app.
        let p = Key::new().proof("GET", &url, 102, "b1", Some(&tokens.access_token));
        t.check(&tokens.access_token, &p, "GET", &url, "immich", 102)
            .unwrap_err();
        // Refresh with the secret; not with another client's.
        let tc = TokenClient {
            client_id: APP,
            ..public(APP, None, TOKEN_URL)
        };
        t.auth
            .token_from_refresh(&t.acc, &tc, &tokens.refresh_token, 103)
            .unwrap_err();
        let tokens = t.auth.token_from_refresh(
            &t.acc,
            &back_end(Some("s3cret"), None),
            &tokens.refresh_token,
            103,
        );
        assert!(tokens.is_err(), "the first try used it up");
        // A public client sends no secret.
        let tc = TokenClient {
            secret: Some("x"),
            ..public(APP, None, TOKEN_URL)
        };
        assert!(
            t.auth
                .token_from_refresh(&t.acc, &tc, "x", 104)
                .unwrap_err()
                .is_denied()
        );
    }

    #[test]
    fn a_client_for_some_groups_only() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        with_service(&mut t, &["family"]);
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        let e = t
            .auth
            .authorize(&t.acc, &service_request(), &ans, &c, 100)
            .unwrap_err();
        assert!(e.is_denied(), "{e}");
        t.acc.accounts.get_mut(PERSON).unwrap().groups = vec!["family".into()];
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        t.auth
            .authorize(&t.acc, &service_request(), &ans, &c, 100)
            .unwrap();
    }

    #[test]
    fn a_fileos_app_client_still_needs_dpop() {
        let (mut t, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut t, &mut a);
        let (code, verifier) = sign_in(&mut t, &mut a);
        let callback = format!("{APP}/callback");
        // No proof: refused, and the code is used up.
        let e = t
            .auth
            .token_from_code(
                &t.acc,
                &public(APP, None, TOKEN_URL),
                &code,
                &verifier,
                &callback,
                100,
            )
            .unwrap_err();
        assert!(!e.is_denied());
        let p = browser.proof("POST", TOKEN_URL, 100, "d1", None);
        t.token_from_code(&code, &verifier, APP, &callback, &p, TOKEN_URL, 100)
            .unwrap_err();
        // Not from its origin, or with a secret: invalid_client.
        let (code, verifier) = sign_in(&mut t, &mut a);
        let p = browser.proof("POST", TOKEN_URL, 100, "d2", None);
        for tc in [
            TokenClient {
                origin: Some("http://evil.localhost:7341"),
                ..public(APP, Some(&p), TOKEN_URL)
            },
            TokenClient {
                origin: None,
                ..public(APP, Some(&p), TOKEN_URL)
            },
            TokenClient {
                secret: Some("x"),
                ..public(APP, Some(&p), TOKEN_URL)
            },
        ] {
            let e = t
                .auth
                .token_from_code(&t.acc, &tc, &code, &verifier, &callback, 100)
                .unwrap_err();
            assert!(e.is_denied(), "{e}");
        }
        // With the proof: DPoP tokens.
        let t2 = t
            .token_from_code(&code, &verifier, APP, &callback, &p, TOKEN_URL, 100)
            .unwrap();
        assert_eq!(t2.token_type, "DPoP");
        // A refresh with no proof is refused.
        t.auth
            .token_from_refresh(
                &t.acc,
                &public(APP, None, TOKEN_URL),
                &t2.refresh_token,
                101,
            )
            .unwrap_err();
    }

    /// An Ed25519 `DPoP` key, as the page of a service origin has: its
    /// device key.
    fn ed_proof(key: &SecretKey, method: &str, url: &str, iat: u64, jti: &str) -> String {
        let header = format!(
            r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{}"}}}}"#,
            b64::encode(&key.public().0)
        );
        let claims = format!(r#"{{"htm":"{method}","htu":"{url}","iat":{iat},"jti":"{jti}"}}"#);
        let input = format!(
            "{}.{}",
            b64::encode(header.as_bytes()),
            b64::encode(claims.as_bytes())
        );
        format!("{input}.{}", b64::encode(&key.sign(input.as_bytes()).0))
    }

    fn ed_jkt(key: &SecretKey) -> String {
        dpop::Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: b64::encode(&key.public().0),
            y: None,
        }
        .thumbprint()
    }

    const SERVICE: &str = "https://immich--ming.apps.example";

    /// The service origin signs in at fileos.app with a passkey, bound to
    /// its device key. Gives back the code and the verifier.
    fn service_sign_in(t: &mut T, a: &mut Authenticator, device: &SecretKey) -> (String, String) {
        let verifier = "v".repeat(43);
        let req = Authorize {
            client_id: SERVICE.into(),
            redirect_uri: format!("{SERVICE}/.fileos/back"),
            code_challenge: pkce::challenge(&verifier),
            dpop_jkt: Some(ed_jkt(device)),
            ..Authorize::default()
        };
        let c = t.auth.challenge(100);
        let ans = answer(a, &c, KERNEL, RP);
        let url = t.auth.authorize(&t.acc, &req, &ans, &c, 100).unwrap();
        (code_of(&url), verifier)
    }

    fn service_tokens(t: &mut T, code: &str, verifier: &str, proof: &str) -> Result<Tokens, Error> {
        let tc = public(SERVICE, Some(proof), TOKEN_URL);
        let back = format!("{SERVICE}/.fileos/back");
        t.auth
            .token_from_code(&t.acc, &tc, code, verifier, &back, 100)
    }

    #[test]
    fn a_service_origin_gets_a_grant_with_pkce_and_dpop_and_its_device_key_is_registered() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        t.acc.clients.push(Client::service_origin(SERVICE));
        let device = SecretKey::from_seed(&[42; 32]);

        // PKCE is needed.
        let req = Authorize {
            client_id: SERVICE.into(),
            redirect_uri: format!("{SERVICE}/.fileos/back"),
            dpop_jkt: Some(ed_jkt(&device)),
            ..Authorize::default()
        };
        t.auth.check_authorize(&t.acc, &req).unwrap_err();

        // The code must be bound to a key (dpop_jkt): with none, there is
        // no code, so one who gets the verifier cannot make their own
        // Ed25519 key a device of the account.
        let verifier = "v".repeat(43);
        let unbound = Authorize {
            client_id: SERVICE.into(),
            redirect_uri: format!("{SERVICE}/.fileos/back"),
            code_challenge: pkce::challenge(&verifier),
            ..Authorize::default()
        };
        t.auth.check_authorize(&t.acc, &unbound).unwrap_err();
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        t.auth
            .authorize(&t.acc, &unbound, &ans, &c, 100)
            .unwrap_err();
        let silent = t.auth.authorize_silently(&t.acc, &unbound, None, 100);
        assert!(silent.is_err(), "{silent:?}");
        let short = Authorize {
            dpop_jkt: Some("x".into()),
            ..unbound.clone()
        };
        t.auth.check_authorize(&t.acc, &short).unwrap_err();
        assert_eq!(t.keep(), []);

        // A wrong verifier, another key than the code is bound to, or a
        // P-256 key that cannot be a device key: no grant.
        let (code, _) = service_sign_in(&mut t, &mut a, &device);
        let p = ed_proof(&device, "POST", TOKEN_URL, 100, "s1");
        service_tokens(&mut t, &code, &"w".repeat(43), &p).unwrap_err();
        let (code, verifier) = service_sign_in(&mut t, &mut a, &device);
        let other = SecretKey::from_seed(&[43; 32]);
        let p = ed_proof(&other, "POST", TOKEN_URL, 100, "s2");
        service_tokens(&mut t, &code, &verifier, &p).unwrap_err();
        let p256 = Key::new();
        let req = Authorize {
            client_id: SERVICE.into(),
            redirect_uri: format!("{SERVICE}/.fileos/back"),
            code_challenge: pkce::challenge(&verifier),
            dpop_jkt: Some(p256.jkt()),
            ..Authorize::default()
        };
        let c = t.auth.challenge(100);
        let ans = answer(&mut a, &c, KERNEL, RP);
        let url = t.auth.authorize(&t.acc, &req, &ans, &c, 100).unwrap();
        let p = p256.proof("POST", TOKEN_URL, 100, "s3", None);
        service_tokens(&mut t, &code_of(&url), &verifier, &p).unwrap_err();
        assert_eq!(t.keep(), []);

        // The grant: DPoP tokens, and the device key is registered for the
        // account, by the passkey it signed in with.
        let (code, verifier) = service_sign_in(&mut t, &mut a, &device);
        let p = ed_proof(&device, "POST", TOKEN_URL, 100, "s4");
        let tokens = service_tokens(&mut t, &code, &verifier, &p).unwrap();
        assert_eq!(tokens.token_type, "DPoP");
        assert_eq!(
            t.keep(),
            [Registered {
                act: Act::AddDevice {
                    account: PERSON.into(),
                    key: device.public(),
                    label: SERVICE.into(),
                },
                ceremony: Some(Ceremony::Passkey {
                    credential: Bytes(a.id.clone()),
                }),
            }]
        );
        assert_eq!(t.acc.device(&device.public()), Some((PERSON.into(), false)));
        assert_eq!(
            t.auth.sessions(PERSON)[0].device,
            sessions::DeviceKey::Key(device.public())
        );
        // Signing in again with the same key registers nothing new.
        let (code, verifier) = service_sign_in(&mut t, &mut a, &device);
        let p = ed_proof(&device, "POST", TOKEN_URL, 100, "s5");
        service_tokens(&mut t, &code, &verifier, &p).unwrap();
        assert_eq!(t.keep(), []);
        // A key that was taken back cannot come back this way.
        t.auth.take_back_device(device.public());
        t.keep();
        let (code, verifier) = service_sign_in(&mut t, &mut a, &device);
        let p = ed_proof(&device, "POST", TOKEN_URL, 100, "s6");
        service_tokens(&mut t, &code, &verifier, &p).unwrap_err();
    }

    #[test]
    fn sessions_are_listed_by_device_and_one_can_be_taken_back() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        let (phone, laptop) = (Key::new(), Key::new());
        let callback = format!("{APP}/callback");
        let mut tokens = Vec::new();
        for (browser, jti) in [(&phone, "p"), (&laptop, "l")] {
            let (code, verifier) = sign_in(&mut t, &mut a);
            let p = browser.proof("POST", TOKEN_URL, 100, jti, None);
            tokens.push(
                t.token_from_code(&code, &verifier, APP, &callback, &p, TOKEN_URL, 100)
                    .unwrap(),
            );
        }
        // The laptop refreshes later.
        let p = laptop.proof("POST", TOKEN_URL, 300, "l2", None);
        let laptop_tokens = t
            .token_from_refresh(&tokens[1].refresh_token, APP, &p, TOKEN_URL, 300)
            .unwrap();
        let list = t.auth.sessions(PERSON);
        assert_eq!(list.len(), 2);
        assert_eq!(
            list[0].device,
            sessions::DeviceKey::Thumbprint(laptop.jkt())
        );
        assert_eq!((list[0].created, list[0].last_used), (100, 300));
        assert_eq!(list[1].device, sessions::DeviceKey::Thumbprint(phone.jkt()));
        assert_eq!((list[1].created, list[1].last_used), (100, 100));
        assert!(list.iter().all(|s| s.client == APP && s.label == APP));
        assert_eq!(t.auth.sessions("lan-id"), []);

        // Another account cannot take it back; the account can.
        assert!(!t.auth.revoke_session("lan-id", &list[1].id));
        assert!(t.auth.revoke_session(PERSON, &list[1].id));
        assert_eq!(t.auth.sessions(PERSON).len(), 1);
        let p = phone.proof("POST", TOKEN_URL, 301, "p2", None);
        t.token_from_refresh(&tokens[0].refresh_token, APP, &p, TOKEN_URL, 301)
            .unwrap_err();
        let url = format!("{APP}/x");
        let p = phone.proof("GET", &url, 301, "p3", Some(&tokens[0].access_token));
        t.check(&tokens[0].access_token, &p, "GET", &url, APP, 301)
            .unwrap_err();
        // The laptop keeps its session.
        let p = laptop.proof("GET", &url, 301, "l3", Some(&laptop_tokens.access_token));
        t.check(&laptop_tokens.access_token, &p, "GET", &url, APP, 301)
            .unwrap();
    }

    #[test]
    fn a_device_that_is_off_cannot_refresh() {
        let (mut t, mut a) = (auth(), Authenticator::new());
        register(&mut t, &mut a);
        t.acc.clients.push(Client::service_origin(SERVICE));
        let device = SecretKey::from_seed(&[42; 32]);
        let (code, verifier) = service_sign_in(&mut t, &mut a, &device);
        let p = ed_proof(&device, "POST", TOKEN_URL, 100, "s1");
        let first = service_tokens(&mut t, &code, &verifier, &p).unwrap();
        t.keep();
        let tc = |p| public(SERVICE, Some(p), TOKEN_URL);
        let p = ed_proof(&device, "POST", TOKEN_URL, 110, "s2");
        let tokens = t
            .auth
            .token_from_refresh(&t.acc, &tc(&p), &first.refresh_token, 110)
            .unwrap();
        // The admin takes the device back (a record from elsewhere).
        t.acc.devices[0].taken_back = true;
        let p = ed_proof(&device, "POST", TOKEN_URL, 120, "s3");
        t.auth
            .token_from_refresh(&t.acc, &tc(&p), &tokens.refresh_token, 120)
            .unwrap_err();
        // Its access token is not good any more either.
        let url = format!("{SERVICE}/x");
        let p = ed_proof(&device, "GET", &url, 120, "s4");
        let p = {
            // A proof for a request needs the hash of the token.
            let _ = p;
            let header = format!(
                r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{}"}}}}"#,
                b64::encode(&device.public().0)
            );
            let ath = b64::encode(&sha256(tokens.access_token.as_bytes()));
            let claims =
                format!(r#"{{"htm":"GET","htu":"{url}","iat":120,"jti":"s5","ath":"{ath}"}}"#);
            let input = format!(
                "{}.{}",
                b64::encode(header.as_bytes()),
                b64::encode(claims.as_bytes())
            );
            format!("{input}.{}", b64::encode(&device.sign(input.as_bytes()).0))
        };
        t.check(&tokens.access_token, &p, "GET", &url, SERVICE, 120)
            .unwrap_err();

        // An account that is off: its app sessions cannot refresh.
        let (mut t, mut a, browser) = (auth(), Authenticator::new(), Key::new());
        register(&mut t, &mut a);
        let (code, verifier) = sign_in(&mut t, &mut a);
        let p = browser.proof("POST", TOKEN_URL, 100, "o1", None);
        let tokens = t
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        t.acc.accounts.get_mut(PERSON).unwrap().off = true;
        let p = browser.proof("POST", TOKEN_URL, 110, "o2", None);
        t.token_from_refresh(&tokens.refresh_token, APP, &p, TOKEN_URL, 110)
            .unwrap_err();
    }

    const SESSION_URL: &str = "http://fileos.localhost:7341/session";
    const AUTHORIZE_URL: &str = "http://fileos.localhost:7341/authorize";

    /// fileos.app signs in with a passkey, and keeps its session.
    fn fileos_app_session(t: &mut T, a: &mut Authenticator, key: &Key, jti: &str) -> Tokens {
        let c = t.auth.challenge(100);
        let ans = answer(a, &c, KERNEL, RP);
        let p = key.proof("POST", SESSION_URL, 100, jti, None);
        t.auth
            .sign_in_session(&t.acc, &ans, &c, &p, SESSION_URL, 100)
            .unwrap()
    }

    #[test]
    fn prompt_none_works_with_a_fileos_app_session() {
        let (mut t, mut a, page, browser) = (auth(), Authenticator::new(), Key::new(), Key::new());
        register(&mut t, &mut a);
        let session = fileos_app_session(&mut t, &mut a, &page, "f1");
        assert_eq!(session.token_type, "DPoP");
        let list = t.auth.sessions(PERSON);
        assert_eq!(
            (list[0].client.as_str(), list[0].label.as_str()),
            (KERNEL, "fileos.app")
        );

        // Later, an app asks with prompt=none: a code, with no passkey.
        let p = page.proof(
            "POST",
            AUTHORIZE_URL,
            200,
            "f2",
            Some(&session.access_token),
        );
        let proof = SessionProof {
            access_token: &session.access_token,
            proof: &p,
            method: "POST",
            url: AUTHORIZE_URL,
        };
        let url = t
            .auth
            .authorize_silently(&t.acc, &request("openid", None), Some(&proof), 200)
            .unwrap();
        assert!(url.starts_with(&format!("{APP}/callback?code=")), "{url}");
        let p = browser.proof("POST", TOKEN_URL, 200, "f3", None);
        let tokens = t
            .token_from_code(
                &code_of(&url),
                &"a".repeat(43),
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                200,
            )
            .unwrap();
        // The time of sign-in is the time of the session's passkey.
        let node = SecretKey::from_seed(&[9; 32]).public();
        let (claims, _): (serde_json::Value, _) =
            jws::verify(tokens.id_token.as_deref().unwrap(), None, &[node]).unwrap();
        assert_eq!(
            (claims["sub"].as_str(), claims["auth_time"].as_u64()),
            (Some(PERSON), Some(100))
        );
        // The same proof again is not taken.
        assert!(
            t.auth
                .authorize_silently(&t.acc, &request("", None), Some(&proof), 201)
                .unwrap()
                .contains("error=login_required")
        );
        // The session refreshes as fileos.app.
        let p = page.proof("POST", TOKEN_URL, 300, "f4", None);
        t.token_from_refresh(&session.refresh_token, KERNEL, &p, TOKEN_URL, 300)
            .unwrap();
    }

    #[test]
    fn prompt_none_without_a_session_gives_login_required() {
        let (mut t, mut a, page) = (auth(), Authenticator::new(), Key::new());
        register(&mut t, &mut a);
        let login_required = format!("{APP}/callback?error=login_required&state=s%201");
        assert_eq!(
            t.auth
                .authorize_silently(&t.acc, &request("", None), None, 100)
                .unwrap(),
            login_required
        );
        // A bad request is an error, with no redirect.
        let bad = Authorize {
            redirect_uri: "http://evil.localhost:7341/x".into(),
            ..request("", None)
        };
        t.auth
            .authorize_silently(&t.acc, &bad, None, 100)
            .unwrap_err();
        // A session that was taken back, a token of an app, or another key.
        let session = fileos_app_session(&mut t, &mut a, &page, "s1");
        let try_with = |t: &mut T, token: &str, key: &Key, jti: &str| {
            let p = key.proof("POST", AUTHORIZE_URL, 200, jti, Some(token));
            let proof = SessionProof {
                access_token: token,
                proof: &p,
                method: "POST",
                url: AUTHORIZE_URL,
            };
            t.auth
                .authorize_silently(&t.acc, &request("", None), Some(&proof), 200)
                .unwrap()
        };
        assert_eq!(
            try_with(&mut t, &session.access_token, &Key::new(), "x1"),
            login_required
        );
        let (code, verifier) = sign_in(&mut t, &mut a);
        let browser = Key::new();
        let p = browser.proof("POST", TOKEN_URL, 100, "x2", None);
        let app_tokens = t
            .token_from_code(
                &code,
                &verifier,
                APP,
                &format!("{APP}/callback"),
                &p,
                TOKEN_URL,
                100,
            )
            .unwrap();
        assert_eq!(
            try_with(&mut t, &app_tokens.access_token, &browser, "x3"),
            login_required
        );
        assert!(try_with(&mut t, &session.access_token, &page, "x4").contains("code="));
        t.auth.revoke(&session.refresh_token);
        assert_eq!(
            try_with(&mut t, &session.access_token, &page, "x5"),
            login_required
        );
        // An account that is off has no session either.
        let session = fileos_app_session(&mut t, &mut a, &page, "s2");
        t.acc.accounts.get_mut(PERSON).unwrap().off = true;
        assert_eq!(
            try_with(&mut t, &session.access_token, &page, "x6"),
            login_required
        );
    }

    #[test]
    fn an_old_state_file_is_read() {
        // `auth.cbor` as nodes kept it before accounts.
        #[derive(Serialize)]
        struct OldRefresh {
            hash: Hash,
            sub: String,
            aud: String,
            jkt: String,
            family: Hash,
            exp: u64,
            used: bool,
            openid: bool,
            auth_time: u64,
        }
        #[derive(Serialize)]
        struct OldState {
            passkeys: Vec<Passkey>,
            refresh: Vec<OldRefresh>,
        }
        let old = OldState {
            passkeys: vec![Passkey {
                id: Bytes(b"c".to_vec()),
                alg: -7,
                public: Bytes(vec![4; 65]),
                count: 3,
            }],
            refresh: vec![OldRefresh {
                hash: Hash([1; 32]),
                sub: PERSON.into(),
                aud: APP.into(),
                jkt: "k".into(),
                family: Hash([2; 32]),
                exp: 500,
                used: false,
                openid: true,
                auth_time: 10,
            }],
        };
        let state: AuthState = fileos_core::decode(&fileos_core::encode(&old)).unwrap();
        assert_eq!(state.passkeys, old.passkeys);
        assert_eq!(state.refresh[0].jkt, "k");
        assert_eq!(state.refresh[0].device, None);
        assert!(state.devices.is_empty() && state.es256.is_none());
        // And the new form reads back as it was.
        let again: AuthState = fileos_core::decode(&fileos_core::encode(&state)).unwrap();
        assert_eq!(again, state);
    }
}
