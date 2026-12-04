// SPDX-License-Identifier: AGPL-3.0-only

//! Starts sign-in and saves its state on the node.

use fileos_auth::accounts::{AppPassword, Device, secret_hash};
use fileos_auth::signer::{EdDsa, Es256, SystemRandom};
use fileos_auth::{
    AccountView, Accounts, Act, AuthConfig, AuthState, Client, Registered, StoredPasskey,
};
use fileos_core::{Error, PublicKey};

use super::{Inner, Node, lock};
use crate::space::Spaces as _;

impl Inner {
    /// The marks that take back signed URLs under `prefix` in the home
    /// space, with the end time of each link, in seconds.
    fn link_marks(&self, prefix: &str) -> Vec<(String, u64)> {
        let Some(home) = self.node.space(self.home) else {
            return Vec::new();
        };
        home.files()
            .iter()
            .filter_map(|f| {
                let name = &f.versions.iter().max_by_key(|v| v.time)?.name;
                name.starts_with(prefix).then(|| (name.clone(), f))
            })
            .map(|(name, f)| {
                // A mark that cannot be read ends at once. It is read from
                // the file at hand, not found again by name: that would go
                // over every file for each mark.
                let exp = self
                    .bytes(self.home, f)
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| t.trim().parse().ok())
                    .unwrap_or(0);
                (name, exp)
            })
            .collect()
    }

    /// The marks whose links have ended at `now` (seconds): no one needs
    /// them any more.
    pub(super) fn ended_link_marks(&self, now: u64) -> Vec<String> {
        self.link_marks(LINKS)
            .into_iter()
            .filter(|(_, exp)| *exp <= now)
            .map(|(name, _)| name)
            .collect()
    }
}

/// The one account of a node, before the authority has accounts: the
/// person of the node. Its passkeys, devices, app passwords and clients are
/// kept in the sign-in state, and the apps of the node are its clients.
struct OneAccount {
    person: String,
    passkeys: Vec<fileos_auth::webauthn::Passkey>,
    devices: Vec<Device>,
    app_passwords: Vec<AppPassword>,
    clients: Vec<Client>,
    /// The origins of the apps on this node.
    apps: Vec<String>,
}

impl OneAccount {
    fn new(state: &AuthState, person: String, apps: Vec<String>) -> Self {
        Self {
            person,
            passkeys: state.passkeys.clone(),
            devices: state.devices.clone(),
            app_passwords: state.app_passwords.clone(),
            clients: state.clients.clone(),
            apps,
        }
    }
}

impl Accounts for OneAccount {
    fn by_credential(&self, credential: &[u8]) -> Option<StoredPasskey> {
        self.passkeys
            .iter()
            .find(|k| k.id.0 == credential)
            .map(|k| StoredPasskey {
                account: self.person.clone(),
                credential: k.id.clone(),
                alg: k.alg,
                public_key: k.public.clone(),
                count: k.count,
                // Not checked here. The passkeys made before this node had
                // accounts have a random user handle, and the person can
                // change (from the `did:key` of the node to its identity)
                // after a passkey was made. All passkeys here are of the
                // one account, so the credential ID is enough.
                handle: None,
            })
    }

    fn account(&self, id: &str) -> Option<AccountView> {
        (id == self.person).then(|| AccountView {
            id: self.person.clone(),
            name: self.person.clone(),
            off: false,
            admin: true,
            groups: Vec::new(),
        })
    }

    fn app_password(&self, user: &str, secret: &str) -> Option<String> {
        let hash = secret_hash(secret);
        (user == self.person)
            .then_some(())
            .and_then(|()| self.app_passwords.iter().find(|p| p.hash == hash))
            .map(|p| p.account.clone())
    }

    fn device(&self, key: &PublicKey) -> Option<(String, bool)> {
        self.devices
            .iter()
            .find(|d| d.key == *key)
            .map(|d| (d.account.clone(), d.taken_back))
    }

    fn client(&self, id: &str) -> Option<Client> {
        self.clients
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .or_else(|| self.apps.iter().any(|o| o == id).then(|| Client::app(id)))
    }
}

/// The most devices and app passwords that the one account keeps, and the
/// most clients (a policy, with a default). When there are too many
/// devices, the oldest one that was taken back goes first.
const MAX_RECORDS: usize = 256;

/// Keeps a record that a flow gave, as the authority will keep it in its
/// journal.
fn keep(state: &mut AuthState, person: &str, record: Registered) -> Result<(), Error> {
    let other = |account: &str| {
        (account != person)
            .then(|| Error::invalid("this node has one account: the person of the node".into()))
    };
    match record.act {
        Act::NewAccount { account, .. } => {
            if let Some(e) = other(&account) {
                return Err(e);
            }
        }
        Act::AddPasskey {
            account,
            credential,
            public_key,
            alg,
        } => {
            if let Some(e) = other(&account) {
                return Err(e);
            }
            state.passkeys.retain(|k| k.id != credential);
            state.passkeys.push(fileos_auth::webauthn::Passkey {
                id: credential,
                alg,
                public: public_key,
                count: 0,
            });
        }
        Act::RemovePasskey { credential } => state.passkeys.retain(|k| k.id != credential),
        Act::AddDevice {
            account,
            key,
            label,
        } => {
            if state.devices.len() >= MAX_RECORDS {
                match state.devices.iter().position(|d| d.taken_back) {
                    Some(i) => drop(state.devices.remove(i)),
                    None => return Err(Error::invalid("too many devices".into())),
                }
            }
            state.devices.retain(|d| d.key != key);
            state.devices.push(Device {
                account,
                key,
                label,
                taken_back: false,
            });
        }
        Act::RemoveDevice { key } => {
            for d in state.devices.iter_mut().filter(|d| d.key == key) {
                d.taken_back = true;
            }
        }
        Act::AddAppPassword {
            account,
            id,
            hash,
            label,
            scopes,
        } => {
            if state.app_passwords.len() >= MAX_RECORDS {
                return Err(Error::invalid("too many app passwords".into()));
            }
            state.app_passwords.push(AppPassword {
                account,
                id,
                hash,
                label,
                scopes,
            });
        }
        Act::RemoveAppPassword { id } => state.app_passwords.retain(|p| p.id != id),
    }
    Ok(())
}

impl Node {
    /// Starts sign-in for people, for a gateway on `port`. The person is
    /// the identity of the node (its DID), or, with no identity, the node
    /// key as a `did:key`. ID tokens are signed with the node key
    /// (`EdDSA`) and with a P-256 key (`ES256`) that is made the first
    /// time and kept in the sign-in state.
    ///
    /// # Errors
    ///
    /// When the sign-in state on disk is broken.
    pub fn start_sign_in(&self, port: u16) -> Result<(), Error> {
        let inner = self.inner();
        let mut state = match inner.store.auth()? {
            Some(bytes) => fileos_core::decode(&bytes)?,
            None => AuthState::default(),
        };
        let rng = SystemRandom::new();
        if state.es256.is_none() {
            state.es256 = Some(Es256::pkcs8(&rng)?);
            inner.store.set_auth(&fileos_core::encode(&state))?;
        }
        let pkcs8 = state
            .es256
            .as_ref()
            .map(|b| b.0.clone())
            .unwrap_or_default();
        let es256 = Es256::new(&pkcs8, rng).map_err(|e| e.context("the sign-in state"))?;
        let origin = format!("http://fileos.localhost:{port}");
        let config = AuthConfig {
            rp_id: "fileos.localhost".into(),
            webauthn_origin: origin.clone(),
            ..AuthConfig::new(&origin)
        };
        let auth = fileos_auth::Auth::new(
            config,
            inner.key.clone(),
            vec![Box::new(EdDsa::new(inner.key.clone())), Box::new(es256)],
            state,
            inner.store.seed()?,
        );
        drop(inner);
        *lock(&self.shared.auth) = Some(auth);
        Ok(())
    }

    fn person_locked(&self, inner: &Inner) -> String {
        inner
            .identity(self.key())
            .and_then(|id| id.did)
            .unwrap_or_else(|| fileos_id::did_key(self.key()))
    }

    /// The one account of this node, until the authority has accounts: the
    /// person of the node. It is the account ID and its name.
    pub fn person(&self) -> String {
        self.person_locked(&self.inner())
    }

    /// Runs `f` on the sign-in state, and keeps it on disk after.
    ///
    /// # Errors
    ///
    /// When sign-in is not started, `f` fails, or the state cannot be kept.
    pub fn sign_in<T>(
        &self,
        f: impl FnOnce(&mut fileos_auth::Auth) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.sign_in_with(|auth, _| f(auth))
    }

    /// Runs `f` on the sign-in state with the accounts of the node: the one
    /// account, the person of the node, as it is now (the node may have
    /// joined an identity). The records that `f` makes are kept, and the
    /// state is kept on disk after.
    ///
    /// # Errors
    ///
    /// When sign-in is not started, `f` fails, a record cannot be kept, or
    /// the state cannot be kept.
    pub fn sign_in_with<T>(
        &self,
        f: impl FnOnce(&mut fileos_auth::Auth, &dyn Accounts) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let person = self.person();
        let apps: Vec<String> = self
            .http_apps()
            .iter()
            .filter_map(|id| self.http_app(id))
            .map(|app| app.origin().to_string())
            .collect();
        let mut guard = lock(&self.shared.auth);
        let auth = guard
            .as_mut()
            .ok_or_else(|| Error::unavailable("sign-in is not started".into()))?;
        let before = auth.state().clone();
        let accounts = OneAccount::new(auth.state(), person, apps);
        let mut result = f(auth, &accounts);
        for record in auth.take_registered() {
            if let Err(e) = keep(auth.state_mut(), &accounts.person, record) {
                tracing::warn!("sign-in: a record is not kept: {e}");
                result = result.and(Err(e));
            }
        }
        if *auth.state() != before {
            self.inner()
                .store
                .set_auth(&fileos_core::encode(auth.state()))?;
        }
        result
    }

    /// Adds an outside service as a client, or changes it: a confidential
    /// client with a secret, for OpenID Connect.
    ///
    /// # Errors
    ///
    /// When sign-in is not started, the node has 256 clients, or the state
    /// cannot be kept.
    pub fn add_client(&self, client: Client) -> Result<(), Error> {
        self.sign_in(|auth| {
            let clients = &mut auth.state_mut().clients;
            clients.retain(|c| c.id != client.id);
            if clients.len() >= MAX_RECORDS {
                return Err(Error::invalid("too many clients".into()));
            }
            clients.push(client);
            Ok(())
        })
    }
}

/// Where the signed URLs that were taken back are, in the home space:
/// `.links/<app>/<id>`, so that every node of the person says no to them.
pub(super) const LINKS: &str = ".links/";

/// The longest time a signed URL may last, in seconds (a policy, with a
/// default).
pub const LINK_MAX_TTL: u64 = 30 * 24 * 60 * 60;

/// The most links of one app that may be taken back and not ended yet (a
/// policy, with a default). A mark that takes back a link is kept until the
/// link ends, so this keeps the marks small.
pub const MAX_TAKEN_BACK: usize = 256;

/// How long a signed URL lasts when the app does not say (a policy, with a
/// default).
pub const LINK_TTL: u64 = 60 * 60;

fn link_name(app: &str, id: &str) -> Result<String, Error> {
    let good = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !good(app) || !good(id) {
        return Err(Error::invalid("not an app ID and a link ID".into()));
    }
    Ok(format!("{LINKS}{app}/{id}"))
}

impl Node {
    /// Makes a signed URL (RFC 9246) for `method` on `url`, an absolute URL
    /// of an app, signed by this node for the person. It lasts
    /// `expires_in` seconds from `now`, at most [`LINK_MAX_TTL`].
    ///
    /// # Errors
    ///
    /// When the URL is not good, or `expires_in` is 0 or too long.
    pub fn sign_link(
        &self,
        url: &str,
        method: &str,
        now: u64,
        expires_in: u64,
    ) -> Result<(String, fileos_auth::link::Link), Error> {
        if expires_in == 0 || expires_in > LINK_MAX_TTL {
            return Err(Error::invalid(format!(
                "a signed URL lasts from 1 second to {LINK_MAX_TTL} seconds"
            )));
        }
        let inner = self.inner();
        let person = self.person_locked(&inner);
        fileos_auth::link::issue(&inner.key, &person, url, method, now, now + expires_in)
    }

    /// Checks a request for `method` on `url` (the full URL, with its
    /// signing package) to the app `app`. A link signed by any node of the
    /// person is good, if it was not taken back. Gives back the person and
    /// the link.
    ///
    /// # Errors
    ///
    /// When the link is not good, has ended, or was taken back.
    pub fn check_link(
        &self,
        app: &str,
        url: &str,
        method: &str,
        now: u64,
    ) -> Result<(String, fileos_auth::link::Link), Error> {
        let inner = self.inner();
        let person = self.person_locked(&inner);
        let link = fileos_auth::link::check(url, method, &person, &inner.person_nodes(), now)?;
        let name = link_name(app, &link.id)?;
        let taken_back = inner
            .node
            .space(inner.home)
            .is_some_and(|s| !s.find(&name).is_empty());
        if taken_back {
            return Err(Error::invalid("the signed URL was taken back".into()));
        }
        Ok((person, link))
    }

    /// Takes back a signed URL of the app `app`, whose origin is `origin`,
    /// on every node of the person, as soon as the home space syncs. `url` is
    /// the whole link: only a good link of this app that has not ended can
    /// be taken back. The mark is kept until the link ends.
    ///
    /// # Errors
    ///
    /// When the link is not a good link of this app, the app has
    /// [`MAX_TAKEN_BACK`] links taken back that have not ended, or the mark
    /// cannot be written.
    pub fn revoke_link(
        &self,
        app: &str,
        origin: &str,
        url: &str,
        now: u64,
    ) -> Result<fileos_auth::link::Link, Error> {
        if !url.starts_with(&format!("{origin}/")) {
            return Err(Error::invalid("the link is not a link of this app".into()));
        }
        let mut inner = self.inner();
        let person = self.person_locked(&inner);
        let link = fileos_auth::link::read(url, &person, &inner.person_nodes(), now)?;
        let name = link_name(app, &link.id)?;
        let home = inner.home;
        // Marks of links that have ended go first.
        for old in inner.ended_link_marks(now) {
            if old.starts_with(&format!("{LINKS}{app}/")) {
                inner.delete_name(None, home, &old, &self.shared.changed)?;
            }
        }
        let marks = inner.link_marks(&format!("{LINKS}{app}/"));
        if marks.iter().any(|(n, _)| *n == name) {
            return Ok(link);
        }
        if marks.len() >= MAX_TAKEN_BACK {
            return Err(Error::invalid(format!(
                "this app has {MAX_TAKEN_BACK} links taken back that have not ended: \
                 wait for some to end"
            )));
        }
        let text = format!("{}\n", link.exp);
        let result = inner.put_name(None, home, &name, text.as_bytes(), &self.shared.changed);
        drop(inner);
        self.pump();
        result.map(|()| link)
    }

    /// The IDs of the links of `app` whose marks are kept now: taken back,
    /// and not deleted yet.
    pub fn taken_back_links(&self, app: &str) -> Vec<String> {
        let prefix = format!("{LINKS}{app}/");
        self.inner()
            .link_marks(&prefix)
            .into_iter()
            .filter_map(|(name, _)| name.strip_prefix(&prefix).map(str::to_string))
            .collect()
    }
}
