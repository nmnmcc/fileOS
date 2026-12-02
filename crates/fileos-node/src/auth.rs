// SPDX-License-Identifier: AGPL-3.0-only

//! Starts sign-in and saves its state on the node.

use fileos_core::Error;

use super::{Inner, Node, lock};

impl Node {
    /// Starts sign-in for people, for a gateway on `port`. The person is
    /// the identity of the node (its DID), or, with no identity, the node
    /// key as a `did:key`.
    ///
    /// # Errors
    ///
    /// When the sign-in state on disk is broken.
    pub fn start_sign_in(&self, port: u16) -> Result<(), Error> {
        let inner = self.inner();
        let state = match inner.store.auth()? {
            Some(bytes) => fileos_core::decode(&bytes)?,
            None => fileos_auth::AuthState::default(),
        };
        let auth = fileos_auth::Auth::new(
            inner.key.clone(),
            self.person_locked(&inner),
            format!("http://fileos.localhost:{port}"),
            "fileos.localhost".into(),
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

    /// Runs `f` on the sign-in state, and keeps it on disk after. The
    /// person is brought up to date first, as the node may have joined an
    /// identity.
    ///
    /// # Errors
    ///
    /// When sign-in is not started, `f` fails, or the state cannot be kept.
    pub fn sign_in<T>(
        &self,
        f: impl FnOnce(&mut fileos_auth::Auth) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let person = self.person_locked(&self.inner());
        let mut guard = lock(&self.shared.auth);
        let auth = guard
            .as_mut()
            .ok_or_else(|| Error::unavailable("sign-in is not started".into()))?;
        if auth.sub() != person {
            auth.set_sub(person);
        }
        let before = auth.state().clone();
        let result = f(auth);
        if *auth.state() != before {
            self.inner()
                .store
                .set_auth(&fileos_core::encode(auth.state()))?;
        }
        result
    }
}

/// Where the signed URLs that were taken back are, in the home space:
/// `.links/<app>/<id>`, so that every node of the person says no to them.
pub(super) const LINKS: &str = ".links/";

/// The longest time a signed URL may last, in seconds (a policy, with a
/// default). A mark that takes one back is kept this long, then deleted:
/// by then the link has ended anyway.
pub const LINK_MAX_TTL: u64 = 30 * 24 * 60 * 60;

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

    /// Takes back a signed URL of the app `app`, on every node of the
    /// person, as soon as the home space syncs.
    ///
    /// # Errors
    ///
    /// When the IDs are not good, or the mark cannot be written.
    pub fn revoke_link(&self, app: &str, id: &str) -> Result<(), Error> {
        let name = link_name(app, id)?;
        let mut inner = self.inner();
        let home = inner.home;
        let result = inner.put_name(None, home, &name, b"taken back\n", &self.shared.changed);
        drop(inner);
        self.pump();
        result
    }
}
