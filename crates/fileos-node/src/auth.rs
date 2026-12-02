// SPDX-License-Identifier: AGPL-3.0-only

//! Starts sign-in and saves its state on the node.

use fileos_core::Error;

use super::{Inner, Node, lock};

impl Inner {
    /// The marks that take back signed URLs under `prefix` in the home
    /// space, with the end time of each link, in seconds.
    fn link_marks(&self, prefix: &str) -> Vec<(String, u64)> {
        let Some(home) = self.node.space(self.home) else {
            return Vec::new();
        };
        home.files()
            .iter()
            .filter(|f| !f.deleted())
            .filter_map(|f| {
                let name = &f.versions.iter().max_by_key(|v| v.time)?.name;
                name.starts_with(prefix).then(|| name.clone())
            })
            .map(|name| {
                // A mark that cannot be read ends at once.
                let exp = self
                    .read_name(self.home, &name)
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
    /// The keys of the nodes of the person: the keys that sign ID tokens
    /// and signed URLs, for the JWK Set of the kernel.
    pub fn person_keys(&self) -> Vec<fileos_core::PublicKey> {
        self.inner().person_nodes()
    }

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
