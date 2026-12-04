// SPDX-License-Identifier: AGPL-3.0-only

//! The table of outside services.
//!
//! The admin puts each outside service in the table: its name, where it is
//! on the inside (`http://127.0.0.1:2283`), and its public origin. The
//! upstream of a request comes only from this table, never from the
//! request: a name that is not in the table is refused, so the proxy is
//! never an open proxy.

use std::collections::BTreeMap;
use std::fmt;

use hyper::http::{HeaderName, Uri};

/// One outside service, such as Immich.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// The name: lowercase letters, digits and `-`, with no `--` in it.
    pub name: String,
    /// Where the service is on the inside, such as `http://127.0.0.1:2283`.
    /// Only `http`, with no path, query or user part.
    pub upstream: Uri,
    /// The one-label origin the browser uses:
    /// `https://<name>--<family>.<app domain>`.
    pub public_origin: String,
    /// How the service learns who the person is.
    pub auth: Auth,
    /// The groups whose people may use the service. Empty: every person of
    /// the family may.
    pub groups: Vec<String>,
    /// The WebSocket switch (see `shim`). Off by default.
    pub websocket_shim: bool,
}

/// How a service learns who the person is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Auth {
    /// The service signs people in with OpenID Connect, with fileOS as the
    /// provider. The proxy adds no identity headers.
    Oidc {
        /// The client ID of the service at fileOS.
        client_id: String,
    },
    /// Forward auth: the proxy puts the person in these headers, and the
    /// service trusts them.
    Forward(HeaderNames),
    /// The service has its own sign-in, or none. The proxy adds no
    /// identity headers.
    Open,
}

/// The names of the forward-auth headers. This is a policy: the default
/// names are the ones Authelia and Authentik use, and many services know
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderNames {
    /// The account, such as `alice`. Default `Remote-User`.
    pub user: HeaderName,
    /// The name to show, such as `Alice Liu`. Default `Remote-Name`.
    pub name: HeaderName,
    /// The groups, with `,` between them. Default `Remote-Groups`.
    pub groups: HeaderName,
}

impl Default for HeaderNames {
    fn default() -> Self {
        Self {
            user: HeaderName::from_static("remote-user"),
            name: HeaderName::from_static("remote-name"),
            groups: HeaderName::from_static("remote-groups"),
        }
    }
}

/// The person of a request, from the authority's sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ident {
    /// The account, such as `alice`.
    pub account: String,
    /// The name to show.
    pub name: String,
    /// The groups of the account.
    pub groups: Vec<String>,
}

/// Why a service cannot go in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadService {
    /// The name is empty, too long, or has other characters.
    Name,
    /// The upstream is not `http://host[:port]` with no path.
    Upstream,
    /// The public origin is not `https://host[:port]`.
    PublicOrigin,
    /// The name or the public origin is already in the table.
    Taken,
}

impl fmt::Display for BadService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Name => "the name of a service is lowercase letters, digits and single '-'",
            Self::Upstream => "the upstream of a service is http://host:port with no path",
            Self::PublicOrigin => "the public origin of a service is https://host with no path",
            Self::Taken => "a service with this name or public origin is already in the table",
        })
    }
}

impl std::error::Error for BadService {}

impl Service {
    /// A service with no groups, `Auth::Open` and the WebSocket switch off.
    ///
    /// # Errors
    ///
    /// When the name, the upstream or the public origin is not good.
    pub fn new(name: &str, upstream: &str, public_origin: &str) -> Result<Self, BadService> {
        let svc = Self {
            name: name.to_owned(),
            upstream: upstream.parse().map_err(|_invalid| BadService::Upstream)?,
            public_origin: public_origin.to_owned(),
            auth: Auth::Open,
            groups: Vec::new(),
            websocket_shim: false,
        };
        svc.check()?;
        Ok(svc)
    }

    /// Checks the name, the upstream and the public origin.
    ///
    /// # Errors
    ///
    /// When one of them is not good.
    pub fn check(&self) -> Result<(), BadService> {
        let n = &self.name;
        let name_ok = !n.is_empty()
            && n.len() <= 63
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !n.starts_with('-')
            && !n.ends_with('-')
            && !n.contains("--");
        if !name_ok {
            return Err(BadService::Name);
        }
        let u = &self.upstream;
        let upstream_ok = u.scheme_str() == Some("http")
            && u.authority()
                .is_some_and(|a| !a.as_str().contains('@') && !a.host().is_empty())
            && matches!(u.path(), "" | "/")
            && u.query().is_none();
        if !upstream_ok {
            return Err(BadService::Upstream);
        }
        let host = self
            .public_origin
            .strip_prefix("https://")
            .ok_or(BadService::PublicOrigin)?;
        let origin_ok = !host.is_empty()
            && host
                .parse::<hyper::http::uri::Authority>()
                .is_ok_and(|a| a.as_str() == host)
            && !host.contains('@')
            && host.bytes().all(|b| !b.is_ascii_uppercase());
        if !origin_ok {
            return Err(BadService::PublicOrigin);
        }
        Ok(())
    }

    /// The host of the public origin, with its port if it has one. It is
    /// the `Host` the service sees.
    pub fn public_host(&self) -> &str {
        self.public_origin
            .strip_prefix("https://")
            .unwrap_or(&self.public_origin)
    }

    /// Whether the person may use the service. With no groups, everyone
    /// may. With groups, the person must be in one of them. Forward auth
    /// needs a person.
    pub fn admits(&self, ident: Option<&Ident>) -> bool {
        if matches!(self.auth, Auth::Forward(_)) && ident.is_none() {
            return false;
        }
        self.groups.is_empty()
            || ident.is_some_and(|i| i.groups.iter().any(|g| self.groups.contains(g)))
    }
}

/// The table of outside services, by name.
#[derive(Clone, Debug, Default)]
pub struct Services {
    by_name: BTreeMap<String, Service>,
}

impl Services {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Puts a service in the table.
    ///
    /// # Errors
    ///
    /// When the service is not good, or its name or public origin is taken.
    pub fn insert(&mut self, service: Service) -> Result<(), BadService> {
        service.check()?;
        if self.by_name.contains_key(&service.name)
            || self.by_origin(&service.public_origin).is_some()
        {
            return Err(BadService::Taken);
        }
        self.by_name.insert(service.name.clone(), service);
        Ok(())
    }

    /// Takes a service out of the table.
    pub fn remove(&mut self, name: &str) -> Option<Service> {
        self.by_name.remove(name)
    }

    /// The service with this name.
    pub fn get(&self, name: &str) -> Option<&Service> {
        self.by_name.get(name)
    }

    /// The service with this public origin.
    pub fn by_origin(&self, origin: &str) -> Option<&Service> {
        self.by_name.values().find(|s| s.public_origin == origin)
    }

    /// Every service, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Service> {
        self.by_name.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_good_services_go_in() {
        Service::new(
            "immich",
            "http://127.0.0.1:2283",
            "https://immich--fam.example",
        )
        .unwrap();
        Service::new(
            "immich",
            "http://127.0.0.1:2283/",
            "https://immich--fam.example",
        )
        .unwrap();
        for (name, up, origin, err) in [
            (
                "Immich",
                "http://127.0.0.1:2283",
                "https://a.example",
                BadService::Name,
            ),
            (
                "a--b",
                "http://127.0.0.1:2283",
                "https://a.example",
                BadService::Name,
            ),
            (
                "a",
                "https://127.0.0.1:2283",
                "https://a.example",
                BadService::Upstream,
            ),
            (
                "a",
                "http://127.0.0.1:2283/x",
                "https://a.example",
                BadService::Upstream,
            ),
            (
                "a",
                "http://u@127.0.0.1:2283",
                "https://a.example",
                BadService::Upstream,
            ),
            (
                "a",
                "http://127.0.0.1",
                "http://a.example",
                BadService::PublicOrigin,
            ),
            (
                "a",
                "http://127.0.0.1",
                "https://a.example/x",
                BadService::PublicOrigin,
            ),
        ] {
            assert_eq!(
                Service::new(name, up, origin),
                Err(err),
                "{name} {up} {origin}"
            );
        }
    }

    #[test]
    fn groups_decide_who_may_use_a_service() {
        let mut s = Service::new("a", "http://127.0.0.1:1", "https://a--f.example").unwrap();
        let alice = Ident {
            account: "alice".into(),
            name: "Alice".into(),
            groups: vec!["kids".into()],
        };
        assert!(s.admits(Some(&alice)));
        assert!(s.admits(None));
        s.groups = vec!["parents".into()];
        assert!(!s.admits(Some(&alice)));
        s.groups.push("kids".into());
        assert!(s.admits(Some(&alice)));
        s.groups.clear();
        s.auth = Auth::Forward(HeaderNames::default());
        assert!(!s.admits(None));
    }
}
