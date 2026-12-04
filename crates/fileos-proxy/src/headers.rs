// SPDX-License-Identifier: AGPL-3.0-only

//! The header rules of the proxy, both ways. Sans-IO.
//!
//! To the service ([`to_upstream`]), the proxy does what Caddy does as a
//! reverse proxy: `Host` is the public host, with `X-Forwarded-Host`,
//! `X-Forwarded-Proto: https`, and `X-Forwarded-For` only when the address
//! of the person is really known. Hop-by-hop headers do not pass. Every
//! identity header the client sent is taken out before the proxy puts in
//! its own, so no one can say they are someone else. The `Cookie` header
//! comes only from the jar.
//!
//! From the service ([`from_upstream`]), `Set-Cookie` goes into the jar and
//! out of the answer, hop-by-hop headers do not pass, and every answer gets
//! `Origin-Agent-Cluster: ?1` (all apps are one site in the browser, and
//! this keeps each origin in its own agent cluster). Everything else stays
//! as it is, in its order, with repeated headers kept. Nothing in an
//! answer is rewritten: not `Location`, not `Content-Location`, not the
//! CSP, not `X-Frame-Options`. The only exception is the WebSocket switch,
//! in [`crate::shim`].

use std::net::IpAddr;

use hyper::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::{Method, request, response};

use crate::jar::{Context, CookieChange, Family, Jars};
use crate::service::{Auth, HeaderNames, Ident, Service};

/// The browser session a request comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The session family: its jars are kept together, and dropped
    /// together when the session is taken back.
    pub family: Family,
    /// The address of the person's device, when the authority really
    /// knows it (for `X-Forwarded-For`).
    pub client: Option<IpAddr>,
}

/// What page scripts see change in an answer: the cookies the Service
/// Worker puts in the browser, or takes out, with the Cookie Store API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Visible {
    /// The changes, in the order of the `Set-Cookie` headers.
    pub cookies: Vec<CookieChange>,
}

/// Headers that are only for one hop (RFC 9110, section 7.6.1), and never
/// pass the proxy in either way. Names in `Connection` do not pass either,
/// and nor does any name that starts with `proxy-`.
const HOP_BY_HOP: [&str; 6] = [
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Starts of names of identity headers that a client may never send to a
/// service: other proxies' forward auth, and addresses.
const IDENTITY_PREFIXES: [&str; 7] = [
    "x-forwarded-",
    "remote-",
    "x-remote-",
    "x-auth-request-",
    "x-authentik-",
    "x-webauth-",
    "fileos-",
];

/// Whole names of identity headers that a client may never send.
const IDENTITY_NAMES: [&str; 3] = ["forwarded", "x-real-ip", "x-client-ip"];

fn hop_by_hop(name: &HeaderName, listed: &[HeaderName]) -> bool {
    let n = name.as_str();
    HOP_BY_HOP.contains(&n) || n.starts_with("proxy-") || listed.contains(name)
}

/// The names in the `Connection` headers.
fn connection_names(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect()
}

/// Copies the headers that `keep` takes, in their order, with repeated
/// ones kept. (`HeaderMap::remove` would change the order.)
fn copy(from: &HeaderMap, to: &mut HeaderMap, keep: impl Fn(&HeaderName) -> bool) {
    for (name, value) in from {
        if keep(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

/// Where a request comes from, for `SameSite`.
///
/// It is read from the `Sec-Fetch-*` headers that the Service Worker
/// sends on the line. With no
/// `Sec-Fetch-Site`, the request is taken to be from the service's own
/// origin: the Service Worker takes requests only from its own origin.
/// `same-site` is another service of the same app domain, so it is
/// cross-site here.
pub fn context(method: &Method, headers: &HeaderMap) -> Context {
    let get = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
    match get("sec-fetch-site") {
        "" | "same-origin" | "none" => Context::SameOrigin,
        _ if (method == Method::GET || method == Method::HEAD)
            && get("sec-fetch-mode") == "navigate"
            && get("sec-fetch-dest") == "document" =>
        {
            Context::CrossSiteNavigation
        }
        _ => Context::CrossSite,
    }
}

/// Makes the head of a request from the browser into the head of a request
/// to the service. `now` is in seconds since 1970.
///
/// # Panics
///
/// When the public origin of the service is not good: [`Services`] takes
/// only services that pass [`Service::check`].
///
/// [`Services`]: crate::service::Services
pub fn to_upstream(
    svc: &Service,
    session: &Session,
    ident: Option<&Ident>,
    head: &mut request::Parts,
    jars: &mut Jars,
    now: u64,
) {
    let listed = connection_names(&head.headers);
    let defaults = HeaderNames::default();
    let forward = match &svc.auth {
        Auth::Forward(names) => Some(names),
        _ => None,
    };
    let context = context(&head.method, &head.headers);
    let navigation = svc.websocket_shim && crate::shim::is_navigation(&head.headers);
    let host = HeaderValue::from_str(svc.public_host()).expect("the table checks public origins");
    // `Host` first, as clients send it.
    let mut out = HeaderMap::with_capacity(head.headers.len() + 8);
    out.insert(header::HOST, host.clone());
    copy(&head.headers, &mut out, |name| {
        let n = name.as_str();
        !(hop_by_hop(name, &listed)
            || n == "host"
            || n == "cookie"
            || IDENTITY_NAMES.contains(&n)
            || IDENTITY_PREFIXES.iter().any(|p| n.starts_with(p))
            || [&defaults.user, &defaults.name, &defaults.groups].contains(&name)
            || forward.is_some_and(|f| [&f.user, &f.name, &f.groups].contains(&name))
            || navigation && n == "accept-encoding")
    });
    out.insert("x-forwarded-host", host);
    out.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Some(ip) = session.client {
        out.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&ip.to_string()).expect("an address is a header value"),
        );
    }
    if let (Some(names), Some(ident)) = (forward, ident) {
        let groups: Vec<&str> = ident
            .groups
            .iter()
            .map(String::as_str)
            .filter(|g| !g.contains(','))
            .collect();
        for (name, value) in [
            (&names.user, ident.account.as_str()),
            (&names.name, ident.name.as_str()),
        ] {
            if let Some(v) = value_of(value) {
                out.insert(name.clone(), v);
            }
        }
        if let Some(v) = value_of(&groups.join(",")) {
            out.insert(names.groups.clone(), v);
        }
    }
    if navigation {
        out.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    let path = head.uri.path();
    if let Some(cookie) = jars.cookie_header(&session.family, &svc.name, path, context, now)
        && let Some(v) = value_of(&cookie)
    {
        out.insert(header::COOKIE, v);
    }
    head.headers = out;
}

/// A header value from text, as UTF-8 bytes. `None` when it has control
/// characters.
fn value_of(text: &str) -> Option<HeaderValue> {
    HeaderValue::from_bytes(text.as_bytes()).ok()
}

/// Takes the head of an answer from the service.
///
/// The request was for `request_path`. `Set-Cookie` goes into the jar.
/// Gives `None` for an
/// informational answer (1xx, such as 103 Early Hints): it is dropped, and
/// the final answer comes after it. `now` is in seconds since 1970.
pub fn from_upstream(
    svc: &Service,
    session: &Session,
    request_path: &str,
    head: &mut response::Parts,
    jars: &mut Jars,
    now: u64,
) -> Option<Visible> {
    if head.status.is_informational() {
        return None;
    }
    let mut visible = Visible::default();
    for value in head.headers.get_all(header::SET_COOKIE) {
        visible.cookies.extend(jars.store(
            &session.family,
            &svc.name,
            value.as_bytes(),
            request_path,
            now,
        ));
    }
    let listed = connection_names(&head.headers);
    let mut out = HeaderMap::with_capacity(head.headers.len() + 1);
    copy(&head.headers, &mut out, |name| {
        !(hop_by_hop(name, &listed) || name == header::SET_COOKIE)
    });
    out.insert("origin-agent-cluster", HeaderValue::from_static("?1"));
    head.headers = out;
    Some(visible)
}
