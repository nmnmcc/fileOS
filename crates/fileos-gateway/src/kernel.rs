// SPDX-License-Identifier: AGPL-3.0-only

//! The kernel API, at `fileos.localhost`. Every request needs the token of
//! the node, but sign-in, which goes to the `signin` module.
//!
//! The requests are in areas, one file each, with a table of the requests
//! at the top. [`route`] asks each area in [`AREAS`] in turn. An area that
//! does not know the path gives `None`, and the next one is asked. A new
//! request changes only the file of its area; a new area adds a file and
//! one line to [`AREAS`].

use std::collections::BTreeMap;

use fileos_core::Error;
use fileos_node::Node;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::{Method, Request, StatusCode};

use crate::{Reply, cross_site, decode, error_reply, reply, signin};

mod apps;
mod fs;
mod identity;
mod node;
mod space;

/// A request for the kernel API.
pub async fn serve(node: Node, token: String, host: &str, req: Request<Incoming>) -> Reply {
    let path = req.uri().path().to_string();
    // Sign-in needs no token. Its pages take no requests from other sites;
    // `/token` and `/revoke` take them from the apps of this node (CORS).
    let cross_site_allowed = !cross_site(req.headers()) || signin::is_cross_origin(&path);
    if signin::is_sign_in(&path) && cross_site_allowed {
        return sign_in(node, host, req).await;
    }
    if cross_site(req.headers()) {
        return reply(StatusCode::FORBIDDEN, "no requests from other sites\n");
    }
    let authorized = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.strip_prefix("Bearer ") == Some(token.as_str()));
    if !authorized {
        return reply(StatusCode::UNAUTHORIZED, "a token is needed\n");
    }
    let method = req.method().clone();
    let path = decode(req.uri().path());
    let query = query(&req);
    let body = match req.into_body().collect().await {
        Ok(body) => body.to_bytes().to_vec(),
        Err(e) => return reply(StatusCode::BAD_REQUEST, format!("{e}\n")),
    };
    // Node calls may run WebAssembly and touch the disk, so they run on a
    // thread for blocking work.
    let result = tokio::task::spawn_blocking(move || {
        route(
            &node,
            &Call {
                method: &method,
                path: &path,
                query: &query,
                body: &body,
            },
        )
    })
    .await;
    match result {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => error_reply(&e),
        Err(error) => {
            tracing::error!(name: "gateway.request.worker.failed", %error, "request work stopped");
            reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the node could not finish the request\n",
            )
        }
    }
}

/// The query of a request, with its names and values decoded.
fn query(req: &Request<Incoming>) -> BTreeMap<String, String> {
    req.uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// A sign-in request: no token, and runs on a thread for blocking work.
async fn sign_in(node: Node, host: &str, req: Request<Incoming>) -> Reply {
    let method = req.method().clone();
    let path = decode(req.uri().path());
    let query = query(&req);
    let get = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let (origin, dpop, authorization) = (get("origin"), get("dpop"), get("authorization"));
    let body = match req.into_body().collect().await {
        Ok(body) => body.to_bytes().to_vec(),
        Err(e) => return reply(StatusCode::BAD_REQUEST, format!("{e}\n")),
    };
    let host = host.to_string();
    tokio::task::spawn_blocking(move || {
        signin::handle(
            &node,
            &signin::Request {
                method: &method,
                path: &path,
                query: &query,
                host: &host,
                origin: origin.as_deref(),
                dpop: dpop.as_deref(),
                authorization: authorization.as_deref(),
                body,
            },
        )
    })
    .await
    .unwrap_or_else(|e| reply(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}\n")))
}

/// A request to the kernel API, with the token checked: what an area needs
/// to answer it.
struct Call<'a> {
    method: &'a Method,
    /// The path, decoded.
    path: &'a str,
    query: &'a BTreeMap<String, String>,
    body: &'a [u8],
}

impl Call<'_> {
    /// A value in the query that must be there.
    fn arg(&self, name: &str) -> Result<String, Error> {
        self.query
            .get(name)
            .cloned()
            .ok_or_else(|| Error::invalid(format!("`{name}` is needed")))
    }

    /// The body, as text.
    fn text(&self) -> Result<&str, Error> {
        std::str::from_utf8(self.body)
            .map_err(|e| Error::invalid(format!("the body is not text: {e}")))
    }
}

/// What an area gives back: `None` when the path is not one of its own.
type Answer = Result<Option<Reply>, Error>;

/// An area of the kernel API.
type Area = fn(&Node, &Call<'_>) -> Answer;

/// The areas, in the order they are asked. Their paths do not overlap.
const AREAS: [Area; 5] = [
    fs::route,
    space::route,
    apps::route,
    identity::route,
    node::route,
];

/// `200 OK` with this text.
#[expect(
    clippy::unnecessary_wraps,
    reason = "every answer of an area is an Answer"
)]
fn ok(text: String) -> Answer {
    Ok(Some(reply(StatusCode::OK, text)))
}

/// `405 Method Not Allowed`, for a path of the area with another method.
#[expect(
    clippy::unnecessary_wraps,
    reason = "every answer of an area is an Answer"
)]
fn not_allowed() -> Answer {
    Ok(Some(reply(StatusCode::METHOD_NOT_ALLOWED, "")))
}

fn route(node: &Node, call: &Call<'_>) -> Result<Reply, Error> {
    for area in AREAS {
        if let Some(reply) = area(node, call)? {
            return Ok(reply);
        }
    }
    Ok(reply(StatusCode::NOT_FOUND, "no such request\n"))
}
