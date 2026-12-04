// SPDX-License-Identifier: AGPL-3.0-only

//! The fileOS gateway: the HTTP front of a node, on this machine only.
//!
//! It listens on `127.0.0.1` and `::1`, on [`DEFAULT_PORT`] unless told
//! otherwise. Each request goes by its host name (see "HTTP and the browser"
//! in the docs):
//!
//! - `fileos.localhost`, `localhost`, `127.0.0.1` and `::1`: the kernel API.
//! - `<app-id>.localhost`: the app with that ID.
//! - Any other name: `421 Misdirected Request`, so that DNS rebinding does
//!   not work.
//!
//! The kernel API takes no requests that a browser says are cross-site
//! (`Sec-Fetch-Site`). Every answer has safe default headers, and the
//! answers of apps can set no cookies.
//!
//! Every request to the kernel API needs `Authorization: Bearer <token>`,
//! with the token from the data directory. Requests act with the node key.
//! Sign-in for people is apart, with no token: see the `signin` module.
//! A request to an app with `Authorization: DPoP <token>` and a good `DPoP`
//! proof reaches the app with the person in `FileOS-User`. So does a request
//! with a good signed URL (RFC 9246), with the ID of the link in
//! `FileOS-Link`.
//!
//! The code is in modules by area, so that a new request changes one file:
//!
//! - `kernel`: the kernel API, with a file for each area of it in
//!   `kernel/`, such as `kernel/fs.rs`. Each file has a table of its
//!   requests at the top.
//! - `app`: requests for apps, on this node or sent on to another one.
//! - `signin`: sign-in for people.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use fileos_core::Error;
use fileos_node::Node;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

mod app;
mod kernel;
mod signin;

pub use app::kernel_only;

/// An error in the body of an answer.
type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// The body of an answer: bytes that the gateway made, or the stream that an
/// app gives.
type Body = UnsyncBoxBody<Bytes, BodyError>;

type Reply = Response<Body>;

/// The port of the gateway when no other is given.
pub const DEFAULT_PORT: u16 = 7341;

/// Who a request is for, by its host name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The kernel API.
    Kernel,
    /// The app with this ID.
    App(String),
}

/// Says who a request is for, from its `Host`. `None` for a host name that
/// is not one of ours.
pub fn target(host: &str) -> Option<Target> {
    let host = host.trim().to_ascii_lowercase();
    // Take the port away: "[::1]:7341", "fileos.localhost:7341".
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        host.rsplit_once(':')
            .map_or(host.as_str(), |(name, _)| name)
    };
    let name = name.trim_end_matches('.');
    match name {
        "fileos.localhost" | "localhost" | "127.0.0.1" | "::1" => Some(Target::Kernel),
        _ => {
            let label = name.strip_suffix(".localhost")?;
            let good = !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            good.then(|| Target::App(label.to_string()))
        }
    }
}

/// Puts in the default headers that every answer has.
fn safe_headers(headers: &mut HeaderMap, target: &Target) {
    let mut set = |name: &'static str, value: &'static str| {
        if !headers.contains_key(name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    };
    set("x-content-type-options", "nosniff");
    set("referrer-policy", "same-origin");
    set("cross-origin-opener-policy", "same-origin");
    set("cross-origin-resource-policy", "same-origin");
    match target {
        Target::Kernel => {
            set(
                "content-security-policy",
                "default-src 'none'; frame-ancestors 'none'",
            );
            set("cache-control", "no-store");
        }
        Target::App(_) => {
            set(
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'self'",
            );
        }
    }
}

/// Makes the answer of an app safe: it may set no cookies, because the
/// kernel signs people in, with no cookies at all.
pub fn clean_app_headers(headers: &mut HeaderMap) {
    headers.remove(header::SET_COOKIE);
    safe_headers(headers, &Target::App(String::new()));
}

/// Says if a browser sent the request from another site.
fn cross_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site")
}

fn reply(status: StatusCode, body: impl Into<Bytes>) -> Reply {
    let body = Full::new(body.into())
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

fn decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

/// Starts the gateway on `port` (0 for any free port), on `127.0.0.1` and,
/// when this machine has it, `::1`. Gives the port it listens on.
///
/// # Errors
///
/// When it cannot listen on 127.0.0.1.
pub async fn start(node: Node, port: u16, token: String) -> Result<u16, Error> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = TcpListener::bind(v4)
        .await
        .map_err(|e| Error::from(e).context(v4))?;
    let port = listener.local_addr().map_err(Error::from)?.port();
    node.set_gateway_port(port);
    node.start_sign_in(port)?;
    let mut listeners = vec![listener];
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    match TcpListener::bind(v6).await {
        Ok(listener) => listeners.push(listener),
        Err(e) => {
            tracing::debug!(name: "gateway.listen.skipped", address = %v6, error = %e, "could not listen on IPv6");
        }
    }
    // A connection can hold an app instance or a file reader open.
    let connections = Arc::new(Semaphore::new(32));
    for listener in listeners {
        let (node, token) = (node.clone(), token.clone());
        let connections = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let Ok(slot) = Arc::clone(&connections).acquire_owned().await else {
                    break;
                };
                let (stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(name: "gateway.accept.failed", %error, "could not accept a connection");
                        // Give the system time to free file descriptors.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let (node, token) = (node.clone(), token.clone());
                tokio::spawn(async move {
                    let _slot = slot;
                    let service = hyper::service::service_fn(move |req| {
                        serve(node.clone(), token.clone(), req)
                    });
                    if let Err(e) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        tracing::debug!(name: "gateway.connection.closed", error = %e, "connection ended with an error");
                    }
                });
            }
        });
    }
    Ok(port)
}

async fn serve(
    node: Node,
    token: String,
    req: Request<Incoming>,
) -> Result<Reply, std::convert::Infallible> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(ToString::to_string))
        .unwrap_or_default();
    let Some(target) = target(&host) else {
        let mut answer = reply(
            StatusCode::MISDIRECTED_REQUEST,
            format!("this node does not answer for the host {host:?}\n"),
        );
        safe_headers(answer.headers_mut(), &Target::Kernel);
        return Ok(answer);
    };
    let mut answer = match &target {
        Target::Kernel => kernel::serve(node, token, &host, req).await,
        Target::App(id) => app::serve(&node, id, &host, req).await,
    };
    safe_headers(answer.headers_mut(), &target);
    Ok(answer)
}

fn error_reply(error: &Error) -> Reply {
    let status = if error.is_invalid() {
        StatusCode::BAD_REQUEST
    } else if error.is_denied() {
        StatusCode::FORBIDDEN
    } else if error.is_not_found() {
        StatusCode::NOT_FOUND
    } else if error.is_unavailable() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        tracing::error!(name: "gateway.request.failed", %error, "the node could not finish the request");
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the node could not finish the request\n",
        );
    };
    reply(status, format!("{error}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_paths_are_for_the_kernel_only() {
        assert!(kernel_only("/.well-known/fileos/schedule/reindex"));
        assert!(!kernel_only("/.well-known/other"));
        assert!(!kernel_only("/photos"));
    }

    #[test]
    fn requests_go_by_host_name() {
        for host in [
            "fileos.localhost",
            "fileos.localhost:7341",
            "localhost:7341",
            "127.0.0.1:7341",
            "[::1]:7341",
            "FILEOS.LOCALHOST.",
        ] {
            assert_eq!(target(host), Some(Target::Kernel), "{host}");
        }
        assert_eq!(
            target("photos-k3x9q2m7ab.localhost:7341"),
            Some(Target::App("photos-k3x9q2m7ab".into()))
        );
        // Names that are not ours: DNS rebinding, other sites, bad labels.
        for host in [
            "evil.example",
            "evil.example:7341",
            "a.b.localhost",
            "-x.localhost",
            ".localhost",
            "x_y.localhost",
            "",
        ] {
            assert_eq!(target(host), None, "{host}");
        }
    }

    #[test]
    fn apps_set_no_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(header::SET_COOKIE, HeaderValue::from_static("session=1"));
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("other=2; Domain=localhost"),
        );
        headers.insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'none'"),
        );
        clean_app_headers(&mut headers);
        assert!(headers.get(header::SET_COOKIE).is_none());
        // An app may make the policy stricter: its own one stays.
        assert_eq!(headers["content-security-policy"], "default-src 'none'");
        assert_eq!(headers["x-content-type-options"], "nosniff");
    }

    #[test]
    fn requests_from_other_sites_are_seen() {
        let mut headers = HeaderMap::new();
        assert!(!cross_site(&headers));
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(!cross_site(&headers));
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(cross_site(&headers));
    }
}
