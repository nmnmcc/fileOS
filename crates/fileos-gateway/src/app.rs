// SPDX-License-Identifier: AGPL-3.0-only

//! Requests for apps, at `<app-id>.localhost`. A request goes to the app on
//! this node, or to the first online node in the list of nodes for `fetch`
//! of the app. The gateway checks the sign-in, and takes away the headers
//! that only the kernel may give an app.

use fileos_core::Error;
use fileos_node::{Fetch, Node, Route, WorkAnswer};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, StatusCode};

use crate::{BodyError, Reply, clean_app_headers, error_reply, reply};

/// The headers that only the kernel may give an app. The kernel signs
/// people in, so an app gets no cookies or credentials, and no person that
/// the kernel did not say.
const KERNEL_HEADERS: [&str; 5] = [
    "cookie",
    "authorization",
    "fileos-user",
    "fileos-link",
    "fileos-event",
];

/// Says if a path of an app is for the kernel only, such as the requests
/// for schedules. Requests from outside never reach these paths.
pub fn kernel_only(path: &str) -> bool {
    path.starts_with("/.well-known/fileos/")
}

/// A request for an app. It goes to the app on this node, or to the first
/// online node in the list of nodes for `fetch` of the app.
pub async fn serve(node: &Node, id: &str, host: &str, req: Request<Incoming>) -> Reply {
    let route = {
        let (node, id) = (node.clone(), id.to_string());
        tokio::task::spawn_blocking(move || node.fetch_route(&id))
            .await
            .unwrap_or(Route::Here)
    };
    let app = match route {
        Route::Here => node.http_app(id),
        Route::To(_) => None,
        Route::NoNode => {
            let mut answer = reply(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("no node that handles the app {id:?} is online\n"),
            );
            clean_app_headers(answer.headers_mut());
            return answer;
        }
    };
    if route == Route::Here && app.is_none() {
        let mut answer = reply(
            StatusCode::NOT_FOUND,
            format!("no app {id:?} on this node\n"),
        );
        clean_app_headers(answer.headers_mut());
        return answer;
    }
    if kernel_only(req.uri().path()) {
        let mut answer = reply(StatusCode::FORBIDDEN, "this path is for the kernel only\n");
        clean_app_headers(answer.headers_mut());
        return answer;
    }
    let (mut parts, body) = req.into_parts();
    let get = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let authorization = get("authorization")
        .filter(|a| a.starts_with("DPoP "))
        .map(str::to_string);
    // A signed URL has the package as a parameter of its own, not only the
    // name somewhere in the path. Two packages are not good: they are
    // checked, and refused.
    let signed = authorization.is_none() && !matches!(fileos_auth::link::take(&path), Ok(None));
    let person = if authorization.is_some() || signed {
        let dpop = get("dpop").map(str::to_string);
        let (node, method, host, id) = (
            node.clone(),
            parts.method.to_string(),
            host.to_string(),
            id.to_string(),
        );
        tokio::task::spawn_blocking(move || {
            if signed {
                let url = format!("http://{host}{path}");
                node.check_link(&id, &url, &method, crate::signin::now())
                    .map(|(person, link)| Some((person, Some(link.id))))
            } else {
                crate::signin::person(
                    &node,
                    authorization.as_deref(),
                    dpop.as_deref(),
                    &method,
                    &host,
                    &path,
                )
                .map(|p| p.map(|p| (p, None)))
            }
        })
        .await
        .unwrap_or_else(|e| {
            Err(Error::internal("the sign-in worker stopped".into()).with_source(e))
        })
    } else {
        Ok(None)
    };
    for name in KERNEL_HEADERS {
        parts.headers.remove(name);
    }
    parts.headers.remove("dpop");
    match person {
        Ok(Some((person, link))) => {
            if let Ok(value) = HeaderValue::from_str(&person) {
                parts.headers.insert("fileos-user", value);
            }
            if let Some(value) = link.and_then(|l| HeaderValue::from_str(&l).ok()) {
                parts.headers.insert("fileos-link", value);
            }
        }
        Ok(None) => {}
        Err(error) if error.is_unavailable() || !error.is_invalid() && !error.is_denied() => {
            return error_reply(&error);
        }
        Err(error) if signed => {
            tracing::info!(name: "gateway.app.link.failed", app = id, %error, "a signed URL was not good");
            let mut answer = reply(StatusCode::FORBIDDEN, "the signed URL is not good\n");
            clean_app_headers(answer.headers_mut());
            return answer;
        }
        Err(error) => {
            tracing::info!(name: "gateway.app.sign_in.failed", app = id, %error, "app sign-in failed");
            let mut answer = reply(StatusCode::UNAUTHORIZED, "the sign-in is not good\n");
            answer.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("DPoP error=\"invalid_token\", algs=\"ES256 EdDSA\""),
            );
            clean_app_headers(answer.headers_mut());
            return answer;
        }
    }
    let app = match (app, route) {
        (Some(app), _) => app,
        (None, Route::To(_)) => {
            return forward(node, id, Request::from_parts(parts, body)).await;
        }
        (None, _) => return reply(StatusCode::NOT_FOUND, "no such app\n"),
    };
    let mut answer = match app.handle(Request::from_parts(parts, body)).await {
        Ok(answer) => answer.map(|body| body.map_err(|e| Box::new(e) as BodyError).boxed_unsync()),
        Err(e) if e.is_unavailable() => error_reply(&e),
        Err(error) => {
            tracing::warn!(name: "gateway.app.failed", app = id, %error, "app request failed");
            reply(
                StatusCode::BAD_GATEWAY,
                "the app could not finish the request\n",
            )
        }
    };
    if node.take_clear_site_data(id) {
        answer
            .headers_mut()
            .insert("clear-site-data", HeaderValue::from_static(CLEAR_SITE_DATA));
    }
    clean_app_headers(answer.headers_mut());
    answer
}

/// What an answer clears in the browser when the name of an app was used
/// by another app before.
const CLEAR_SITE_DATA: &str = "\"cache\", \"cookies\", \"storage\"";

/// The largest body of a request that is sent on to another node.
const MAX_FORWARD_BODY: usize = 16 << 20;

/// Sends a request for an app to another node of the person, and gives its
/// answer back. The request was checked here: kernel paths, sign-in and
/// the headers that only the kernel gives.
async fn forward(node: &Node, id: &str, req: Request<Incoming>) -> Reply {
    let (parts, body) = req.into_parts();
    let Ok(body) = http_body_util::Limited::new(body, MAX_FORWARD_BODY)
        .collect()
        .await
    else {
        let mut answer = reply(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the request is too large to send to another node\n",
        );
        clean_app_headers(answer.headers_mut());
        return answer;
    };
    let body = body.to_bytes().to_vec();
    let fetch = Fetch {
        app: id.to_string(),
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string()),
        headers: parts
            .headers
            .iter()
            .filter(|(n, _)| *n != header::HOST)
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect(),
        body,
    };
    let mut answer = match node.fetch_elsewhere(fetch).await {
        Ok(WorkAnswer::Fetched {
            status,
            headers,
            body,
        }) => {
            let mut answer = reply(
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                body,
            );
            for (name, value) in headers {
                if let (Ok(name), Ok(value)) = (
                    header::HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_bytes(&value),
                ) {
                    answer.headers_mut().append(name, value);
                }
            }
            answer
        }
        Ok(WorkAnswer::Failed(error)) => {
            tracing::warn!(name: "gateway.app.forward.failed", app = id, %error, "the other node could not handle the request");
            reply(
                StatusCode::BAD_GATEWAY,
                "the node that handles the app could not finish the request\n",
            )
        }
        Ok(WorkAnswer::Ok) => reply(StatusCode::BAD_GATEWAY, "no answer from the app\n"),
        Ok(WorkAnswer::NoApp) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("no online node in the list runs the app {id:?}\n"),
        ),
        Err(error) => error_reply(&error),
    };
    // The browser is the one of this node, so this node clears its data.
    if node.take_clear_site_data(id) {
        answer
            .headers_mut()
            .insert("clear-site-data", HeaderValue::from_static(CLEAR_SITE_DATA));
    }
    clean_app_headers(answer.headers_mut());
    answer
}
