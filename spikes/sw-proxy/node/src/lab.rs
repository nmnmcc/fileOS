// SPDX-License-Identifier: AGPL-3.0-only

//! The lab service: a small outside service with exact tests. It runs on
//! 127.0.0.1:9000 and knows nothing of fileOS, like Immich or Jellyfin.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const INDEX: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Lab service</title>
<link rel="stylesheet" href="/style.css"></head>
<body><h1 id="h">Lab service</h1>
<p>An outside service for the spike. It knows nothing of fileOS.</p>
<p><a id="next" href="/page2">Page 2</a></p>
<img id="img" src="/pixel.svg" alt="">
<script src="/app.js"></script>
</body></html>"#;

const PAGE2: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Lab page 2</title></head>
<body><h1 id="h">Page 2</h1><a id="back" href="/">Back</a></body></html>"#;

const APP_JS: &str = "document.body.dataset.app = 'ran';\n";
const STYLE: &str = "body { font-family: sans-serif; }\n";
const PIXEL: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10" fill="teal"/></svg>"#;
const OWN_SW: &str = "self.addEventListener('fetch', () => {});\n";

pub async fn serve(media: PathBuf) {
    let app = Router::new()
        .route("/", get(|| async { html(INDEX) }))
        .route("/page2", get(|| async { html(PAGE2) }))
        .route(
            "/app.js",
            get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], APP_JS) }),
        )
        .route(
            "/style.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css")], STYLE) }),
        )
        .route(
            "/pixel.svg",
            get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml")], PIXEL) }),
        )
        .route(
            "/own-sw.js",
            get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], OWN_SW) }),
        )
        .route("/bytes", get(bytes))
        .route("/video.mp4", get(video))
        .route("/upload", post(upload))
        .route("/cookie/set", get(cookie_set))
        .route("/cookie/clear", get(cookie_clear))
        .route("/cookie/echo", get(echo_cookie))
        .route("/echo-headers", get(echo_headers).post(echo_headers))
        .route(
            "/redirect",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/cookie/echo")]) }),
        )
        .route("/sse", get(sse))
        .route("/gzip-text", get(gzip_text))
        .route(
            "/xfo",
            get(|| async { ([("x-frame-options", "SAMEORIGIN")], html(PAGE2)) }),
        )
        .route(
            "/csp-frame-ancestors",
            get(|| async {
                (
                    [("content-security-policy", "frame-ancestors 'self'")],
                    html(PAGE2),
                )
            }),
        )
        .route("/form", post(form))
        .with_state(Arc::new(media));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:9000")
        .await
        .expect("lab bind");
    axum::serve(listener, app).await.expect("lab serve");
}

fn html(s: &'static str) -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], s).into_response()
}

#[derive(Deserialize)]
struct N {
    n: u64,
}

async fn bytes(Query(q): Query<N>) -> Response {
    let total = q.n;
    let block = vec![b'x'; 64 * 1024];
    let stream = futures_util::stream::unfold(0u64, move |sent| {
        let block = block.clone();
        async move {
            if sent >= total {
                return None;
            }
            let n = (total - sent).min(block.len() as u64) as usize;
            Some((
                Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(&block[..n])),
                sent + n as u64,
            ))
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total)
        .body(Body::from_stream(stream))
        .expect("response")
}

async fn video(State(media): State<Arc<PathBuf>>, headers: HeaderMap) -> Response {
    let Ok(mut f) = tokio::fs::File::open(media.as_path()).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes="))
        .and_then(|v| {
            let (a, b) = v.split_once('-')?;
            let start: u64 = a.parse().ok()?;
            let end: u64 = if b.is_empty() {
                len - 1
            } else {
                b.parse().ok()?
            };
            Some((start, end.min(len - 1)))
        });
    let (status, start, end) = match range {
        Some((s, e)) if s <= e && s < len => (StatusCode::PARTIAL_CONTENT, s, e),
        Some(_) => return StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
        None => (StatusCode::OK, 0, len - 1),
    };
    if f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let n = end - start + 1;
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(f.take(n)));
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, n);
    if status == StatusCode::PARTIAL_CONTENT {
        b = b.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    b.body(body).expect("response")
}

async fn upload(req: Request) -> Response {
    let mut hasher = sha2::Sha256::new();
    let mut n = 0u64;
    let mut s = req.into_body().into_data_stream();
    while let Some(chunk) = s.next().await {
        let Ok(c) = chunk else {
            return (StatusCode::BAD_REQUEST, "body error").into_response();
        };
        n += c.len() as u64;
        hasher.update(&c);
    }
    axum::Json(serde_json::json!({ "bytes": n, "sha256": hex::encode(hasher.finalize()) }))
        .into_response()
}

async fn cookie_set() -> Response {
    Response::builder()
        .header(
            header::SET_COOKIE,
            "sid=secret-from-lab; HttpOnly; Path=/; SameSite=Lax",
        )
        .header(
            header::SET_COOKIE,
            "ui=visible-from-lab; Path=/; SameSite=Lax",
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{\"ok\":true}"))
        .expect("response")
}

async fn cookie_clear() -> Response {
    Response::builder()
        .header(header::SET_COOKIE, "sid=; HttpOnly; Path=/; Max-Age=0")
        .header(header::SET_COOKIE, "ui=; Path=/; Max-Age=0")
        .body(Body::from("{\"ok\":true}"))
        .expect("response")
}

async fn echo_cookie(headers: HeaderMap) -> Response {
    let c = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    axum::Json(serde_json::json!({ "cookie": c })).into_response()
}

async fn echo_headers(headers: HeaderMap) -> Response {
    let mut m = serde_json::Map::new();
    for (k, v) in &headers {
        m.insert(k.to_string(), v.to_str().unwrap_or("").into());
    }
    axum::Json(m).into_response()
}

async fn sse() -> Response {
    let stream = futures_util::stream::unfold(0u32, |i| async move {
        if i >= 5 {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        Some((
            Ok::<_, std::io::Error>(format!("data: tick {i}\n\n")),
            i + 1,
        ))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .expect("response")
}

async fn gzip_text(headers: HeaderMap) -> Response {
    let text = "fileOS spike text. ".repeat(50_000);
    let wants = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));
    if !wants {
        return ([(header::CONTENT_TYPE, "text/plain")], text).into_response();
    }
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = enc.write_all(text.as_bytes());
    let body = enc.finish().unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "text/plain"),
            (header::CONTENT_ENCODING, "gzip"),
        ],
        body,
    )
        .into_response()
}

async fn form(body: String) -> Response {
    let page = format!(
        "<!doctype html><html><head><title>Form result</title></head><body><pre id=\"r\">{}</pre></body></html>",
        body.replace('<', "&lt;")
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}
