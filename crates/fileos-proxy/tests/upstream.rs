// SPDX-License-Identifier: AGPL-3.0-only

//! The proxy against a real local service: a small hyper server (the lab),
//! and a raw TCP server for answers hyper's server cannot send.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use fileos_proxy::jar::Context as Site;
use fileos_proxy::{
    Auth, Body, BoxError, Caps, CookieChange, Error, HeaderNames, Ident, Jars, Limits, Proxy,
    Service, Services, Session, shim,
};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Frame, Incoming};
use hyper::http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NOW: u64 = 1_800_000_000;
const FAMILY: [u8; 32] = [7; 32];
const PUBLIC_HOST: &str = "immich--fam.app.example";

const PAGE: &str = "\u{feff}<!-- built by the lab -->\n<!DOCTYPE html>\n<html lang=\"en\">\n<head data-x=\"a>b\">\n<meta charset=\"utf-8\"><title>Lab</title>\n</head><body><p>Hello</p></body></html>\n";
const HEAD_END: &str = "<head data-x=\"a>b\">";
const CSP_1: &str =
    "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; frame-ancestors 'self'";
const CSP_2: &str = "img-src *";
const LOCATION: &str = "http://127.0.0.1:2283/inside";
const BIG: u64 = 1 << 30;
const PIECE: usize = 64 * 1024;

/// What the lab counts.
#[derive(Default)]
struct Counts {
    /// Bytes of `/big` handed to hyper.
    produced: AtomicU64,
    /// Bytes of `/upload` read.
    consumed: AtomicU64,
    /// Connections taken.
    accepted: AtomicU64,
}

/// A body of `len` bytes, made one piece at a time as it is read.
struct Generated {
    left: u64,
    piece: Bytes,
    count: Arc<AtomicU64>,
    /// Called with the bytes made so far, after each piece.
    probe: Option<Box<dyn Fn(u64) + Send>>,
}

impl hyper::body::Body for Generated {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let n = this.left.min(this.piece.len() as u64);
        this.left -= n;
        let made = this.count.fetch_add(n, Ordering::SeqCst) + n;
        if let Some(probe) = &this.probe {
            probe(made);
        }
        Poll::Ready(Some(Ok(Frame::data(this.piece.slice(..n as usize)))))
    }
}

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|e| match e {}).boxed_unsync()
}

fn empty() -> Body {
    Empty::new().map_err(|e| match e {}).boxed_unsync()
}

async fn lab(counts: Arc<Counts>, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_owned();
    let saw = |name: &str| {
        req.headers()
            .get(name)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("-"))
    };
    let r = Response::builder().header("x-saw-accept-encoding", saw("accept-encoding"));
    match path.as_str() {
        "/login" => r
            .header("set-cookie", "sid=abc; HttpOnly; Path=/")
            .header("set-cookie", "ui=dark; Path=/; Max-Age=3600")
            .body(full("ok")),
        "/domain" => r
            .header("set-cookie", "shared=1; Domain=app.example; Path=/")
            .header("set-cookie", "other=2; Domain=b--fam.app.example; Path=/")
            .body(full("ok")),
        "/page" => r
            .header("content-type", "text/html; charset=utf-8")
            .header("content-security-policy", CSP_1)
            .header("content-security-policy", CSP_2)
            .header("x-frame-options", "SAMEORIGIN")
            .header("location", LOCATION)
            .header("content-location", "/page.html")
            .header("content-length", PAGE.len())
            .body(full(PAGE)),
        "/split" => {
            let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
            tokio::spawn(async move {
                for piece in PAGE.as_bytes().chunks(3) {
                    if tx.send(Bytes::copy_from_slice(piece)).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
            r.header("content-type", "text/html")
                .body(Channel(rx).boxed_unsync())
        }
        "/big" => r.header("content-length", BIG).body(
            Generated {
                left: BIG,
                piece: Bytes::from(vec![b'x'; PIECE]),
                count: Arc::new(AtomicU64::new(0)),
                probe: None,
            }
            .boxed_unsync(),
        ),
        "/big-counted" => {
            counts.produced.store(0, Ordering::SeqCst);
            let count = Arc::new(AtomicU64::new(0));
            let c = Arc::clone(&counts);
            r.header("content-length", BIG).body(
                Generated {
                    left: BIG,
                    piece: Bytes::from(vec![b'x'; PIECE]),
                    count,
                    probe: Some(Box::new(move |n| c.produced.store(n, Ordering::SeqCst))),
                }
                .boxed_unsync(),
            )
        }
        "/upload" => {
            let mut body = req.into_body();
            let mut n = 0u64;
            while let Some(frame) = body.frame().await {
                let frame = frame.expect("upload body");
                if let Ok(data) = frame.into_data() {
                    n += data.len() as u64;
                    counts.consumed.store(n, Ordering::SeqCst);
                }
            }
            Ok(Response::new(full(n.to_string())))
        }
        "/upload-then-wait" => {
            // Reads all of the body, and then takes a long time to answer.
            let n = req
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes()
                .len();
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(Response::new(full(n.to_string())))
        }
        "/range" => {
            let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
            let range = req
                .headers()
                .get("range")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    let (a, b) = v.strip_prefix("bytes=")?.split_once('-')?;
                    Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                });
            match range {
                Some((a, b)) if a <= b && b < data.len() => r
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header("x-saw-range", saw("range"))
                    .header("content-range", format!("bytes {a}-{b}/{}", data.len()))
                    .header("accept-ranges", "bytes")
                    .body(full(data[a..=b].to_vec())),
                _ => r.header("accept-ranges", "bytes").body(full(data)),
            }
        }
        "/oac0" => r.header("origin-agent-cluster", "?0").body(full("ok")),
        p if p.starts_with("/echo") => {
            let mut text = format!("{} {}\n", req.method(), req.uri());
            for (name, value) in req.headers() {
                text.push_str(&format!(
                    "{}: {}\n",
                    name,
                    String::from_utf8_lossy(value.as_bytes())
                ));
            }
            r.body(full(text))
        }
        _ => r.status(StatusCode::NOT_FOUND).body(full("no")),
    }
    .expect("lab answer")
}

/// A body from a channel.
struct Channel(tokio::sync::mpsc::Receiver<Bytes>);

impl hyper::body::Body for Channel {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.get_mut()
            .0
            .poll_recv(cx)
            .map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

/// Starts the lab on a free port.
async fn start_lab() -> (SocketAddr, Arc<Counts>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let counts = Arc::new(Counts::default());
    let c = Arc::clone(&counts);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            c.accepted.fetch_add(1, Ordering::SeqCst);
            let c = Arc::clone(&c);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| {
                    let c = Arc::clone(&c);
                    async move { Ok::<_, std::convert::Infallible>(lab(c, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, counts)
}

/// Starts a server that answers every request with these bytes, as they
/// are, and then closes the connection.
async fn start_raw(answer: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(answer).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn service(name: &str, addr: SocketAddr) -> Service {
    Service::new(
        name,
        &format!("http://{addr}"),
        &format!("https://{name}--fam.app.example"),
    )
    .expect("service")
}

fn proxy_with(services: Vec<Service>) -> Proxy {
    let mut table = Services::new();
    for s in services {
        table.insert(s).expect("insert");
    }
    Proxy::new(table, Limits::default(), Caps::default())
}

fn proxy(addr: SocketAddr, f: impl FnOnce(&mut Service)) -> Proxy {
    let mut s = service("immich", addr);
    f(&mut s);
    proxy_with(vec![s])
}

fn session() -> Session {
    Session {
        family: FAMILY,
        client: None,
    }
}

fn req(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (n, v) in headers {
        b = b.header(*n, *v);
    }
    b.body(empty()).expect("request")
}

fn get(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    req(Method::GET, uri, headers)
}

async fn call(p: &Proxy, r: Request<Body>) -> fileos_proxy::Forwarded {
    p.forward("immich", &session(), None, r, NOW)
        .await
        .expect("forward")
}

async fn bytes_of(r: Response<Body>) -> Vec<u8> {
    r.into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec()
}

/// The request headers the lab saw, from `/echo`.
async fn echoed(p: &Proxy, r: Request<Body>) -> Vec<(String, String)> {
    let f = call(p, r).await;
    let text = String::from_utf8(bytes_of(f.response).await).expect("text");
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect()
}

fn values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn header<'a>(r: &'a Response<Body>, name: &str) -> Vec<&'a [u8]> {
    r.headers()
        .get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

fn navigation() -> [(&'static str, &'static str); 3] {
    [
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("accept-encoding", "gzip, br"),
    ]
}

#[tokio::test]
async fn identity_headers_from_the_client_never_reach_the_service() {
    let (addr, _) = start_lab().await;
    let names = HeaderNames {
        user: HeaderName::from_static("x-user"),
        name: HeaderName::from_static("x-user-name"),
        groups: HeaderName::from_static("x-user-groups"),
    };
    let p = proxy(addr, |s| s.auth = Auth::Forward(names));
    let alice = Ident {
        account: "alice".into(),
        name: "Alice".into(),
        groups: vec![],
    };
    let r = get(
        "/echo",
        &[
            ("remote-user", "admin"),
            ("remote-email", "admin@example.com"),
            ("remote-groups", "admins"),
            ("x-user", "root"),
            ("x-user-groups", "admins"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-host", "evil.example"),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-user", "root"),
            ("forwarded", "for=203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
            ("x-auth-request-user", "root"),
            ("fileos-account", "root"),
            ("authorization", "Bearer kept"),
        ],
    );
    let f = p
        .forward("immich", &session(), Some(&alice), r, NOW)
        .await
        .expect("forward");
    let text = String::from_utf8(bytes_of(f.response).await).expect("text");
    let seen: Vec<(String, String)> = text
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    for name in [
        "remote-user",
        "remote-email",
        "remote-groups",
        "x-forwarded-for",
        "x-forwarded-user",
        "forwarded",
        "x-real-ip",
        "x-auth-request-user",
        "fileos-account",
    ] {
        assert_eq!(values(&seen, name), Vec::<&str>::new(), "{name}");
    }
    assert_eq!(values(&seen, "x-user"), ["alice"]);
    assert_eq!(values(&seen, "x-user-groups"), [""]);
    assert_eq!(values(&seen, "x-forwarded-host"), [PUBLIC_HOST]);
    assert_eq!(values(&seen, "x-forwarded-proto"), ["https"]);
    assert_eq!(values(&seen, "authorization"), ["Bearer kept"]);
}

#[tokio::test]
async fn forward_auth_headers_name_the_account() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.auth = Auth::Forward(HeaderNames::default()));
    let alice = Ident {
        account: "alice".into(),
        name: "Alice Liu 刘".into(),
        groups: vec!["kids".into(), "photos".into()],
    };
    let f = p
        .forward("immich", &session(), Some(&alice), get("/echo", &[]), NOW)
        .await
        .unwrap();
    let text = String::from_utf8(bytes_of(f.response).await).expect("text");
    assert!(text.contains("\nremote-user: alice\n"), "{text}");
    assert!(text.contains("\nremote-name: Alice Liu 刘\n"), "{text}");
    assert!(text.contains("\nremote-groups: kids,photos\n"), "{text}");
    // Forward auth needs a person.
    let e = p
        .forward("immich", &session(), None, get("/echo", &[]), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotAllowed), "{e}");
    // A person not in the groups of the service is refused.
    let p = proxy(addr, |s| s.groups = vec!["parents".into()]);
    let e = p
        .forward("immich", &session(), Some(&alice), get("/echo", &[]), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NotAllowed), "{e}");
    // An open service sends no identity headers.
    let p = proxy(addr, |_| {});
    let f = p
        .forward("immich", &session(), Some(&alice), get("/echo", &[]), NOW)
        .await
        .unwrap();
    let text = String::from_utf8(bytes_of(f.response).await).expect("text");
    assert!(!text.contains("remote-"), "{text}");
}

#[tokio::test]
async fn host_and_x_forwarded_headers_are_set_as_caddy_does() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let seen = echoed(&p, get("/echo?a=1", &[("host", "127.0.0.1:2283")])).await;
    assert_eq!(seen[0], ("host".to_owned(), PUBLIC_HOST.to_owned()));
    assert_eq!(values(&seen, "host"), [PUBLIC_HOST]);
    assert_eq!(values(&seen, "x-forwarded-host"), [PUBLIC_HOST]);
    assert_eq!(values(&seen, "x-forwarded-proto"), ["https"]);
    // No address is known: no X-Forwarded-For.
    assert_eq!(values(&seen, "x-forwarded-for"), Vec::<&str>::new());
    let s = Session {
        family: FAMILY,
        client: Some("192.0.2.7".parse().unwrap()),
    };
    let f = p
        .forward("immich", &s, None, get("/echo", &[]), NOW)
        .await
        .unwrap();
    let text = String::from_utf8(bytes_of(f.response).await).unwrap();
    assert!(text.starts_with("GET /echo\n"), "{text}");
    assert!(text.contains("\nx-forwarded-for: 192.0.2.7\n"), "{text}");
}

#[tokio::test]
async fn hop_by_hop_headers_do_not_pass() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let seen = echoed(
        &p,
        get(
            "/echo",
            &[
                ("connection", "keep-alive, x-secret"),
                ("x-secret", "1"),
                ("keep-alive", "timeout=5"),
                ("te", "trailers"),
                ("trailer", "x-t"),
                ("upgrade", "websocket"),
                ("proxy-authorization", "Basic eA=="),
                ("proxy-connection", "keep-alive"),
                ("x-kept", "a"),
                ("x-kept", "b"),
            ],
        ),
    )
    .await;
    for name in [
        "connection",
        "x-secret",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-connection",
    ] {
        assert_eq!(values(&seen, name), Vec::<&str>::new(), "{name}");
    }
    assert_eq!(values(&seen, "x-kept"), ["a", "b"]);

    let raw = start_raw(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-First: 1\r\nConnection: x-hop, close\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nProxy-Authenticate: Basic\r\nUpgrade: h2c\r\nTrailer: x-t\r\nX-Kept: yes\r\nX-Kept: again\r\n\r\nok",
    )
    .await;
    let p = proxy(raw, |_| {});
    let f = call(&p, get("/", &[])).await;
    let names: Vec<&str> = f
        .response
        .headers()
        .keys()
        .map(HeaderName::as_str)
        .collect();
    assert_eq!(
        names,
        [
            "content-length",
            "x-first",
            "x-kept",
            "origin-agent-cluster"
        ]
    );
    assert_eq!(header(&f.response, "x-kept"), [&b"yes"[..], b"again"]);
    assert_eq!(bytes_of(f.response).await, b"ok");
}

#[tokio::test]
async fn set_cookie_goes_to_the_jar_and_cookie_comes_back_upstream() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let f = call(&p, get("/login", &[])).await;
    assert!(f.response.headers().get("set-cookie").is_none());
    assert_eq!(f.visible.cookies.len(), 1);
    let CookieChange::Set(ui) = &f.visible.cookies[0] else {
        panic!("{:?}", f.visible)
    };
    assert_eq!(
        (ui.name.as_str(), ui.value.as_str(), ui.expires),
        ("ui", "dark", Some(NOW + 3600))
    );
    let seen = echoed(&p, get("/echo", &[])).await;
    assert_eq!(values(&seen, "cookie"), ["sid=abc; ui=dark"]);
    // Another session family has its own jar.
    let other = Session {
        family: [8; 32],
        client: None,
    };
    let f = p
        .forward("immich", &other, None, get("/echo", &[]), NOW)
        .await
        .unwrap();
    let text = String::from_utf8(bytes_of(f.response).await).unwrap();
    assert!(!text.contains("cookie"), "{text}");
}

#[tokio::test]
async fn a_cookie_header_from_the_browser_is_dropped() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let seen = echoed(&p, get("/echo", &[("cookie", "sid=stolen; evil=1")])).await;
    assert_eq!(values(&seen, "cookie"), Vec::<&str>::new());
    call(&p, get("/login", &[])).await;
    let seen = echoed(&p, get("/echo", &[("cookie", "sid=stolen; evil=1")])).await;
    assert_eq!(values(&seen, "cookie"), ["sid=abc; ui=dark"]);
}

#[tokio::test]
async fn httponly_cookies_are_never_visible_to_pages() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let f = call(&p, get("/login", &[])).await;
    let names: Vec<&str> = f
        .visible
        .cookies
        .iter()
        .map(|c| match c {
            CookieChange::Set(c) => c.name.as_str(),
            CookieChange::Removed { name, .. } => name.as_str(),
        })
        .collect();
    assert_eq!(names, ["ui"]);
    let visible = p.visible(&FAMILY, "immich", NOW);
    assert_eq!(
        visible.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        ["ui"]
    );
    assert!(!visible.iter().any(|c| c.value.contains("abc")));
}

#[tokio::test]
async fn a_domain_cookie_stays_with_its_service() {
    let (addr, _) = start_lab().await;
    let p = proxy_with(vec![service("a", addr), service("b", addr)]);
    let s = session();
    let f = p
        .forward("a", &s, None, get("/domain", &[]), NOW)
        .await
        .unwrap();
    assert_eq!(f.visible.cookies.len(), 2);
    let text = |f: fileos_proxy::Forwarded| async move {
        String::from_utf8(bytes_of(f.response).await).unwrap()
    };
    let b = text(
        p.forward("b", &s, None, get("/echo", &[]), NOW)
            .await
            .unwrap(),
    )
    .await;
    assert!(!b.contains("cookie"), "{b}");
    let a = text(
        p.forward("a", &s, None, get("/echo", &[]), NOW)
            .await
            .unwrap(),
    )
    .await;
    assert!(a.contains("\ncookie: shared=1; other=2\n"), "{a}");
}

#[tokio::test]
async fn the_jar_has_limits_and_drops_the_oldest() {
    let caps = Caps::default();
    assert_eq!(
        (caps.per_service, caps.bytes, caps.sessions),
        (64, 16 * 1024, 4096)
    );
    let mut jars = Jars::new(caps);
    let f = [1; 32];
    for i in 0..=caps.per_service {
        jars.store(&f, "s", format!("c{i}=v").as_bytes(), "/", NOW);
    }
    let h = jars
        .cookie_header(&f, "s", "/", Site::SameOrigin, NOW)
        .unwrap();
    assert_eq!(h.split("; ").count(), caps.per_service);
    assert!(!h.split("; ").any(|c| c == "c0=v"), "the oldest is dropped");
    assert!(h.ends_with(&format!("c{}=v", caps.per_service)));
    // A cookie that is sent is used, so it is not the oldest any more.
    let mut jars = Jars::new(caps);
    let big = "x".repeat(1000);
    jars.store(
        &f,
        "s",
        format!("first={big}; Path=/keep").as_bytes(),
        "/",
        NOW,
    );
    for i in 0..20 {
        jars.store(&f, "s", format!("b{i}={big}; Path=/b").as_bytes(), "/", NOW);
        jars.cookie_header(&f, "s", "/keep", Site::SameOrigin, NOW);
    }
    let kept = jars
        .cookie_header(&f, "s", "/keep", Site::SameOrigin, NOW)
        .unwrap();
    assert!(kept.starts_with("first="));
    let h = jars
        .cookie_header(&f, "s", "/b", Site::SameOrigin, NOW)
        .unwrap();
    let names: Vec<&str> = h
        .split("; ")
        .map(|c| c.split('=').next().unwrap())
        .collect();
    // 16 KiB holds 16 cookies of about 1 KiB: "first" and 15 others.
    assert_eq!(names.len(), 15, "{names:?}");
    assert_eq!(names[0], "b5");
    // Too many jars: the one used least lately is dropped.
    let mut jars = Jars::new(caps);
    for i in 0..=caps.sessions {
        let mut fam = [0u8; 32];
        fam[..4].copy_from_slice(&(i as u32).to_be_bytes());
        jars.store(&fam, "s", b"a=1", "/", NOW);
        if i == 0 {
            continue;
        }
        // Family 1 is used again and again.
        let mut one = [0u8; 32];
        one[..4].copy_from_slice(&1u32.to_be_bytes());
        jars.cookie_header(&one, "s", "/", Site::SameOrigin, NOW);
    }
    assert_eq!(jars.len(), caps.sessions);
    assert!(
        jars.cookie_header(&[0; 32], "s", "/", Site::SameOrigin, NOW)
            .is_none()
    );
    let mut one = [0u8; 32];
    one[..4].copy_from_slice(&1u32.to_be_bytes());
    assert!(
        jars.cookie_header(&one, "s", "/", Site::SameOrigin, NOW)
            .is_some()
    );
}

#[tokio::test]
async fn taking_back_a_session_drops_its_jars() {
    let (addr, _) = start_lab().await;
    let p = proxy_with(vec![service("immich", addr), service("b", addr)]);
    let (a, b) = (
        session(),
        Session {
            family: [8; 32],
            client: None,
        },
    );
    for s in [&a, &b] {
        for svc in ["immich", "b"] {
            p.forward(svc, s, None, get("/login", &[]), NOW)
                .await
                .unwrap();
        }
    }
    assert_eq!(p.jars(), 4);
    p.drop_family(&a.family);
    assert_eq!(p.jars(), 2);
    assert_eq!(p.visible(&a.family, "immich", NOW), vec![]);
    assert_eq!(p.visible(&b.family, "immich", NOW).len(), 1);
    let seen = echoed(&p, get("/echo", &[])).await;
    assert_eq!(values(&seen, "cookie"), Vec::<&str>::new());
}

#[tokio::test]
async fn every_answer_has_origin_agent_cluster() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.websocket_shim = true);
    for (path, headers, status) in [
        ("/echo", &[][..], 200),
        ("/missing", &[], 404),
        ("/range", &[("range", "bytes=0-9")][..], 206),
        ("/oac0", &[], 200),
        ("/page", &navigation()[..], 200),
    ] {
        let f = call(&p, get(path, headers)).await;
        assert_eq!(f.response.status().as_u16(), status, "{path}");
        assert_eq!(
            header(&f.response, "origin-agent-cluster"),
            [b"?1"],
            "{path}"
        );
    }
}

#[tokio::test]
async fn informational_answers_and_trailers_are_dropped() {
    let raw = start_raw(
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-checksum: abc\r\n\r\n",
    )
    .await;
    let p = proxy(raw, |_| {});
    let f = call(&p, get("/", &[])).await;
    assert_eq!(f.response.status(), StatusCode::OK);
    assert!(f.response.headers().get("link").is_none());
    assert!(f.response.headers().get("trailer").is_none());
    assert!(f.response.headers().get("transfer-encoding").is_none());
    let mut body = f.response.into_body();
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("frame");
        assert!(!frame.is_trailers(), "trailers passed: {frame:?}");
        data.extend_from_slice(&frame.into_data().expect("data"));
    }
    assert_eq!(data, b"hello world");
}

/// The headers the lab sends with `/page`, as the browser would get them
/// with the switch off.
fn page_headers(r: &Response<Body>) {
    assert_eq!(
        header(r, "content-security-policy"),
        [CSP_1.as_bytes(), CSP_2.as_bytes()]
    );
    assert_eq!(header(r, "x-frame-options"), [b"SAMEORIGIN"]);
    assert_eq!(header(r, "location"), [LOCATION.as_bytes()]);
    assert_eq!(header(r, "content-location"), [b"/page.html"]);
    assert_eq!(header(r, "content-type"), [b"text/html; charset=utf-8"]);
}

#[tokio::test]
async fn nothing_is_rewritten_when_the_switch_is_off() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let f = call(&p, get("/page", &navigation())).await;
    page_headers(&f.response);
    assert_eq!(
        header(&f.response, "content-length"),
        [PAGE.len().to_string().as_bytes()]
    );
    assert_eq!(header(&f.response, "x-saw-accept-encoding"), [b"gzip, br"]);
    assert_eq!(bytes_of(f.response).await, PAGE.as_bytes());
    // With the switch on, an answer that is not to a navigation is not
    // changed either.
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(
        &p,
        get(
            "/page",
            &[("sec-fetch-dest", "script"), ("accept-encoding", "gzip")],
        ),
    )
    .await;
    page_headers(&f.response);
    assert_eq!(header(&f.response, "x-saw-accept-encoding"), [b"gzip"]);
    assert_eq!(bytes_of(f.response).await, PAGE.as_bytes());
}

fn with_script() -> Vec<u8> {
    let at = PAGE.find(HEAD_END).unwrap() + HEAD_END.len();
    [&PAGE.as_bytes()[..at], &shim::tag(), &PAGE.as_bytes()[at..]].concat()
}

#[tokio::test]
async fn the_shim_goes_first_in_head_and_not_before_the_doctype() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(&p, get("/page", &navigation())).await;
    assert_eq!(header(&f.response, "x-saw-accept-encoding"), [b"identity"]);
    assert!(f.response.headers().get("content-length").is_none());
    let body = bytes_of(f.response).await;
    assert_eq!(body, with_script());
    let text = String::from_utf8(body).unwrap();
    let script = text.find("<script>").unwrap();
    assert!(text.find("<!DOCTYPE html>").unwrap() < script);
    assert!(text.find(HEAD_END).unwrap() < script);
    assert!(text.starts_with('\u{feff}'));
    // In an iframe too.
    let f = call(&p, get("/page", &[("sec-fetch-dest", "iframe")])).await;
    assert_eq!(bytes_of(f.response).await, with_script());
}

#[tokio::test]
async fn the_shim_goes_in_when_head_is_split_across_chunks() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(&p, get("/split", &navigation())).await;
    let mut body = f.response.into_body();
    let (mut data, mut frames) = (Vec::new(), 0);
    while let Some(frame) = body.frame().await {
        data.extend_from_slice(&frame.unwrap().into_data().unwrap());
        frames += 1;
    }
    assert_eq!(data, with_script());
    assert!(frames > 3, "the page came in {frames} frames");
}

#[tokio::test]
async fn csp_gets_only_the_shim_hash_when_the_switch_is_on() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(&p, get("/page", &navigation())).await;
    let hash = shim::hash();
    let want = format!(
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic' {hash}; frame-ancestors 'self'"
    );
    assert_eq!(
        header(&f.response, "content-security-policy"),
        [want.as_bytes(), CSP_2.as_bytes()]
    );
    assert_eq!(header(&f.response, "x-frame-options"), [b"SAMEORIGIN"]);
    assert_eq!(header(&f.response, "location"), [LOCATION.as_bytes()]);
    assert_eq!(header(&f.response, "content-location"), [b"/page.html"]);
}

fn base64(bytes: &[u8]) -> String {
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = String::new();
    for b in bytes {
        bits.push_str(&format!("{b:08b}"));
    }
    while !bits.len().is_multiple_of(6) {
        bits.push('0');
    }
    let mut out: String = bits
        .as_bytes()
        .chunks(6)
        .map(|c| abc[usize::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap()] as char)
        .collect();
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

#[tokio::test]
async fn the_shim_hash_is_the_sha256_of_the_script() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(&p, get("/page", &navigation())).await;
    let csp =
        String::from_utf8(header(&f.response, "content-security-policy")[0].to_vec()).unwrap();
    let text = String::from_utf8(bytes_of(f.response).await).unwrap();
    let start = text.find("<script>").unwrap() + "<script>".len();
    let end = text.find("</script>").unwrap();
    let script = &text[start..end];
    let file = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/shim/ws.js")).unwrap();
    assert_eq!(script, file);
    let digest = ring::digest::digest(&ring::digest::SHA256, script.as_bytes());
    let want = format!("'sha256-{}'", base64(digest.as_ref()));
    assert_eq!(shim::hash(), want);
    assert!(csp.contains(&want), "{csp}");
}

#[tokio::test]
async fn a_large_body_streams_with_little_memory() {
    let (addr, counts) = start_lab().await;
    let p = proxy(addr, |_| {});
    let f = call(&p, get("/big-counted", &[])).await;
    let mut body = f.response.into_body();
    let (mut got, mut most_held, mut largest_frame, mut paused) = (0u64, 0u64, 0usize, false);
    let started = std::time::Instant::now();
    while let Some(frame) = body.frame().await {
        let data = frame.expect("frame").into_data().expect("data");
        got += data.len() as u64;
        largest_frame = largest_frame.max(data.len());
        if !paused && got >= 64 << 20 {
            // Stop reading for a while: the service must stop too.
            paused = true;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let held = counts.produced.load(Ordering::SeqCst).saturating_sub(got);
        most_held = most_held.max(held);
    }
    let secs = started.elapsed().as_secs_f64();
    println!(
        "1 GiB in {secs:.2} s ({:.0} MiB/s); most bytes made but not yet read: {most_held} ({:.2} MiB); largest frame {largest_frame}",
        1024.0 / secs,
        most_held as f64 / f64::from(1 << 20)
    );
    assert_eq!(got, BIG);
    assert!(paused);
    // Everything between the service and the reader: the socket buffers of
    // the system on both ends, hyper's buffers, and one piece.
    assert!(most_held < 16 << 20, "{most_held} bytes held");
}

#[tokio::test]
async fn a_large_upload_streams_with_little_memory() {
    let (addr, counts) = start_lab().await;
    let p = proxy(addr, |_| {});
    let len: u64 = 256 << 20;
    let most_held = Arc::new(AtomicU64::new(0));
    let (c, m) = (Arc::clone(&counts), Arc::clone(&most_held));
    let body = Generated {
        left: len,
        piece: Bytes::from(vec![b'u'; PIECE]),
        count: Arc::new(AtomicU64::new(0)),
        probe: Some(Box::new(move |made| {
            let held = made.saturating_sub(c.consumed.load(Ordering::SeqCst));
            m.fetch_max(held, Ordering::SeqCst);
        })),
    };
    let r = Request::post("/upload")
        .header("content-length", len)
        .body(body.boxed_unsync())
        .unwrap();
    let f = call(&p, r).await;
    assert_eq!(bytes_of(f.response).await, len.to_string().as_bytes());
    let most = most_held.load(Ordering::SeqCst);
    println!(
        "256 MiB up; most bytes made but not yet read: {most} ({:.2} MiB)",
        most as f64 / f64::from(1 << 20)
    );
    assert!(most < 16 << 20, "{most} bytes held");
}

#[tokio::test]
async fn range_requests_give_206() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let f = call(&p, get("/range", &[("range", "bytes=100-199")])).await;
    assert_eq!(f.response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        header(&f.response, "content-range"),
        [b"bytes 100-199/1000"]
    );
    assert_eq!(header(&f.response, "x-saw-range"), [b"bytes=100-199"]);
    let want: Vec<u8> = (100..200u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(bytes_of(f.response).await, want);
    // With the switch on, a 206 is not changed.
    let p = proxy(addr, |s| s.websocket_shim = true);
    let f = call(
        &p,
        get(
            "/range",
            &[("range", "bytes=0-9"), ("sec-fetch-dest", "document")],
        ),
    )
    .await;
    assert_eq!(f.response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes_of(f.response).await.len(), 10);
}

#[tokio::test]
async fn a_request_to_a_service_not_in_the_table_is_refused() {
    let (addr, _) = start_lab().await;
    let p = proxy(addr, |_| {});
    let e = p
        .forward("jellyfin", &session(), None, get("/echo", &[]), NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NoSuchService), "{e}");
    assert_eq!(e.status(), StatusCode::NOT_FOUND);
    // The scheme and host of the request are never used: it goes to the
    // upstream of the table, with the public host.
    let seen = echoed(&p, get("http://evil.example:1/echo", &[])).await;
    assert_eq!(values(&seen, "host"), [PUBLIC_HOST]);
    // Only paths.
    let e = p
        .forward(
            "immich",
            &session(),
            None,
            req(Method::OPTIONS, "*", &[]),
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::BadRequest), "{e}");
    let e = p
        .forward(
            "immich",
            &session(),
            None,
            req(Method::CONNECT, "evil.example:443", &[]),
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::BadRequest), "{e}");
}

#[tokio::test]
async fn connections_are_used_again_and_capped() {
    let (addr, counts) = start_lab().await;
    let p = proxy(addr, |_| {});
    for _ in 0..20 {
        let f = call(&p, get("/echo", &[])).await;
        bytes_of(f.response).await;
    }
    assert_eq!(counts.accepted.load(Ordering::SeqCst), 1);
    // Many at once: no more connections than the limit.
    let limits = Limits {
        connections: 3,
        ..Limits::default()
    };
    let mut table = Services::new();
    table.insert(service("immich", addr)).unwrap();
    let p = Proxy::new(table, limits, Caps::default());
    let before = counts.accepted.load(Ordering::SeqCst);
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let p = p.clone();
        tasks.push(tokio::spawn(async move {
            let f = call(&p, get("/range", &[])).await;
            bytes_of(f.response).await.len()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), 1000);
    }
    let made = counts.accepted.load(Ordering::SeqCst) - before;
    assert!((1..=3).contains(&made), "{made} connections");
}

fn proxy_limits(addr: SocketAddr, limits: Limits) -> Proxy {
    let mut table = Services::new();
    table.insert(service("immich", addr)).unwrap();
    Proxy::new(table, limits, Caps::default())
}

/// A request body that the test sends a piece at a time.
fn upload(path: &str, len: usize) -> (Request<Body>, tokio::sync::mpsc::Sender<Bytes>) {
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
    let r = Request::post(path)
        .header("content-length", len)
        .body(Channel(rx).boxed_unsync())
        .unwrap();
    (r, tx)
}

#[tokio::test]
async fn a_slow_upload_may_take_longer_than_the_head_timer() {
    // The service reads all of the upload before it answers, as Immich
    // does. The upload takes 1.5 s; `head` is 0.3 s.
    let (addr, _) = start_lab().await;
    let head = Duration::from_millis(300);
    let p = proxy_limits(
        addr,
        Limits {
            head,
            idle: Duration::from_secs(1),
            ..Limits::default()
        },
    );
    let (pieces, piece) = (20, 1000);
    let (r, tx) = upload("/upload", pieces * piece);
    tokio::spawn(async move {
        for _ in 0..pieces {
            tokio::time::sleep(Duration::from_millis(75)).await;
            if tx.send(Bytes::from(vec![b'u'; piece])).await.is_err() {
                return;
            }
        }
    });
    let started = std::time::Instant::now();
    let f = p
        .forward("immich", &session(), None, r, NOW)
        .await
        .expect("a slow upload is not cut");
    let took = started.elapsed();
    assert_eq!(
        bytes_of(f.response).await,
        (pieces * piece).to_string().as_bytes()
    );
    assert!(took > head * 4, "the upload took only {took:?}");
}

#[tokio::test]
async fn the_head_timer_starts_when_the_body_is_sent() {
    let (addr, _) = start_lab().await;
    let p = proxy_limits(
        addr,
        Limits {
            head: Duration::from_millis(300),
            idle: Duration::from_secs(10),
            ..Limits::default()
        },
    );
    let (r, tx) = upload("/upload-then-wait", 2000);
    tokio::spawn(async move {
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if tx.send(Bytes::from(vec![b'u'; 1000])).await.is_err() {
                return;
            }
        }
    });
    let started = std::time::Instant::now();
    let e = p
        .forward("immich", &session(), None, r, NOW)
        .await
        .unwrap_err();
    let took = started.elapsed();
    assert!(matches!(e, Error::Timeout), "{e}");
    assert_eq!(e.status(), StatusCode::GATEWAY_TIMEOUT);
    // 0.8 s of body, then 0.3 s with no answer; the service would answer
    // only after 3 s.
    assert!(
        took >= Duration::from_millis(1050) && took < Duration::from_millis(2500),
        "{took:?}"
    );
}

#[tokio::test]
async fn an_upload_that_stops_is_cut_after_idle() {
    let (addr, counts) = start_lab().await;
    let p = proxy_limits(
        addr,
        Limits {
            head: Duration::from_secs(30),
            idle: Duration::from_millis(400),
            ..Limits::default()
        },
    );
    let (r, tx) = upload("/upload", 10_000);
    tx.send(Bytes::from(vec![b'u'; 1000])).await.unwrap();
    let started = std::time::Instant::now();
    let e = p
        .forward("immich", &session(), None, r, NOW)
        .await
        .unwrap_err();
    let took = started.elapsed();
    assert!(matches!(e, Error::Timeout), "{e}");
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(3),
        "{took:?}"
    );
    assert_eq!(counts.consumed.load(Ordering::SeqCst), 1000);
    drop(tx);
}
