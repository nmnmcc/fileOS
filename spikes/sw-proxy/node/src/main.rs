// SPDX-License-Identifier: AGPL-3.0-only

//! Spike S3: the node end of the Service Worker web proxy.
//!
//! One program plays three parts, so the spike is easy to run:
//!
//! - The static host. For `fileos.localhost` it gives the pages of
//!   "fileos.app" (the shell and the line page). For `<svc>.fam.localhost` it
//!   gives only the fileOS frame, `/__fileos/sw.js` and `/__fileos/frame.js`,
//!   as the project's static host for the app domain would.
//! - The authority. It takes WebRTC offers, keeps one str0m connection for
//!   each browser line, and is a reverse proxy to the outside services, with
//!   one cookie jar for every browser session and service.
//! - The lab service: a small outside service on 127.0.0.1:9000 with exact
//!   tests (Range, big bodies, cookies, redirects, SSE).
//!
//! Nothing in a proxied page is changed. Headers are handled at the back:
//! `Host` and `X-Forwarded-*` are set, `Set-Cookie` is kept in the jar.

mod jar;
mod lab;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};

/// How many bytes of a response may be on the way before the Service Worker
/// gives more credit. The same window is used for uploads. The Service
/// Worker has the same number; SPIKE_WINDOW changes only the node's side,
/// for the line-only throughput test.
const WINDOW: usize = 1 << 20;

fn window() -> usize {
    static W: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *W.get_or_init(|| {
        std::env::var("SPIKE_WINDOW")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(WINDOW)
    })
}
/// The largest body piece in one data channel message.
const CHUNK: usize = 64 * 1024;

// Frame types on the data channel. Every frame is: type (1 byte), request id
// (4 bytes, big endian), payload.
const REQ_HEAD: u8 = 1;
const REQ_BODY: u8 = 2;
const REQ_END: u8 = 3;
const REQ_CANCEL: u8 = 4;
const RES_CREDIT: u8 = 5;
const RES_HEAD: u8 = 17;
const RES_BODY: u8 = 18;
const RES_END: u8 = 19;
const RES_ERROR: u8 = 20;
const REQ_CREDIT: u8 = 21;

fn frame(kind: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.push(kind);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

struct Service {
    upstream: String,
    /// The origins the browser may use for this service: plain http, and
    /// https through the HTTPS front (tls/Caddyfile).
    public_origins: Vec<String>,
}

struct Config {
    web_dir: PathBuf,
    node_ip: IpAddr,
    services: HashMap<String, Service>,
    gzip: bool,
}

#[derive(Serialize, Clone)]
struct LogEntry {
    at_ms: u128,
    peer: u64,
    service: String,
    method: String,
    url: String,
    range: Option<String>,
    status: u16,
    bytes_out: u64,
    bytes_in: u64,
    head_ms: f64,
    total_ms: f64,
    location: Option<String>,
    error: Option<String>,
}

#[derive(Serialize, Clone)]
struct PeerEntry {
    peer: u64,
    session: String,
    offer_at_ms: u128,
    connected_ms: Option<f64>,
    channel_open_ms: Option<f64>,
    closed_ms: Option<f64>,
}

struct AppState {
    cfg: Config,
    start: Instant,
    client: reqwest::Client,
    sessions: Mutex<HashMap<String, Arc<Mutex<HashMap<String, jar::Jar>>>>>,
    log: Mutex<VecDeque<Arc<Mutex<LogEntry>>>>,
    peers: Mutex<Vec<PeerEntry>>,
    refused_sw_scripts: Mutex<Vec<String>>,
    next_peer: Mutex<u64>,
}

type St = Arc<AppState>;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sw_proxy_node=info,str0m=warn".into()),
        )
        .init();

    let web_dir = std::env::var("SPIKE_WEB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../web")));
    let media = std::env::var("SPIKE_MEDIA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../.data/media/test-720p.mp4"
            ))
        });
    let node_ip = std::env::var("SPIKE_NODE_IP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(pick_ip);
    let gzip = std::env::var("SPIKE_GZIP")
        .map(|v| v != "0")
        .unwrap_or(true);
    let port: u16 = std::env::var("SPIKE_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let mut services = HashMap::new();
    for (name, upstream) in [
        ("lab", "http://127.0.0.1:9000"),
        ("immich", "http://127.0.0.1:2283"),
        ("jellyfin", "http://127.0.0.1:8096"),
        ("vaultwarden", "http://127.0.0.1:8222"),
        ("hass", "http://127.0.0.1:8123"),
    ] {
        services.insert(
            name.to_string(),
            Service {
                upstream: upstream.to_string(),
                public_origins: vec![
                    format!("http://{name}.fam.localhost:{port}"),
                    format!("https://{name}.fam.localhost:9443"),
                ],
            },
        );
    }

    tracing::info!(?node_ip, gzip, ?web_dir, "starting");

    let st: St = Arc::new(AppState {
        cfg: Config {
            web_dir,
            node_ip,
            services,
            gzip,
        },
        start: Instant::now(),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(32)
            .build()
            .expect("client"),
        sessions: Mutex::default(),
        log: Mutex::default(),
        peers: Mutex::default(),
        refused_sw_scripts: Mutex::default(),
        next_peer: Mutex::new(1),
    });

    tokio::spawn(lab::serve(media));

    let app = Router::new().fallback(front).with_state(st);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind");
    tracing::info!("open http://fileos.localhost:{port}/shell.html");
    axum::serve(listener, app).await.expect("serve");
}

/// A private IPv4 address that is not loopback: Firefox does not use
/// loopback candidates by default. 198.18.0.0/15 is skipped, because tunnel
/// programs use it.
fn pick_ip() -> IpAddr {
    let addrs = if_addrs::get_if_addrs().unwrap_or_default();
    for a in &addrs {
        if let IpAddr::V4(v) = a.ip()
            && v.is_private()
        {
            return a.ip();
        }
    }
    for a in &addrs {
        if let IpAddr::V4(v) = a.ip()
            && !v.is_loopback()
            && !(v.octets()[0] == 198 && (v.octets()[1] & 0xfe) == 18)
        {
            return a.ip();
        }
    }
    IpAddr::from([127, 0, 0, 1])
}

async fn front(State(st): State<St>, req: Request) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    if host == "fileos.localhost" {
        return fileos_host(st, req).await;
    }
    if let Some(svc) = host.strip_suffix(".fam.localhost") {
        return service_host(st, svc.to_string(), req).await;
    }
    (StatusCode::NOT_FOUND, "unknown host").into_response()
}

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

async fn static_file(st: &St, rel: &str, extra: &[(&str, &str)]) -> Response {
    if rel.contains("..") {
        return StatusCode::NOT_FOUND.into_response();
    }
    match tokio::fs::read(st.cfg.web_dir.join(rel)).await {
        Ok(bytes) => {
            let mut r = Response::new(Body::from(bytes));
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(content_type(rel)),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            for (k, v) in extra {
                h.insert(
                    HeaderName::from_bytes(k.as_bytes()).expect("name"),
                    HeaderValue::from_str(v).expect("value"),
                );
            }
            r
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
struct OfferQuery {
    session: String,
}

async fn fileos_host(st: St, req: Request) -> Response {
    let path = req.uri().path().to_string();
    match (req.method().clone(), path.as_str()) {
        (Method::POST, "/__node/offer") => {
            let Ok(Query(q)) = Query::<OfferQuery>::try_from_uri(req.uri()) else {
                return (StatusCode::BAD_REQUEST, "session").into_response();
            };
            let body = match axum::body::to_bytes(req.into_body(), 1 << 20).await {
                Ok(b) => b,
                Err(_) => return StatusCode::BAD_REQUEST.into_response(),
            };
            match offer(st, q.session, &body).await {
                Ok(answer) => {
                    ([(header::CONTENT_TYPE, "application/json")], answer).into_response()
                }
                Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
            }
        }
        (Method::GET, "/__node/log") => {
            let log: Vec<LogEntry> = st
                .log
                .lock()
                .expect("log")
                .iter()
                .map(|e| e.lock().expect("entry").clone())
                .collect();
            let peers = st.peers.lock().expect("peers").clone();
            let refused = st.refused_sw_scripts.lock().expect("refused").clone();
            axum::Json(serde_json::json!({ "requests": log, "peers": peers, "refused_sw_scripts": refused }))
                .into_response()
        }
        (Method::DELETE, "/__node/log") => {
            st.log.lock().expect("log").clear();
            st.peers.lock().expect("peers").clear();
            st.refused_sw_scripts.lock().expect("refused").clear();
            StatusCode::NO_CONTENT.into_response()
        }
        (Method::GET, p) => {
            let rel = if p == "/" {
                "shell.html"
            } else {
                p.trim_start_matches('/')
            };
            static_file(&st, &format!("fileos/{rel}"), &[]).await
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The static host of a service origin. It knows nothing of the service: it
/// gives the fileOS frame for every path, the fileOS Service Worker, and it
/// refuses every other Service Worker script, so a service cannot put its own
/// worker in the place of ours.
async fn service_host(st: St, svc: String, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let is_sw_script = req
        .headers()
        .get("service-worker")
        .is_some_and(|v| v.as_bytes() == b"script");
    if is_sw_script && path != "/__fileos/sw.js" {
        st.refused_sw_scripts
            .lock()
            .expect("refused")
            .push(format!("{svc}{path}"));
        return (
            StatusCode::NOT_FOUND,
            "fileOS: services cannot register Service Workers",
        )
            .into_response();
    }
    match path.as_str() {
        "/__fileos/sw.js" => {
            static_file(&st, "service/sw.js", &[("service-worker-allowed", "/")]).await
        }
        p if p.starts_with("/__fileos/") => {
            static_file(
                &st,
                &format!("service/{}", p.trim_start_matches("/__fileos/")),
                &[],
            )
            .await
        }
        _ => static_file(&st, "service/frame.html", &[("cache-control", "no-store")]).await,
    }
}

async fn offer(st: St, session: String, body: &[u8]) -> Result<String, String> {
    let offer: SdpOffer = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut rtc = RtcConfig::new()
        .set_sctp_max_buffered_amount(4 * WINDOW)
        .build(Instant::now());
    let socket = UdpSocket::bind(SocketAddr::new(st.cfg.node_ip, 0))
        .await
        .map_err(|e| e.to_string())?;
    let local = socket.local_addr().map_err(|e| e.to_string())?;
    let cand = Candidate::host(local, "udp").map_err(|e| e.to_string())?;
    rtc.add_local_candidate(cand);
    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| e.to_string())?;
    let peer = {
        let mut n = st.next_peer.lock().expect("peer");
        *n += 1;
        *n
    };
    st.peers.lock().expect("peers").push(PeerEntry {
        peer,
        session: session.clone(),
        offer_at_ms: st.start.elapsed().as_millis(),
        connected_ms: None,
        channel_open_ms: None,
        closed_ms: None,
    });
    let jars = st
        .sessions
        .lock()
        .expect("sessions")
        .entry(session)
        .or_default()
        .clone();
    tokio::spawn(async move {
        if let Err(e) = peer_loop(st.clone(), peer, rtc, socket, jars).await {
            tracing::warn!(peer, "peer ended: {e}");
        }
    });
    serde_json::to_string(&answer).map_err(|e| e.to_string())
}

struct ReqState {
    body_tx: Option<mpsc::UnboundedSender<Bytes>>,
    credit: Arc<Semaphore>,
    task: tokio::task::JoinHandle<()>,
}

type Jars = Arc<Mutex<HashMap<String, jar::Jar>>>;

async fn peer_loop(
    st: St,
    peer: u64,
    mut rtc: Rtc,
    socket: UdpSocket,
    jars: Jars,
) -> Result<(), String> {
    let t0 = Instant::now();
    let local = socket.local_addr().map_err(|e| e.to_string())?;
    let (ftx, mut frx) = mpsc::channel::<Vec<u8>>(256);
    let mut out: VecDeque<Vec<u8>> = VecDeque::new();
    let mut reqs: HashMap<u32, ReqState> = HashMap::new();
    let mut chan: Option<ChannelId> = None;
    let mut remote_ip: Option<IpAddr> = None;
    let mut buf = vec![0u8; 2048];
    let set_peer = |f: &dyn Fn(&mut PeerEntry)| {
        if let Some(p) = st
            .peers
            .lock()
            .expect("peers")
            .iter_mut()
            .find(|p| p.peer == peer)
        {
            f(p);
        }
    };

    let result = 'outer: loop {
        // Write what is waiting, as far as the SCTP buffer takes it. This
        // comes before poll_output, so the writes are sent at once.
        if let Some(id) = chan {
            while let Some(f) = out.front() {
                let Some(mut c) = rtc.channel(id) else { break };
                match c.write(true, f) {
                    Ok(true) => {
                        out.pop_front();
                    }
                    Ok(false) => break,
                    Err(e) => break 'outer Err(e.to_string()),
                }
            }
        }

        let timeout = loop {
            match rtc.poll_output() {
                Ok(Output::Timeout(t)) => break t,
                Ok(Output::Transmit(t)) => {
                    remote_ip.get_or_insert(t.destination.ip());
                    let _ = socket.send_to(&t.contents, t.destination).await;
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::Connected => {
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        set_peer(&|p| p.connected_ms = Some(ms));
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        break 'outer Ok(());
                    }
                    Event::ChannelOpen(id, _label) => {
                        chan = Some(id);
                        if let Some(mut c) = rtc.channel(id) {
                            c.set_buffered_amount_low_threshold(WINDOW);
                        }
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        set_peer(&|p| p.channel_open_ms = Some(ms));
                    }
                    Event::ChannelData(d) => {
                        on_frame(&st, peer, &jars, remote_ip, &ftx, &mut reqs, &d.data);
                    }
                    Event::ChannelClose(_) => break 'outer Ok(()),
                    _ => {}
                },
                Err(e) => break 'outer Err(e.to_string()),
            }
        };

        let wait = timeout.saturating_duration_since(Instant::now());
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                let (n, source) = r.map_err(|e| e.to_string())?;
                let Ok(contents) = buf[..n].try_into() else { continue };
                let input = Input::Receive(
                    Instant::now(),
                    Receive { proto: Protocol::Udp, source, destination: local, contents },
                );
                if let Err(e) = rtc.handle_input(input) {
                    break 'outer Err(e.to_string());
                }
            }
            _ = tokio::time::sleep(wait) => {
                if let Err(e) = rtc.handle_input(Input::Timeout(Instant::now())) {
                    break 'outer Err(e.to_string());
                }
            }
            Some(f) = frx.recv(), if out.len() < 64 => {
                if matches!(f[0], RES_END | RES_ERROR) {
                    let id = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);
                    reqs.remove(&id);
                }
                out.push_back(f);
                // Take more at once, so one wake-up writes many frames.
                while out.len() < 64 {
                    match frx.try_recv() {
                        Ok(f) => {
                            if matches!(f[0], RES_END | RES_ERROR) {
                                let id = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);
                                reqs.remove(&id);
                            }
                            out.push_back(f);
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    };
    for (_, r) in reqs.drain() {
        r.task.abort();
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    set_peer(&|p| p.closed_ms = Some(ms));
    tracing::info!(peer, "line closed");
    result
}

#[derive(Deserialize)]
struct ReqHead {
    service: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    /// Cookies the browser has for this URL that page scripts can read
    /// (from the Cookie Store API in the Service Worker). `None` when the
    /// browser has no Cookie Store API in the Service Worker.
    cookies: Option<Vec<(String, String)>>,
    body_len: Option<u64>,
    /// The service origin the line bound the port to.
    origin: String,
}

#[derive(Serialize)]
struct ResHead {
    status: u16,
    status_text: String,
    headers: Vec<(String, String)>,
    set_cookies: Vec<jar::Mirror>,
}

fn on_frame(
    st: &St,
    peer: u64,
    jars: &Jars,
    remote_ip: Option<IpAddr>,
    ftx: &mpsc::Sender<Vec<u8>>,
    reqs: &mut HashMap<u32, ReqState>,
    data: &[u8],
) {
    if data.len() < 5 {
        return;
    }
    let kind = data[0];
    let id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let payload = &data[5..];
    match kind {
        REQ_HEAD => {
            let head: ReqHead = match serde_json::from_slice(payload) {
                Ok(h) => h,
                Err(e) => {
                    let _ = ftx.try_send(frame(RES_ERROR, id, e.to_string().as_bytes()));
                    return;
                }
            };
            let credit = Arc::new(Semaphore::new(window()));
            let (body_tx, body_rx) = if head.body_len.is_some() {
                let (t, r) = mpsc::unbounded_channel();
                (Some(t), Some(r))
            } else {
                (None, None)
            };
            let task = tokio::spawn(proxy(
                st.clone(),
                peer,
                jars.clone(),
                remote_ip,
                head,
                body_rx,
                credit.clone(),
                ftx.clone(),
                id,
            ));
            reqs.insert(
                id,
                ReqState {
                    body_tx,
                    credit,
                    task,
                },
            );
        }
        REQ_BODY => {
            if let Some(tx) = reqs.get(&id).and_then(|r| r.body_tx.as_ref()) {
                let _ = tx.send(Bytes::copy_from_slice(payload));
            }
        }
        REQ_END => {
            if let Some(r) = reqs.get_mut(&id) {
                r.body_tx = None;
            }
        }
        REQ_CANCEL => {
            if let Some(r) = reqs.remove(&id) {
                r.task.abort();
            }
        }
        RES_CREDIT if payload.len() == 4 => {
            let n = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if let Some(r) = reqs.get(&id) {
                r.credit.add_permits(n as usize);
            }
        }
        _ => {}
    }
}

const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "host",
    "cookie",
    "accept-encoding",
    "content-length",
];

#[allow(clippy::too_many_arguments)]
async fn proxy(
    st: St,
    peer: u64,
    jars: Jars,
    remote_ip: Option<IpAddr>,
    head: ReqHead,
    body_rx: Option<mpsc::UnboundedReceiver<Bytes>>,
    credit: Arc<Semaphore>,
    ftx: mpsc::Sender<Vec<u8>>,
    id: u32,
) {
    let t0 = Instant::now();
    let entry = LogEntry {
        at_ms: st.start.elapsed().as_millis(),
        peer,
        service: head.service.clone(),
        method: head.method.clone(),
        url: head.url.clone(),
        range: head
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.clone()),
        status: 0,
        bytes_out: 0,
        bytes_in: 0,
        head_ms: 0.0,
        total_ms: 0.0,
        location: None,
        error: None,
    };
    let shared = Arc::new(Mutex::new(entry));
    {
        let mut log = st.log.lock().expect("log");
        if log.len() > 20_000 {
            log.pop_front();
        }
        log.push_back(shared.clone());
    }
    let r = proxy_inner(
        &st, &jars, remote_ip, head, body_rx, &credit, &ftx, id, &shared, t0,
    )
    .await;
    if let Err(e) = r {
        shared.lock().expect("entry").error = Some(e.clone());
        let _ = ftx.send(frame(RES_ERROR, id, e.as_bytes())).await;
    }
    shared.lock().expect("entry").total_ms = t0.elapsed().as_secs_f64() * 1000.0;
}

#[allow(clippy::too_many_arguments)]
async fn proxy_inner(
    st: &St,
    jars: &Jars,
    remote_ip: Option<IpAddr>,
    head: ReqHead,
    body_rx: Option<mpsc::UnboundedReceiver<Bytes>>,
    credit: &Semaphore,
    ftx: &mpsc::Sender<Vec<u8>>,
    id: u32,
    entry: &Mutex<LogEntry>,
    t0: Instant,
) -> Result<(), String> {
    let svc = st
        .cfg
        .services
        .get(&head.service)
        .ok_or_else(|| format!("unknown service {}", head.service))?;
    if !head.url.starts_with('/') {
        return Err("bad url".into());
    }
    let public_origin = svc
        .public_origins
        .iter()
        .find(|o| **o == head.origin)
        .ok_or_else(|| format!("origin {} is not one of {}", head.origin, head.service))?
        .clone();
    let (scheme, public_host) = public_origin
        .split_once("://")
        .unwrap_or(("http", &public_origin));
    let (scheme, public_host) = (scheme.to_string(), public_host.to_string());
    let path = head.url.split('?').next().unwrap_or("/").to_string();

    let mut hm = HeaderMap::new();
    for (k, v) in &head.headers {
        let lk = k.to_ascii_lowercase();
        if HOP.contains(&lk.as_str()) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(lk.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            hm.append(n, v);
        }
    }
    hm.insert(
        header::HOST,
        HeaderValue::from_str(&public_host).map_err(|e| e.to_string())?,
    );
    hm.insert(
        "x-forwarded-host",
        HeaderValue::from_str(&public_host).map_err(|e| e.to_string())?,
    );
    hm.insert(
        "x-forwarded-proto",
        HeaderValue::from_str(&scheme).map_err(|e| e.to_string())?,
    );
    if let Some(ip) = remote_ip {
        hm.insert(
            "x-forwarded-for",
            HeaderValue::from_str(&ip.to_string()).map_err(|e| e.to_string())?,
        );
    }
    // A Service Worker cannot see `Origin`, but the browser sends it for
    // these requests. The request came from the service's own origin.
    if head.method != "GET" && head.method != "HEAD" && !hm.contains_key(header::ORIGIN) {
        hm.insert(
            header::ORIGIN,
            HeaderValue::from_str(&public_origin).map_err(|e| e.to_string())?,
        );
    }
    hm.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(if st.cfg.gzip { "gzip" } else { "identity" }),
    );
    let cookie = jars
        .lock()
        .expect("jars")
        .entry(head.service.clone())
        .or_default()
        .request_header(&path, head.cookies.as_deref());
    if !cookie.is_empty() {
        hm.insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie).map_err(|e| e.to_string())?,
        );
    }

    let method = Method::from_bytes(head.method.as_bytes()).map_err(|e| e.to_string())?;
    let mut rb = st
        .client
        .request(method, format!("{}{}", svc.upstream, head.url))
        .headers(hm);
    if let (Some(rx), Some(len)) = (body_rx, head.body_len) {
        let ftx2 = ftx.clone();
        let stream = futures_util::stream::unfold(rx, move |mut rx| {
            let ftx2 = ftx2.clone();
            async move {
                let b = rx.recv().await?;
                // The body piece is taken: give the browser credit for more.
                let n = (b.len() as u32).to_be_bytes();
                let _ = ftx2.send(frame(REQ_CREDIT, id, &n)).await;
                Some((Ok::<_, std::io::Error>(b), rx))
            }
        });
        entry.lock().expect("entry").bytes_in = len;
        rb = rb
            .header(header::CONTENT_LENGTH, len)
            .body(reqwest::Body::wrap_stream(stream));
    }

    let mut resp = rb.send().await.map_err(|e| format!("upstream: {e}"))?;
    entry.lock().expect("entry").head_ms = t0.elapsed().as_secs_f64() * 1000.0;
    entry.lock().expect("entry").status = resp.status().as_u16();

    let mut mirror = Vec::new();
    {
        let mut jars = jars.lock().expect("jars");
        let jar = jars.entry(head.service.clone()).or_default();
        for v in resp.headers().get_all(header::SET_COOKIE) {
            if let Ok(s) = v.to_str()
                && let Some(m) = jar.store(s, &path)
            {
                mirror.push(m);
            }
        }
    }
    let mut headers = Vec::new();
    for (k, v) in resp.headers() {
        let ks = k.as_str();
        if ks == "set-cookie" || (HOP.contains(&ks) && ks != "content-length") {
            continue;
        }
        if ks == "location" {
            entry.lock().expect("entry").location = v.to_str().ok().map(str::to_string);
        }
        if let Ok(vs) = v.to_str() {
            headers.push((ks.to_string(), vs.to_string()));
        }
    }
    let rh = ResHead {
        status: resp.status().as_u16(),
        status_text: resp.status().canonical_reason().unwrap_or("").to_string(),
        headers,
        set_cookies: mirror,
    };
    let rh = serde_json::to_vec(&rh).map_err(|e| e.to_string())?;
    ftx.send(frame(RES_HEAD, id, &rh))
        .await
        .map_err(|_| "line gone")?;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("upstream body: {e}"))?
    {
        for piece in chunk.chunks(CHUNK) {
            let permit = tokio::time::timeout(
                Duration::from_secs(120),
                credit.acquire_many(piece.len() as u32),
            )
            .await
            .map_err(|_| "no credit for 120 s")?
            .map_err(|e| e.to_string())?;
            permit.forget();
            ftx.send(frame(RES_BODY, id, piece))
                .await
                .map_err(|_| "line gone")?;
            entry.lock().expect("entry").bytes_out += piece.len() as u64;
        }
    }
    ftx.send(frame(RES_END, id, &[]))
        .await
        .map_err(|_| "line gone")?;
    Ok(())
}
