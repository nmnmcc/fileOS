// SPDX-License-Identifier: AGPL-3.0-only

//! The spike's test node. It answers browser offers with str0m and echoes on
//! the data channel. It listens on:
//!
//! - `--http <addr>`: the test page (GET /), TURN REST credentials
//!   (GET /ice) and signaling (POST /offer: offer SDP in, answer SDP out).
//! - `--udp <ip:port>`: a UDP host candidate. Bind the real interface address:
//!   str0m only takes STUN sent to an address that is one of its candidates.
//! - `--tcp <ip:port>`: a passive ICE-TCP host candidate (RFC 6544), with RFC
//!   4571 framing done here.
//!
//! Every line it prints starts with the ms since start, so runs can be timed.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use s5::framing::{Deframer, frame};
use s5::peer::{Out, Peer};
use str0m::Candidate;
use str0m::net::{Protocol, TcpType};

enum Ev {
    Udp {
        from: SocketAddr,
        to: SocketAddr,
        data: Vec<u8>,
    },
    TcpOpen {
        id: u64,
        peer: SocketAddr,
        local: SocketAddr,
        stream: TcpStream,
    },
    TcpPacket {
        id: u64,
        data: Vec<u8>,
    },
    TcpClosed {
        id: u64,
    },
    Offer {
        sdp: String,
        reply: Sender<Result<String, String>>,
    },
}

struct Session {
    id: u64,
    peer: Peer,
    started: Instant,
    got_binary: u64,
}

struct Conn {
    peer: SocketAddr,
    local: SocketAddr,
    stream: TcpStream,
}

static WEB: &str = include_str!("../../web/index.html");

fn main() {
    let mut http = None;
    let mut udp = None;
    let mut tcp = None;
    let mut secret = "s5-spike-secret".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().expect("every flag takes a value");
        match a.as_str() {
            "--http" => http = Some(v),
            "--udp" => udp = Some(v.parse::<SocketAddr>().expect("--udp ip:port")),
            "--tcp" => tcp = Some(v.parse::<SocketAddr>().expect("--tcp ip:port")),
            "--turn-secret" => secret = v,
            _ => panic!("unknown flag {a}"),
        }
    }
    let t0 = Instant::now();
    let (tx, rx) = channel::<Ev>();

    let udp_sock = udp.map(|addr| {
        let s = UdpSocket::bind(addr).expect("bind udp");
        let r = s.try_clone().unwrap();
        let tx = tx.clone();
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                let (n, from) = r.recv_from(&mut buf).expect("udp recv");
                if tx
                    .send(Ev::Udp {
                        from,
                        to: addr,
                        data: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    return;
                }
            }
        });
        log(t0, &format!("udp host candidate {addr}"));
        s
    });

    if let Some(addr) = tcp {
        let l = TcpListener::bind(addr).expect("bind tcp");
        let tx = tx.clone();
        thread::spawn(move || {
            let mut next = 0u64;
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                s.set_nodelay(true).ok();
                next += 1;
                let id = next;
                let peer = s.peer_addr().unwrap();
                let r = s.try_clone().unwrap();
                tx.send(Ev::TcpOpen {
                    id,
                    peer,
                    local: addr,
                    stream: s,
                })
                .ok();
                let tx = tx.clone();
                thread::spawn(move || tcp_reader(id, r, tx));
            }
        });
        log(t0, &format!("tcp passive candidate {addr}"));
    }

    if let Some(h) = http {
        let l = TcpListener::bind(&h).expect("bind http");
        let tx = tx.clone();
        let secret = secret.clone();
        thread::spawn(move || {
            for s in l.incoming().flatten() {
                let tx = tx.clone();
                let secret = secret.clone();
                thread::spawn(move || http_conn(s, tx, &secret));
            }
        });
        log(t0, &format!("http on {h}"));
    }

    run(t0, rx, udp_sock, udp, tcp);
}

fn run(
    t0: Instant,
    rx: Receiver<Ev>,
    udp_sock: Option<UdpSocket>,
    udp: Option<SocketAddr>,
    tcp: Option<SocketAddr>,
) {
    let mut sessions: Vec<Session> = Vec::new();
    let mut conns: HashMap<u64, Conn> = HashMap::new();
    let mut next_session = 0u64;
    let mut dropped_tcp_transmits = 0u64;
    loop {
        let now = Instant::now();
        let wake = sessions
            .iter()
            .map(|s| s.peer.next_timeout())
            .min()
            .unwrap_or(now + Duration::from_secs(1));
        let wait = wake
            .saturating_duration_since(now)
            .min(Duration::from_secs(1));
        let ev = match rx.recv_timeout(wait) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let now = Instant::now();
        match ev {
            None => {}
            Some(Ev::Offer { sdp, reply }) => {
                next_session += 1;
                let mut p = Peer::new(
                    s5::provider::provider(),
                    s5::cert::dtls_cert_from_node_seed(&[5; 32]),
                    now,
                );
                if let Some(a) = udp {
                    p.add_local(Candidate::host(a, "udp").unwrap());
                }
                if let Some(a) = tcp {
                    let c = Candidate::builder()
                        .tcp()
                        .host(a)
                        .tcptype(TcpType::Passive)
                        .build()
                        .unwrap();
                    p.add_local(c);
                }
                for l in sdp.lines().filter(|l| l.starts_with("a=candidate")) {
                    log(t0, &format!("session {next_session} remote {}", l.trim()));
                }
                let r = catch_unwind(AssertUnwindSafe(|| p.answer(&sdp)))
                    .unwrap_or_else(|_| Err("PANIC in accept_offer".into()));
                match &r {
                    Ok(_) => log(t0, &format!("session {next_session} answered")),
                    Err(e) => log(t0, &format!("session {next_session} offer refused: {e}")),
                }
                if r.is_ok() {
                    sessions.push(Session {
                        id: next_session,
                        peer: p,
                        started: now,
                        got_binary: 0,
                    });
                }
                reply.send(r).ok();
            }
            Some(Ev::Udp { from, to, data }) => {
                deliver(t0, &mut sessions, now, Protocol::Udp, from, to, &data);
            }
            Some(Ev::TcpOpen {
                id,
                peer,
                local,
                stream,
            }) => {
                log(t0, &format!("tcp conn {id} from {peer}"));
                conns.insert(
                    id,
                    Conn {
                        peer,
                        local,
                        stream,
                    },
                );
            }
            Some(Ev::TcpPacket { id, data }) => {
                if let Some(c) = conns.get(&id) {
                    let (peer, local) = (c.peer, c.local);
                    deliver(t0, &mut sessions, now, Protocol::Tcp, peer, local, &data);
                }
            }
            Some(Ev::TcpClosed { id }) => {
                log(t0, &format!("tcp conn {id} closed"));
                conns.remove(&id);
            }
        }
        for s in sessions.iter_mut() {
            if now >= s.peer.next_timeout() {
                let r = catch_unwind(AssertUnwindSafe(|| s.peer.timeout(now)));
                if r.is_err() {
                    log(t0, &format!("session {} PANIC in timeout", s.id));
                    s.peer.rtc.disconnect();
                }
            }
            while let Some(o) = s.peer.poll() {
                if debug() {
                    if let Out::Transmit {
                        proto,
                        from,
                        to,
                        bytes,
                    } = &o
                    {
                        log(
                            t0,
                            &format!(
                                "out {proto:?} {} bytes {from} -> {to} first byte {}",
                                bytes.len(),
                                bytes[0]
                            ),
                        );
                    }
                }
                match o {
                    Out::Transmit {
                        proto: Protocol::Udp,
                        to,
                        bytes,
                        ..
                    } => {
                        if let Some(u) = &udp_sock {
                            u.send_to(&bytes, to).ok();
                        }
                    }
                    Out::Transmit {
                        proto: Protocol::Tcp,
                        to,
                        bytes,
                        ..
                    } => {
                        // A passive candidate never connects out: send only on
                        // a connection the other side opened.
                        match conns.values_mut().find(|c| c.peer == to) {
                            Some(c) => {
                                c.stream
                                    .write_all(&frame(&bytes).expect("str0m sends < 64 KiB"))
                                    .ok();
                            }
                            None => dropped_tcp_transmits += 1,
                        }
                    }
                    Out::Transmit { proto, .. } => log(
                        t0,
                        &format!("session {} transmit on {proto:?} dropped", s.id),
                    ),
                    Out::Ice(st) => log(
                        t0,
                        &format!(
                            "session {} ice {st:?} after {} ms",
                            s.id,
                            s.started.elapsed().as_millis()
                        ),
                    ),
                    Out::Connected => log(
                        t0,
                        &format!(
                            "session {} connected after {} ms (tcp transmits dropped so far: {dropped_tcp_transmits})",
                            s.id,
                            s.started.elapsed().as_millis()
                        ),
                    ),
                    Out::Open(_, label) => log(
                        t0,
                        &format!(
                            "session {} channel {label} open after {} ms",
                            s.id,
                            s.started.elapsed().as_millis()
                        ),
                    ),
                    Out::Data { id, binary, data } => {
                        if debug() && !binary {
                            log(
                                t0,
                                &format!(
                                    "session {} text message {:?}",
                                    s.id,
                                    String::from_utf8_lossy(&data)
                                ),
                            );
                        }
                        if binary {
                            s.got_binary += data.len() as u64;
                        } else if data == b"count?" {
                            let m = format!("got:{}", s.got_binary);
                            s.peer.send(id, false, m.as_bytes());
                        } else {
                            // Echo text (pings).
                            s.peer.send(id, false, &data);
                        }
                    }
                    Out::Closed => {
                        log(t0, &format!("session {} closed ({:?})", s.id, s.peer.error))
                    }
                }
            }
        }
        sessions.retain(|s| s.peer.rtc.is_alive() || s.started.elapsed() < Duration::from_secs(5));
    }
}

fn deliver(
    t0: Instant,
    sessions: &mut [Session],
    now: Instant,
    proto: Protocol,
    from: SocketAddr,
    to: SocketAddr,
    data: &[u8],
) {
    let Some(input) = Peer::input(now, proto, from, to, data) else {
        log(
            t0,
            &format!("{proto:?} {} bytes from {from} not parsed", data.len()),
        );
        return;
    };
    let found = sessions.iter().rposition(|s| s.peer.accepts(&input));
    // str0m's `accepts` says no to DTLS that comes before ICE has a working
    // pair, so the browser's first DTLS flight is lost and must be sent
    // again. With S5_FEED_UNMATCHED=1 such packets go to the newest session.
    let feed = std::env::var_os("S5_FEED_UNMATCHED").is_some() && !(data[0] < 2);
    let Some(i) = found.or(if feed {
        sessions.len().checked_sub(1)
    } else {
        None
    }) else {
        if debug() {
            log(
                t0,
                &format!(
                    "{proto:?} {} bytes from {from} (first byte {}) taken by no session",
                    data.len(),
                    data[0]
                ),
            );
        }
        return;
    };
    let s = &mut sessions[i];
    if debug() {
        log(
            t0,
            &format!(
                "in  {proto:?} {} bytes from {from} first byte {}",
                data.len(),
                data[0]
            ),
        );
    }
    let id = s.id;
    if catch_unwind(AssertUnwindSafe(|| s.peer.handle(input))).is_err() {
        log(t0, &format!("session {id} PANIC in handle_input"));
        s.peer.rtc.disconnect();
    }
}

fn tcp_reader(id: u64, mut r: TcpStream, tx: Sender<Ev>) {
    let mut d = Deframer::default();
    let mut buf = [0u8; 16384];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => {
                tx.send(Ev::TcpClosed { id }).ok();
                return;
            }
            Ok(n) => {
                d.push(&buf[..n]);
                while let Some(p) = d.next_packet() {
                    if !p.is_empty() && tx.send(Ev::TcpPacket { id, data: p }).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn http_conn(mut s: TcpStream, tx: Sender<Ev>, secret: &str) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let head_end = loop {
        let Ok(n) = s.read(&mut tmp) else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let len: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap_or(0))
        })
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let Ok(n) = s.read(&mut tmp) else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string();
    let first = head.lines().next().unwrap_or("");
    let path = first.split(' ').nth(1).unwrap_or("/");
    let (status, ctype, out) = if first.starts_with("GET / ") || first.starts_with("GET /?") {
        ("200 OK", "text/html", WEB.to_string())
    } else if first.starts_with("GET /ice") {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let (u, p) = s5::rest::credentials(secret, "s5browser", exp);
        (
            "200 OK",
            "application/json",
            format!("{{\"username\":\"{u}\",\"credential\":\"{p}\"}}"),
        )
    } else if first.starts_with("POST /offer") {
        let (rtx, rrx) = channel();
        tx.send(Ev::Offer {
            sdp: body,
            reply: rtx,
        })
        .ok();
        match rrx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(a)) => ("200 OK", "application/sdp", a),
            Ok(Err(e)) => ("400 Bad Request", "text/plain", e),
            Err(_) => (
                "500 Internal Server Error",
                "text/plain",
                "no answer".into(),
            ),
        }
    } else {
        ("404 Not Found", "text/plain", format!("no {path}"))
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{out}",
        out.len()
    );
    s.write_all(resp.as_bytes()).ok();
}

fn debug() -> bool {
    std::env::var_os("S5_DEBUG").is_some()
}

fn log(t0: Instant, m: &str) {
    println!("{:>8} {m}", t0.elapsed().as_millis());
}
