// SPDX-License-Identifier: AGPL-3.0-only

//! A node on real sockets: it finds its address with STUN (through its NAT),
//! answers offers from the relay, or calls another node. It writes one JSON
//! line per event to stdout, for `run.py`.

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{Value, json};
use str0m::Candidate;
use str0m::channel::ChannelId;

use crate::io::{Ev, Io};
use crate::nat::{Impair, NatKind};
use crate::peer::{NodePeer, Out};
use crate::proof::{self, Proof};
use crate::{cert, seed_for, stun};

pub struct Opts {
    pub name: String,
    pub relay: String,
    pub stun: Option<SocketAddr>,
    pub nat: Option<NatKind>,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub loss: f64,
    pub delay: Duration,
    pub jitter: Duration,
    /// Also impair what comes in (for browsers, which have no impairment of
    /// their own). Between two nodes, each impairs only what it sends.
    pub impair_in: bool,
    pub call: Option<String>,
    pub pings: usize,
    pub give_up: Duration,
}

struct Session {
    sid: String,
    peer_name: String,
    peer: NodePeer,
    t0: Instant,
    offerer: bool,
    cid: Option<ChannelId>,
    opened: Option<Duration>,
    connected: Option<Duration>,
    ping_sent: Option<Instant>,
    rtts: Vec<f64>,
    /// Addresses this session took a datagram from.
    seen: Vec<SocketAddr>,
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn emit(v: Value) {
    println!("{v}");
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e5).round() / 100.0
}

fn proof_json(p: &Proof) -> Value {
    json!({"key": proof::hex(&p.key), "expires": p.expires, "sig": proof::hex(&p.sig)})
}

fn proof_from(v: &Value) -> Result<Proof, String> {
    Ok(Proof {
        key: proof::unhex::<32>(v["key"].as_str().ok_or("no key")?)?,
        expires: v["expires"].as_u64().ok_or("no expires")?,
        sig: proof::unhex::<64>(v["sig"].as_str().ok_or("no sig")?)?,
    })
}

/// The inside address of a node behind a NAT: a documentation address that
/// no one can reach, as a home LAN address is for the rest of the world.
fn inside_addr(name: &str, v4: bool) -> SocketAddr {
    let n = seed_for(name)[0].max(1);
    if v4 {
        SocketAddr::new(IpAddr::from([192, 0, 2, n]), 5000)
    } else {
        SocketAddr::new(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n as u16]), 5000)
    }
}

pub fn run(o: Opts) -> Result<(), String> {
    let start = Instant::now();
    let seed = seed_for(&o.name);
    let key = SigningKey::from_bytes(&seed);
    let cert = cert::dtls_cert(&seed);
    let (tx, rx) = channel::<Ev>();
    let seed_n = u64::from_le_bytes(seed[..8].try_into().expect("8"));
    let out_impair = Impair::new(
        o.loss,
        o.delay,
        o.jitter,
        seed_n ^ start.elapsed().as_nanos() as u64 ^ unix(),
    );
    let in_impair = if o.impair_in {
        Impair::new(o.loss, o.delay, o.jitter, seed_n.rotate_left(17) ^ unix())
    } else {
        Impair::none()
    };
    let inside = inside_addr(&o.name, o.bind_ip.is_ipv4());
    let mut io = Io::new(
        tx.clone(),
        o.bind_ip,
        o.port,
        o.nat,
        inside,
        out_impair,
        in_impair,
    )
    .map_err(|e| e.to_string())?;
    let ws =
        crate::ws::connect(&o.relay, &o.name, tx.clone()).map_err(|e| format!("relay: {e}"))?;

    // STUN: where does the NAT put us?
    let mut srflx: Option<SocketAddr> = None;
    let mut tid = [0u8; 12];
    getrandom::fill(&mut tid).map_err(|e| e.to_string())?;
    let mut stun_tries = 0u32;
    let mut stun_next = start;
    let mut ready = o.stun.is_none();
    let mut gather_ms = 0.0;
    if ready {
        emit(
            json!({"ev": "ready", "name": o.name, "local": io.local.to_string(), "srflx": null, "gather_ms": 0.0}),
        );
    }

    let mut sessions: Vec<Session> = Vec::new();
    let mut called = false;
    let mut unrouted = 0u64;
    let mut timers_fired = 0u64;

    loop {
        let now = Instant::now();
        // Timers.
        if !ready && now >= stun_next {
            if stun_tries >= 8 {
                ready = true;
                emit(
                    json!({"ev": "ready", "name": o.name, "local": io.local.to_string(), "srflx": null, "why": "no STUN answer"}),
                );
            } else {
                io.send(now, o.stun.expect("stun"), stun::request(tid));
                stun_tries += 1;
                stun_next = now + Duration::from_millis(250 << stun_tries.min(3));
            }
        }
        for s in &mut sessions {
            if now >= s.peer.next_timeout() {
                s.peer.on_timeout(now);
                timers_fired += 1;
            }
        }
        for (from, to, data) in io.due(now) {
            route(&mut sessions, now, from, to, &data, &mut unrouted);
        }

        // Call once we know our address.
        if ready
            && !called
            && let Some(peer_name) = o.call.clone()
        {
            called = true;
            let mut peer = NodePeer::new(cert.clone(), now);
            add_candidates(&mut peer, &io, srflx);
            let (sdp, p, cid) = peer.offer(&key, unix() + 60);
            let sid = format!("{}-{}", o.name, start.elapsed().as_nanos());
            let _ = ws.send(json!({"to": peer_name, "kind": "offer", "sid": sid, "sdp": sdp, "proof": proof_json(&p)}).to_string());
            sessions.push(Session {
                sid,
                peer_name,
                peer,
                t0: now,
                offerer: true,
                cid: Some(cid),
                opened: None,
                connected: None,
                ping_sent: None,
                rtts: Vec::new(),
                seen: Vec::new(),
            });
        }

        // What the peers want done.
        let mut done = None;
        for s in &mut sessions {
            while let Some(out) = s.peer.poll() {
                match out {
                    Out::Transmit { to, bytes, .. } => io.send(now, to, bytes),
                    Out::Ice(st) => emit(
                        json!({"ev": "ice", "sid": s.sid, "state": format!("{st:?}"), "ms": ms(now - s.t0)}),
                    ),
                    Out::Connected => s.connected = Some(now - s.t0),
                    Out::Open(id, label) => {
                        s.opened = Some(now - s.t0);
                        s.cid = Some(id);
                        let fp = s.peer.remote_fingerprint();
                        emit(
                            json!({"ev": "open", "sid": s.sid, "peer": s.peer_name, "label": label,
                            "connected_ms": s.connected.map(ms), "open_ms": ms(now - s.t0), "remote_fp": fp}),
                        );
                        if s.offerer {
                            s.ping_sent = Some(now);
                            s.peer.send(id, b"ping 0");
                        }
                    }
                    Out::Data(id, data) => {
                        if s.offerer {
                            if let Some(t) = s.ping_sent.take() {
                                s.rtts.push(ms(now - t));
                            }
                            if s.rtts.len() < o.pings {
                                s.ping_sent = Some(now);
                                s.peer.send(id, format!("ping {}", s.rtts.len()).as_bytes());
                            } else {
                                done = Some(s.sid.clone());
                            }
                        } else {
                            s.peer.send(id, &data); // echo
                        }
                    }
                    Out::Writable(_) => {}
                    Out::Closed(why) => {
                        emit(
                            json!({"ev": "closed", "sid": s.sid, "why": why, "ms": ms(now - s.t0)}),
                        );
                    }
                }
            }
        }
        sessions.retain(|s| !s.peer.is_closed() || s.offerer);
        let (op, od, ip, id) = io.impair_counts();
        let stats = json!({"out_passed": op, "out_dropped": od, "in_passed": ip, "in_dropped": id,
            "nat_refused": io.nat_refused(), "unrouted": unrouted, "send_errors": io.send_errors, "no_route": io.no_route, "timers": timers_fired});
        let gave_up = o.call.is_some() && now - start > o.give_up;
        if done.is_some() || gave_up {
            // Success is an open data channel. The pings after it give the
            // RTT; on a bad line not all of them may come back in time.
            let s = sessions.first();
            let mut r = s.map(|s| s.rtts.clone()).unwrap_or_default();
            r.sort_by(f64::total_cmp);
            let opened = s.and_then(|s| s.opened);
            emit(
                json!({"ev": "result", "ok": opened.is_some(), "name": o.name, "peer": o.call,
                "gather_ms": gather_ms, "srflx": srflx.map(|a| a.to_string()),
                "connected_ms": s.and_then(|s| s.connected.map(ms)), "open_ms": opened.map(ms),
                "rtt_ms_median": r.get(r.len() / 2), "rtt_ms_max": r.last(), "pings": r.len(),
                "why": if opened.is_some() { None } else { Some("gave up") }, "stats": stats}),
            );
            return Ok(());
        }

        // Wait for the next thing to happen.
        let mut wake = now + Duration::from_millis(100);
        if !ready {
            wake = wake.min(stun_next);
        }
        for s in &sessions {
            wake = wake.min(s.peer.next_timeout());
        }
        if let Some(t) = io.next_due() {
            wake = wake.min(t);
        }
        let ev = match rx.recv_timeout(wake.saturating_duration_since(Instant::now())) {
            Ok(ev) => ev,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Err("event queue closed".into()),
        };
        let now = Instant::now();
        match ev {
            Ev::Udp { sock, from, data } => {
                if !ready
                    && Some(from) == o.stun
                    && let Some(a) = stun::mapped(&data, &tid)
                {
                    srflx = Some(a);
                    ready = true;
                    gather_ms = ms(now - start);
                    emit(
                        json!({"ev": "ready", "name": o.name, "local": io.local.to_string(), "srflx": a.to_string(), "gather_ms": gather_ms}),
                    );
                    continue;
                }
                if let Some((from, to, data)) = io.on_udp(now, sock, from, data) {
                    route(&mut sessions, now, from, to, &data, &mut unrouted);
                }
            }
            Ev::Signal(t) => {
                let Ok(v) = serde_json::from_str::<Value>(&t) else {
                    continue;
                };
                on_signal(&o, &key, &cert, &io, srflx, &ws, &mut sessions, now, v);
            }
            Ev::SignalClosed(why) => return Err(format!("relay closed: {why}")),
        }
    }
}

fn add_candidates(peer: &mut NodePeer, io: &Io, srflx: Option<SocketAddr>) {
    peer.add_local(Candidate::host(io.local, "udp").expect("host"));
    if let Some(a) = srflx
        && a != io.local
    {
        peer.add_local(Candidate::server_reflexive(a, io.local, "udp").expect("srflx"));
    }
}

/// First by the address a session already took datagrams from, then by
/// `Rtc::accepts`. `accepts` alone is not enough: the first DTLS packet often
/// comes before the answerer has taken in the nomination, `accepts` is false,
/// and DTLS waits one second to send it again (found in this spike).
fn route(
    sessions: &mut [Session],
    now: Instant,
    from: SocketAddr,
    to: SocketAddr,
    data: &[u8],
    unrouted: &mut u64,
) {
    let by_addr = sessions
        .iter()
        .position(|s| !s.peer.is_closed() && s.seen.contains(&from));
    let i = by_addr.or_else(|| {
        sessions
            .iter()
            .position(|s| !s.peer.is_closed() && s.peer.accepts(now, from, to, data))
    });
    match i.map(|i| &mut sessions[i]) {
        Some(s) => {
            if !s.seen.contains(&from) {
                s.seen.push(from);
            }
            s.peer.on_datagram(now, from, to, data)
        }
        None => {
            *unrouted += 1;
            emit(
                json!({"ev": "unrouted", "from": from.to_string(), "to": to.to_string(), "first_byte": data.first(), "len": data.len(), "sessions": sessions.len()}),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn on_signal(
    o: &Opts,
    key: &SigningKey,
    cert: &str0m::config::DtlsCert,
    io: &Io,
    srflx: Option<SocketAddr>,
    ws: &Sender<String>,
    sessions: &mut Vec<Session>,
    now: Instant,
    v: Value,
) {
    let from = v["from"].as_str().unwrap_or_default().to_string();
    let sid = v["sid"].as_str().unwrap_or_default().to_string();
    match v["kind"].as_str().unwrap_or_default() {
        "offer" => {
            let sdp = v["sdp"].as_str().unwrap_or_default();
            let refuse = |why: String| {
                emit(json!({"ev": "refused", "sid": sid, "from": from, "why": why}));
                let _ = ws.send(
                    json!({"to": from, "kind": "refused", "sid": sid, "why": why}).to_string(),
                );
            };
            let p = match proof_from(&v["proof"]) {
                Ok(p) => p,
                Err(e) => return refuse(e),
            };
            // A node's key is known from its name here (as from a rendezvous
            // record or an invite). A browser has a new key of its own; in
            // fileOS it would be a device key known from pairing.
            let expected = if from.starts_with("browser-") {
                VerifyingKey::from_bytes(&p.key).map_err(|e| e.to_string())
            } else {
                Ok(SigningKey::from_bytes(&seed_for(&from)).verifying_key())
            };
            let expected = match expected {
                Ok(k) => k,
                Err(e) => return refuse(e),
            };
            let mut peer = NodePeer::new(cert.clone(), now);
            add_candidates(&mut peer, io, srflx);
            match peer.answer(now, sdp, &p, &expected, key, unix(), unix() + 60) {
                Ok((sdp, p)) => {
                    emit(json!({"ev": "answered", "sid": sid, "from": from}));
                    let _ = ws.send(json!({"to": from, "kind": "answer", "sid": sid, "sdp": sdp, "proof": proof_json(&p)}).to_string());
                    sessions.push(Session {
                        sid,
                        peer_name: from,
                        peer,
                        t0: now,
                        offerer: false,
                        cid: None,
                        opened: None,
                        connected: None,
                        ping_sent: None,
                        rtts: Vec::new(),
                        seen: Vec::new(),
                    });
                }
                Err(e) => refuse(e),
            }
        }
        "answer" => {
            let Some(s) = sessions.iter_mut().find(|s| s.sid == sid) else {
                return;
            };
            let expected = SigningKey::from_bytes(&seed_for(&s.peer_name)).verifying_key();
            let r = proof_from(&v["proof"]).and_then(|p| {
                s.peer.accept_answer(
                    now,
                    v["sdp"].as_str().unwrap_or_default(),
                    &p,
                    &expected,
                    unix(),
                )
            });
            if let Err(e) = r {
                emit(json!({"ev": "refused", "sid": sid, "from": from, "why": e}));
                emit(
                    json!({"ev": "result", "ok": false, "name": o.name, "why": format!("refused answer: {e}")}),
                );
                std::process::exit(0);
            }
        }
        "candidate" => {
            let Some(s) = sessions.iter_mut().find(|s| s.sid == sid) else {
                return;
            };
            let c = v["candidate"].as_str().unwrap_or_default();
            if let Err(e) = s.peer.add_remote(c) {
                emit(json!({"ev": "bad_candidate", "sid": sid, "candidate": c, "why": e}));
            }
        }
        "refused" | "error" => {
            if o.call.is_none() {
                return;
            }
            emit(
                json!({"ev": "result", "ok": false, "name": o.name, "why": format!("{}: {}", v["kind"], v["why"])}),
            );
            std::process::exit(0);
        }
        _ => {}
    }
}
