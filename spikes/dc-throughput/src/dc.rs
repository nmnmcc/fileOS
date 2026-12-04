// SPDX-License-Identifier: AGPL-3.0-only

//! A str0m peer on one UDP socket, as the receiver (it makes the offer and the
//! channels, like a browser that downloads) or the sender (it answers and
//! writes on every channel that opens).
//!
//! The SDP goes through stdin and stdout, so the bench runner does signaling.

use std::io::BufRead;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

use crate::util::{Args, cpu_time, emit, mb_per_s, udp};

pub fn build_rtc(a: &Args) -> Rtc {
    let b = Rtc::builder();
    // With no str0m crypto feature on, use our RustCrypto-only provider.
    #[cfg(not(any(feature = "str0m-rust-crypto", feature = "aws-lc")))]
    let b = b
        .set_crypto_provider(std::sync::Arc::new(crate::provider::provider()))
        .set_dtls_cert(crate::provider::cert());
    b.clear_codecs()
        .set_sctp_max_buffered_amount(a.size("buf", 128 << 10))
        // str0m makes the SCTP receive window max(this, 1 MiB).
        .set_sctp_max_message_size(a.size("max-msg", 256 << 10) as u32)
        .build(Instant::now())
}

/// Lines from stdin, read on their own thread.
pub fn stdin_lines() -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(l) = line else { break };
            if tx.send(l).is_err() {
                break;
            }
        }
        let _ = tx.send("STOP".into());
    });
    rx
}

fn wait_for(rx: &Receiver<String>, tag: &str) -> String {
    loop {
        let l = rx.recv().expect("signaling closed");
        if let Some(rest) = l.strip_prefix(tag) {
            return serde_json::from_str(rest.trim()).expect("a JSON string");
        }
    }
}

pub enum Role {
    Recv { channels: usize },
    Send,
}

pub struct Peer {
    pub rtc: Rtc,
    sock: UdpSocket,
    /// The address the other side sends to: our socket, or the relay.
    advertise: SocketAddr,
    buf: Vec<u8>,
    /// Datagrams the kernel would not take (ENOBUFS and the like).
    pub send_err: u64,
    /// Also give str0m its timeout after a datagram, when it is due.
    /// Off only to show the effect (S2_NO_TIMER_FIX=1).
    fire_timers: bool,
}

impl Peer {
    pub fn new(a: &Args, rtc: Rtc) -> Peer {
        let sock = udp(a.addr("bind"));
        let advertise = a
            .get("advertise")
            .map(|s| s.parse().unwrap())
            .unwrap_or(sock.local_addr().unwrap());
        sock.set_nonblocking(true).unwrap();
        let mut rtc = rtc;
        rtc.add_local_candidate(Candidate::host(advertise, "udp").unwrap());
        Peer {
            rtc,
            sock,
            advertise,
            buf: vec![0u8; 2048],
            send_err: 0,
            fire_timers: std::env::var("S2_NO_TIMER_FIX").is_err(),
        }
    }

    /// Send what str0m wants sent; return its next timeout and the events.
    pub fn drain(&mut self, events: &mut Vec<Event>) -> Instant {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => return t,
                Ok(Output::Transmit(t)) => {
                    if self.sock.send_to(&t.contents, t.destination).is_err() {
                        self.send_err += 1;
                    }
                }
                Ok(Output::Event(e)) => events.push(e),
                Err(e) => panic!("str0m: {e:?}"),
            }
        }
    }

    /// Wait for one datagram, or until `until`. Feeds str0m either way.
    /// The socket is non-blocking: try to read first (one syscall when data
    /// is there), and only `poll` when there is none.
    pub fn wait(&mut self, until: Instant) {
        loop {
            match self.sock.recv_from(&mut self.buf) {
                Ok((n, from)) => {
                    let now = Instant::now();
                    if let Ok(r) = Receive::new(Protocol::Udp, from, self.advertise, &self.buf[..n])
                    {
                        if let Err(e) = self.rtc.handle_input(Input::Receive(now, r)) {
                            eprintln!("input: {e:?}");
                        }
                    }
                    // Timers are due too: a steady flow of datagrams must not
                    // starve them (str0m only runs them on Input::Timeout).
                    if self.fire_timers && until <= now {
                        self.rtc.handle_input(Input::Timeout(now)).unwrap();
                    }
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => eprintln!("recv: {e}"),
            }
            let now = Instant::now();
            if until <= now {
                self.rtc.handle_input(Input::Timeout(now)).unwrap();
                return;
            }
            let ms = (until - now).as_micros().div_ceil(1000).min(20) as i32;
            let mut p = libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, ms) };
            if p.revents == 0 {
                self.rtc
                    .handle_input(Input::Timeout(Instant::now()))
                    .unwrap();
                return;
            }
        }
    }
}

/// Which DTLS crypto this build uses, for the results.
pub fn crypto_name() -> &'static str {
    if cfg!(feature = "aws-lc") {
        "aws-lc-rs"
    } else if cfg!(feature = "str0m-rust-crypto") {
        "str0m-rust-crypto (AES-GCM by aws-lc-rs)"
    } else {
        "dimpl rust-crypto only"
    }
}

pub fn main(a: &Args, role: Role) {
    let lines = stdin_lines();
    let mut peer = Peer::new(a, build_rtc(a));
    let t0 = Instant::now();
    match role {
        Role::Recv { channels } => {
            let mut api = peer.rtc.sdp_api();
            for i in 0..channels {
                api.add_channel_with_config(ChannelConfig {
                    label: format!("c{i}"),
                    ..Default::default()
                });
            }
            let (offer, pending) = api.apply().unwrap();
            emit("OFFER", json!(offer.to_sdp_string()));
            let answer = SdpAnswer::from_sdp_string(&wait_for(&lines, "ANSWER")).unwrap();
            peer.rtc.sdp_api().accept_answer(pending, answer).unwrap();
            recv_loop(a, &mut peer, channels, &lines, t0);
        }
        Role::Send => {
            let offer = SdpOffer::from_sdp_string(&wait_for(&lines, "OFFER")).unwrap();
            let answer = peer.rtc.sdp_api().accept_offer(offer).unwrap();
            emit("ANSWER", json!(answer.to_sdp_string()));
            send_loop(a, &mut peer, &lines, t0, |_| {});
        }
    }
}

fn recv_loop(a: &Args, peer: &mut Peer, channels: usize, lines: &Receiver<String>, t0: Instant) {
    let total = a.size("total", 1 << 30);
    let max_secs = a.f64("max-secs", 60.0);
    let mut events = Vec::new();
    let mut open = 0;
    let mut connected_at = None;
    let mut start: Option<(Instant, Duration)> = None;
    let mut got = 0usize;
    let mut next_seq: std::collections::HashMap<ChannelId, u64> = Default::default();
    let mut seq_errors = 0u64;
    let mut done: Option<Instant> = None;
    // With --ping-ms, channel "c0" carries small timed messages, to see how
    // long a small message waits behind bulk data on the other channels.
    let ping = a.get("ping-ms").is_some();
    let mut labels: std::collections::HashMap<ChannelId, String> = Default::default();
    let mut pings: Vec<f64> = Vec::new();
    let mut all_open_ms = None;
    let progress = a.flag("progress");
    let (mut last_tick, mut last_got, mut last_cpu) = (Instant::now(), 0usize, cpu_time());
    loop {
        let t = peer.drain(&mut events);
        for e in events.drain(..) {
            match e {
                Event::Connected => connected_at = Some(t0.elapsed()),
                Event::ChannelOpen(id, label) => {
                    open += 1;
                    labels.insert(id, label);
                    // The clock starts when data can flow. Under loss the
                    // other channels can take long to open (see RESULTS.md).
                    if start.is_none() {
                        start = Some((Instant::now(), cpu_time()));
                    }
                    if open == channels {
                        all_open_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                    }
                }
                Event::ChannelData(d) if ping && labels.get(&d.id).is_some_and(|l| l == "c0") => {
                    let sent = u64::from_le_bytes(d.data[8..16].try_into().unwrap());
                    pings.push((unix_us().saturating_sub(sent)) as f64 / 1000.0);
                }
                Event::ChannelData(d) => {
                    if done.is_some() {
                        continue;
                    }
                    got += d.data.len();
                    let seq = u64::from_le_bytes(d.data[..8].try_into().unwrap());
                    let want = next_seq.entry(d.id).or_insert(0);
                    if seq != *want {
                        seq_errors += 1;
                    }
                    *want = seq + 1;
                }
                Event::Closed => panic!("closed"),
                _ => {}
            }
        }
        if progress && last_tick.elapsed() >= Duration::from_secs(1) {
            let dt = last_tick.elapsed().as_secs_f64();
            let cpu = cpu_time();
            eprintln!(
                "recv: {:.1} MB/s, CPU {:.0}%, open {open}, data on {}",
                mb_per_s(got - last_got, dt),
                100.0 * (cpu - last_cpu).as_secs_f64() / dt,
                next_seq.len()
            );
            (last_tick, last_got, last_cpu) = (Instant::now(), got, cpu);
        }
        if let (Some((s, c)), None) = (start, done) {
            let secs = s.elapsed().as_secs_f64();
            if got >= total || secs >= max_secs {
                let cpu = (cpu_time() - c).as_secs_f64();
                emit(
                    "RESULT",
                    json!({
                        "side": "recv", "bytes": got, "secs": secs, "mb_s": mb_per_s(got, secs),
                        "cpu_s": cpu, "cpu_pct": 100.0 * cpu / secs, "seq_errors": seq_errors,
                        "connect_ms": connected_at.map(|d| d.as_secs_f64() * 1000.0),
                        "send_err": peer.send_err, "complete": got >= total,
                        "all_open_ms": all_open_ms, "ping_ms": stats(&mut pings),
                    }),
                );
                done = Some(Instant::now());
            }
        }
        // Stay a little after the end, so the last SACKs get out.
        if done.is_some_and(|d| d.elapsed() > Duration::from_millis(300)) {
            return;
        }
        if lines.try_recv().is_ok_and(|l| l == "STOP") {
            return;
        }
        peer.wait(t);
    }
}

/// Write `--total` bytes over every channel that opens, round robin, in
/// `--msg` sized messages, until STOP. `on_event` sees the other events.
fn unix_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

/// Median, 99th percentile and largest value, in ms.
fn stats(v: &mut [f64]) -> serde_json::Value {
    if v.is_empty() {
        return serde_json::Value::Null;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    json!({ "n": v.len(), "p50": q(0.5), "p99": q(0.99), "max": v[v.len() - 1] })
}

pub fn send_loop(
    a: &Args,
    peer: &mut Peer,
    lines: &Receiver<String>,
    t0: Instant,
    mut on_event: impl FnMut(&Event),
) {
    let total = a.size("total", 1 << 30);
    let mut msg = vec![0x5au8; a.size("msg", 64 << 10)];
    let mut events = Vec::new();
    let mut chans: Vec<(ChannelId, u64)> = Vec::new();
    let mut rr = 0;
    let mut written = 0usize;
    let mut full = 0u64;
    let mut start: Option<(Instant, Duration)> = None;
    let mut connected_at = None;
    let no_bulk = a.flag("no-bulk");
    let ping_every = a
        .get("ping-ms")
        .map(|v| Duration::from_secs_f64(v.parse::<f64>().unwrap() / 1000.0));
    let mut ping_ch: Option<ChannelId> = None;
    let mut next_ping = Instant::now();
    let mut pending_ping: Option<u64> = None;
    let mut ping_seq = 0u64;
    loop {
        let t = peer.drain(&mut events);
        for e in events.drain(..) {
            match &e {
                Event::Connected => connected_at = Some(t0.elapsed()),
                Event::ChannelOpen(id, label) if ping_every.is_some() && label == "c0" => {
                    ping_ch = Some(*id)
                }
                Event::ChannelOpen(id, _) => chans.push((*id, 0)),
                _ => {}
            }
            on_event(&e);
        }
        // A ping is due: its time is when it was due, not when it got out,
        // as an app would see it. The send buffer is shared by all channels.
        let mut wrote = false;
        if let (Some(every), Some(id)) = (ping_every, ping_ch) {
            if pending_ping.is_none() && Instant::now() >= next_ping {
                pending_ping = Some(unix_us());
                next_ping += every;
            }
            if let Some(ts) = pending_ping {
                let mut m = [0u8; 16];
                m[..8].copy_from_slice(&ping_seq.to_le_bytes());
                m[8..].copy_from_slice(&ts.to_le_bytes());
                if peer
                    .rtc
                    .channel(id)
                    .is_some_and(|mut ch| ch.write(true, &m).unwrap_or(false))
                {
                    pending_ping = None;
                    ping_seq += 1;
                    wrote = true;
                }
            }
        }
        // Write until str0m says the buffer is full.
        while written < total && !chans.is_empty() && !no_bulk {
            let i = rr % chans.len();
            let (id, seq) = chans[i];
            let Some(mut ch) = peer.rtc.channel(id) else {
                break;
            };
            msg[..8].copy_from_slice(&seq.to_le_bytes());
            let n = msg.len().min(total - written).max(8);
            if ch.write(true, &msg[..n]).unwrap_or(false) {
                start.get_or_insert_with(|| (Instant::now(), cpu_time()));
                chans[i].1 += 1;
                written += n;
                rr += 1;
                wrote = true;
            } else {
                full += 1;
                break;
            }
        }
        let stop = match lines.try_recv() {
            Ok(l) => l == "STOP",
            Err(mpsc::TryRecvError::Empty) => false,
            Err(mpsc::TryRecvError::Disconnected) => true,
        };
        if stop {
            let (s, c) = start.unwrap_or((Instant::now(), cpu_time()));
            let secs = s.elapsed().as_secs_f64();
            let cpu = (cpu_time() - c).as_secs_f64();
            emit(
                "RESULT",
                json!({
                    "side": "send", "written": written, "secs": secs, "cpu_s": cpu,
                    "cpu_pct": 100.0 * cpu / secs, "buffer_full": full, "channels": chans.len(), "send_err": peer.send_err,
                    "connect_ms": connected_at.map(|d: Duration| d.as_secs_f64() * 1000.0),
                }),
            );
            return;
        }
        if wrote {
            continue;
        }
        peer.wait(t);
    }
}
