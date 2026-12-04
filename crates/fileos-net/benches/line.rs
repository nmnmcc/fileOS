// SPDX-License-Identifier: AGPL-3.0-only

//! The CPU that a WebRTC data channel line costs for each GB.
//!
//! Two data-channel ends on our str0m fork move 1 GiB over loopback, each in
//! its own process, so the CPU of the sender and of the receiver can be told
//! apart. Each end runs one tokio thread with one UDP socket: the plain
//! socket (one system call for each datagram) or the batched socket of
//! `fileos_net::udp`. The CPU is counted from the first byte of data to the
//! last one (the receiver) or to the last acknowledgement (the sender).
//!
//! ```sh
//! cargo bench -p fileos-net --bench line -- --socket batched --runs 3
//! cargo bench -p fileos-net --bench line -- --socket plain --zero-checksum
//! ```
//!
//! Options: `--socket plain|batched` (default batched), `--zero-checksum`
//! (RFC 9653 on both ends), `--mib N` (default 1024), `--runs N` (default 3),
//! `--mtu N` (the datagram size of str0m, default 1150). Without `--bench`
//! (as `cargo test --benches` runs it), it moves 16 MiB with both sockets,
//! to check that it works.

use std::io::{BufRead as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use fileos_net::udp;
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc, RtcConfig};

/// The size of each data-channel message: what fileos-wire sends.
const MESSAGE: usize = 64 * 1024;
/// How much the sender keeps in flight (the send buffer of a content line).
const IN_FLIGHT: usize = 4 * 1024 * 1024;
/// Datagrams taken in for each wait.
const BATCH: usize = 32;

#[derive(Clone, Debug)]
struct Args {
    role: Option<String>,
    batched: bool,
    zero_checksum: bool,
    mib: usize,
    runs: usize,
    mtu: usize,
    bench: bool,
}

fn args() -> Args {
    let mut a = Args {
        role: None,
        batched: true,
        zero_checksum: false,
        mib: 1024,
        runs: 3,
        mtu: str0m::DATAGRAM_MTU_TARGET,
        bench: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--role" => a.role = it.next(),
            "--socket" => a.batched = it.next().as_deref() != Some("plain"),
            "--zero-checksum" => a.zero_checksum = true,
            "--mib" => a.mib = it.next().and_then(|n| n.parse().ok()).expect("--mib N"),
            "--runs" => a.runs = it.next().and_then(|n| n.parse().ok()).expect("--runs N"),
            "--mtu" => a.mtu = it.next().and_then(|n| n.parse().ok()).expect("--mtu N"),
            "--bench" => a.bench = true,
            _ => {}
        }
    }
    a
}

fn main() {
    let a = args();
    match a.role.as_deref() {
        Some(role) => end(&a, role == "send"),
        None if a.bench => {
            println!(
                "line: socket {}, zero checksum {}, {} MiB, mtu {}, {} runs",
                if a.batched { "batched" } else { "plain" },
                a.zero_checksum,
                a.mib,
                a.mtu,
                a.runs
            );
            let mut rows = vec![];
            for run in 1..=a.runs {
                let row = one_run(&a);
                println!("run {run}: {row}");
                rows.push(row);
            }
            let mean = |f: fn(&Row) -> f64| rows.iter().map(f).sum::<f64>() / rows.len() as f64;
            println!(
                "mean: send {:.2} s/GB, receive {:.2} s/GB, {:.0} MB/s",
                mean(|r| r.send.cpu / r.gb()),
                mean(|r| r.recv.cpu / r.gb()),
                mean(|r| r.recv.bytes as f64 / 1e6 / r.recv.secs)
            );
        }
        None => {
            for batched in [false, true] {
                let row = one_run(&Args {
                    batched,
                    mib: 16,
                    ..a.clone()
                });
                println!("check, batched {batched}: {row}");
            }
        }
    }
}

/// What one end says at the end of a run.
#[derive(Debug, Default)]
struct Report {
    bytes: u64,
    secs: f64,
    cpu: f64,
    user: f64,
    sys: f64,
    calls_out: u64,
    datagrams_out: u64,
    calls_in: u64,
    datagrams_in: u64,
}

impl Report {
    fn line(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {} {}",
            self.bytes,
            self.secs,
            self.cpu,
            self.user,
            self.sys,
            self.calls_out,
            self.datagrams_out,
            self.calls_in,
            self.datagrams_in
        )
    }

    fn parse(line: &str) -> Self {
        let v: Vec<&str> = line.split_whitespace().collect();
        let f = |i: usize| v[i].parse::<f64>().unwrap();
        let n = |i: usize| v[i].parse::<u64>().unwrap();
        Report {
            bytes: n(0),
            secs: f(1),
            cpu: f(2),
            user: f(3),
            sys: f(4),
            calls_out: n(5),
            datagrams_out: n(6),
            calls_in: n(7),
            datagrams_in: n(8),
        }
    }
}

struct Row {
    send: Report,
    recv: Report,
    load: String,
}

impl Row {
    fn gb(&self) -> f64 {
        self.recv.bytes as f64 / 1e9
    }
}

impl std::fmt::Display for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let per = |calls: u64, datagrams: u64| datagrams as f64 / calls.max(1) as f64;
        write!(
            f,
            "send {:.2} s/GB (user {:.2}, sys {:.2}), receive {:.2} s/GB (user {:.2}, sys {:.2}), \
             {:.0} MB/s; datagrams per call: send out {:.1}, receive in {:.1}; load {}",
            self.send.cpu / self.gb(),
            self.send.user / self.gb(),
            self.send.sys / self.gb(),
            self.recv.cpu / self.gb(),
            self.recv.user / self.gb(),
            self.recv.sys / self.gb(),
            self.recv.bytes as f64 / 1e6 / self.recv.secs,
            per(self.send.calls_out, self.send.datagrams_out),
            per(self.recv.calls_in, self.recv.datagrams_in),
            self.load,
        )
    }
}

/// Runs a sender and a receiver process, joins their offer and answer, and
/// gives what they report.
fn one_run(a: &Args) -> Row {
    let load = load();
    let exe = std::env::current_exe().unwrap();
    let spawn = |role: &str| {
        let mut c = Command::new(&exe);
        c.args(["--role", role, "--socket"])
            .arg(if a.batched { "batched" } else { "plain" })
            .args(["--mib", &a.mib.to_string(), "--mtu", &a.mtu.to_string()]);
        if a.zero_checksum {
            c.arg("--zero-checksum");
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut send = spawn("send");
    let mut recv = spawn("recv");
    let mut send_out = std::io::BufReader::new(send.stdout.take().unwrap());
    let mut recv_out = std::io::BufReader::new(recv.stdout.take().unwrap());
    let mut line = String::new();
    send_out.read_line(&mut line).unwrap();
    writeln!(recv.stdin.as_mut().unwrap(), "{}", line.trim_end()).unwrap();
    line.clear();
    recv_out.read_line(&mut line).unwrap();
    writeln!(send.stdin.as_mut().unwrap(), "{}", line.trim_end()).unwrap();
    let report = |out: &mut dyn std::io::BufRead| {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        (!line.is_empty()).then(|| Report::parse(&line))
    };
    let recv_report = report(&mut recv_out);
    let send_report = recv_report.as_ref().and_then(|_| report(&mut send_out));
    for mut child in [send, recv] {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (Some(send_report), Some(recv_report)) = (send_report, recv_report) else {
        panic!("an end stopped with no report");
    };
    Row {
        send: send_report,
        recv: recv_report,
        load,
    }
}

/// The load average of the machine.
fn load() -> String {
    if let Ok(s) = std::fs::read_to_string("/proc/loadavg") {
        return s.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
    }
    Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .trim_matches(['{', '}', ' '])
                .to_string()
        })
        .unwrap_or_default()
}

/// The user and system CPU seconds of this process.
fn cpu() -> (f64, f64) {
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        // Fields 14 and 15 (utime, stime) in clock ticks of 1/100 s.
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let v: Vec<&str> = rest.split_whitespace().collect();
        let tick = |i: usize| v[i].parse::<f64>().unwrap() / 100.0;
        return (tick(11), tick(12));
    }
    // macOS: ps gives user and total CPU time in 1/100 s.
    let out = Command::new("ps")
        .args(["-o", "utime=,time=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout).to_string();
    let secs = |t: &str| {
        t.split(':')
            .fold(0.0, |acc, part| acc * 60.0 + part.parse::<f64>().unwrap())
    };
    let v: Vec<&str> = out.split_whitespace().collect();
    let (user, total) = (secs(v[0]), secs(v[1]));
    (user, total - user)
}

/// One way to move datagrams: the plain socket or the batched one.
enum Socket {
    Plain(tokio::net::UdpSocket, Vec<Vec<u8>>, u64, u64, u64, u64),
    Batched(udp::Socket, Vec<udp::Buf>),
}

impl Socket {
    fn bind(batched: bool) -> Socket {
        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        if batched {
            let s = udp::Socket::bind(addr).unwrap();
            let _ = s.set_buffer_sizes(8 << 20, 8 << 20);
            let bufs = s.bufs(BATCH);
            Socket::Batched(s, bufs)
        } else {
            let std = std::net::UdpSocket::bind(addr).unwrap();
            std.set_nonblocking(true).unwrap();
            let s = tokio::net::UdpSocket::from_std(std).unwrap();
            Socket::Plain(s, vec![vec![0; 2048]; BATCH], 0, 0, 0, 0)
        }
    }

    fn local(&self) -> SocketAddr {
        match self {
            Socket::Plain(s, ..) => s.local_addr().unwrap(),
            Socket::Batched(s, _) => s.local_addr(),
        }
    }

    async fn send(&mut self, out: &[str0m::net::Transmit]) {
        match self {
            Socket::Plain(s, _, calls, sent, ..) => {
                for t in out {
                    loop {
                        s.writable().await.unwrap();
                        match s.try_send_to(&t.contents, t.destination) {
                            Ok(_) => break,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(e) => panic!("send: {e}"),
                        }
                    }
                    *calls += 1;
                    *sent += 1;
                }
            }
            Socket::Batched(s, _) => {
                let transmits: Vec<_> = out
                    .iter()
                    .map(|t| udp::Transmit {
                        to: t.destination,
                        bytes: &t.contents,
                    })
                    .collect();
                s.send_batch(&transmits).await.unwrap();
            }
        }
    }

    /// Waits for datagrams and gives each to `f` as (from, to, bytes).
    async fn recv(&mut self, f: &mut dyn FnMut(SocketAddr, SocketAddr, &[u8])) {
        match self {
            Socket::Plain(s, bufs, _, _, calls, got) => {
                s.readable().await.unwrap();
                let local = s.local_addr().unwrap();
                let mut n = 0;
                let mut lens = vec![];
                for buf in bufs.iter_mut() {
                    match s.try_recv_from(buf) {
                        Ok((len, from)) => {
                            *calls += 1;
                            lens.push((len, from));
                            n += 1;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("receive: {e}"),
                    }
                }
                *got += n;
                for (buf, (len, from)) in bufs.iter().zip(lens) {
                    f(from, local, &buf[..len]);
                }
            }
            Socket::Batched(s, bufs) => {
                for r in s.recv_batch(bufs).await.unwrap() {
                    f(r.from, r.to, r.bytes(bufs));
                }
            }
        }
    }

    /// (calls out, datagrams out, calls in, datagrams in).
    fn counts(&self) -> (u64, u64, u64, u64) {
        match self {
            Socket::Plain(_, _, a, b, c, d) => (*a, *b, *c, *d),
            Socket::Batched(s, _) => {
                let c = s.counts();
                (c.send_calls, c.sent, c.recv_calls, c.received)
            }
        }
    }
}

/// One end of the line, in a child process: prints the offer or the answer,
/// then the report.
fn end(a: &Args, sender: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(run_end(a, sender));
}

async fn run_end(a: &Args, sender: bool) {
    let mut socket = Socket::bind(a.batched);
    let local = socket.local();
    let mut rtc = RtcConfig::new()
        .set_sctp_zero_checksum(a.zero_checksum)
        .set_sctp_max_buffered_amount(IN_FLIGHT)
        .set_mtu(a.mtu..=usize::MAX)
        .build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());

    let stdin = std::io::stdin();
    let mut line = String::new();
    let mut channel: Option<ChannelId> = None;
    if sender {
        let mut change = rtc.sdp_api();
        channel = Some(change.add_channel("line".into()));
        let (offer, pending) = change.apply().unwrap();
        println!("{}", offer.to_sdp_string().replace("\r\n", "|"));
        stdin.lock().read_line(&mut line).unwrap();
        let answer = SdpAnswer::from_sdp_string(&line.trim_end().replace('|', "\r\n")).unwrap();
        rtc.sdp_api().accept_answer(pending, answer).unwrap();
    } else {
        stdin.lock().read_line(&mut line).unwrap();
        let offer = SdpOffer::from_sdp_string(&line.trim_end().replace('|', "\r\n")).unwrap();
        let answer = rtc.sdp_api().accept_offer(offer).unwrap();
        println!("{}", answer.to_sdp_string().replace("\r\n", "|"));
    }
    std::io::stdout().flush().unwrap();
    // Stop when the parent goes away (it closes our stdin).
    std::thread::spawn(|| {
        let mut rest = String::new();
        while std::io::stdin().read_line(&mut rest).is_ok_and(|n| n > 0) {}
        std::process::exit(0);
    });

    let total = (a.mib * 1024 * 1024) as u64;
    let message = vec![0x5a; MESSAGE];
    let mut e = End {
        rtc,
        out: vec![],
        channel,
        open: false,
        moved: 0,
        start: None,
    };
    let mut reported = false;
    loop {
        let timeout = e.drain();
        if !e.out.is_empty() {
            socket.send(&e.out).await;
            for t in e.out.drain(..) {
                e.rtc.recycle(t);
            }
        }

        let done = if sender {
            let mut wrote = false;
            if e.open
                && let Some(mut ch) = e.channel.and_then(|id| e.rtc.channel(id))
            {
                while e.moved < total && ch.buffered_amount() + MESSAGE <= IN_FLIGHT {
                    e.start.get_or_insert_with(|| (Instant::now(), cpu()));
                    if !ch.write(true, &message).unwrap() {
                        break;
                    }
                    e.moved += MESSAGE as u64;
                    wrote = true;
                }
                if wrote {
                    continue;
                }
                e.moved >= total && ch.buffered_amount() == 0
            } else {
                false
            }
        } else {
            e.moved >= total
        };
        if done && !reported {
            // The receiver goes on after this, so its last SACKs reach the
            // sender; the parent stops both.
            reported = true;
            let (t0, (u0, s0)) = e.start.unwrap();
            let (u1, s1) = cpu();
            let (calls_out, datagrams_out, calls_in, datagrams_in) = socket.counts();
            let r = Report {
                bytes: e.moved,
                secs: t0.elapsed().as_secs_f64(),
                cpu: (u1 - u0) + (s1 - s0),
                user: u1 - u0,
                sys: s1 - s0,
                calls_out,
                datagrams_out,
                calls_in,
                datagrams_in,
            };
            println!("{}", r.line());
            std::io::stdout().flush().unwrap();
        }

        // Wait for datagrams or the timeout. str0m wants its output taken
        // after each input, so the transmits of a whole batch go out together.
        let deadline = tokio::time::Instant::from_std(timeout.max(Instant::now()));
        let _ = tokio::time::timeout_at(
            deadline,
            socket.recv(&mut |from, to, bytes| {
                if let Ok(r) = Receive::new(Protocol::Udp, from, to, bytes) {
                    e.rtc
                        .handle_input(Input::Receive(Instant::now(), r))
                        .unwrap();
                    e.drain();
                }
            }),
        )
        .await;
        let now = Instant::now();
        if now >= timeout {
            e.rtc.handle_input(Input::Timeout(now)).unwrap();
        }
        assert!(e.rtc.is_alive(), "the line closed");
        // A safety net: no run should take this long.
        assert!(
            e.start
                .is_none_or(|(t0, _)| t0.elapsed() <= Duration::from_secs(600)),
            "the run took more than 10 minutes"
        );
    }
}

/// One end: its `Rtc`, and what came out of it.
struct End {
    rtc: Rtc,
    /// Datagrams to send.
    out: Vec<str0m::net::Transmit>,
    channel: Option<ChannelId>,
    open: bool,
    /// Bytes written (the sender) or taken in (the receiver).
    moved: u64,
    /// When the data started, and the CPU then.
    start: Option<(Instant, (f64, f64))>,
}

impl End {
    /// Takes everything str0m has to say, up to its next timeout.
    fn drain(&mut self) -> Instant {
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Timeout(t) => return t,
                Output::Transmit(t) => self.out.push(t),
                Output::Event(Event::ChannelOpen(id, _)) => {
                    self.open = true;
                    self.channel = Some(id);
                }
                Output::Event(Event::ChannelData(d)) => {
                    self.start.get_or_insert_with(|| (Instant::now(), cpu()));
                    self.moved += d.data.len() as u64;
                }
                Output::Event(_) => {}
            }
        }
    }
}
