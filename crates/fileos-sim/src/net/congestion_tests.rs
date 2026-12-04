// SPDX-License-Identifier: AGPL-3.0-only

//! The congestion matrix: two dcsctp sockets talk over the [`Net`] model,
//! with no DTLS and no ICE, and a row says what the line is like.
//!
//! A sender keeps 1 MiB of 64 KiB messages in its send buffer on stream 1
//! (bulk). In rows with a ping, it also sends a 16-byte message on stream
//! 0 every 100 ms, and the test measures how long each one waits behind
//! the bulk. Every row gives the same [`Outcome`] for the same seed: the
//! model and dcsctp take all their random numbers from it.
//!
//! The fast rows run in `cargo test`. The whole matrix is slow, so it is
//! behind `#[ignore]`:
//!
//! ```sh
//! cargo test -p fileos-sim --release -- --ignored --nocapture matrix
//! ```
//!
//! # The baseline
//!
//! The tests run our dcsctp fork (vendor/dcsctp). It still has the RFC Reno
//! of stock dcsctp 0.1.18. Numbers measured with this harness (seeds 1, 2
//! and 3; 20 s of virtual time). Where no T3 timeout comes, stock 0.1.18
//! from crates.io gave the same numbers. The rows with a full bottleneck
//! queue changed a lot (see the T3 stall below); rows with burst loss or a
//! 200 ms round trip changed a little, as our fork undoes a T3 timeout
//! that was not needed:
//!
//! - 30 ms, 1% random loss: 0.47 to 0.52 MB/s. That is the Reno (Mathis)
//!   bound. 100 ms, 1%: 0.14 to 0.19 MB/s. 30 ms, 5%: 0.21 to 0.22 MB/s.
//! - A ping behind bulk at 30 ms and 1% loss, with the WFQ scheduler and no
//!   I-DATA (the browser case): p50 75 to 85 ms, p99 235 to 255 ms. With
//!   I-DATA: p50 25 ms, p99 45 to 55 ms.
//! - The T3 stall of stock dcsctp: after a T3 timeout in fast recovery,
//!   cwnd stayed at one MTU (`fast_recovery_exit_tsn` was not cleared). On
//!   a 100 Mbit line with a 50 ms queue at 30 ms, stock dcsctp got 0.2 MB/s,
//!   no bulk came in for more than 1 s at a time, and a ping waited 9 s
//!   (p50). Our fork leaves fast recovery on a T3 timeout: the same row
//!   gets 10.9 MB/s (10.4 MB/s in 10 s), the longest gap is 0.5 s, and a
//!   ping waits 43 ms (p50) and 556 ms (p99). At 100 ms it gets 7.0 MB/s
//!   (stock: 0.26), and at 400 Mbit with a 15 ms queue, 36.5 MB/s at 30 ms
//!   (stock: 0.35). The queue is now full, so a ping waits longer at the
//!   tail: p99 1.7 s at 100 ms (stock: 0.25 s, with almost no bulk). That
//!   is for the rate policy of our congestion control to fix.
//! - Reordering by 2 ms at 30 ms with no loss: 0.53 to 0.56 MB/s when 1%
//!   of packets come late. dcsctp takes reordering as loss.
//! - With no loss and no bottleneck, the receive window (5 MiB) is the
//!   limit: 131 MB/s at 30 ms.
//!
//! The numbers of every row are in the pull request that added this file
//! (stock 0.1.18) and in the pull request that moved it to our fork.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use dcsctp::api::{
    DcSctpSocket, Message, Options, PpId, SendOptions, SocketEvent, SocketTime, StreamId,
};

use super::{Bottleneck, Burst, Net, Path, PathStats};
use crate::sched::seed_thread;

const PING: StreamId = StreamId(0);
const BULK: StreamId = StreamId(1);
/// WebRTC binary (RFC 8831).
const BINARY: PpId = PpId(53);
/// The bulk a sender keeps in its send buffer.
const BUFFER: usize = 1 << 20;
const PING_EVERY: u64 = 100_000;

/// What the line is like, and what goes over it.
#[derive(Debug, Clone)]
struct Row {
    /// Round-trip time, in milliseconds.
    rtt_ms: u64,
    /// The share of packets lost at random, each way.
    loss: f64,
    /// Burst loss on the way to the receiver.
    burst: Option<Burst>,
    /// The share of packets held back for 2 ms, on the way to the receiver.
    reorder: f64,
    /// The bottleneck on the way to the receiver, in Mbit/s, or 0.
    rate_mbit: u64,
    /// The queue of the bottleneck, in milliseconds.
    queue_ms: u64,
    /// How many flows (pairs of sockets) share the line. Flow `i` starts
    /// `i` seconds after the first, so it meets a line that is in use.
    flows: usize,
    /// Virtual seconds the row runs.
    secs: u64,
    /// The row stops when every flow has this many bytes, if not 0.
    total: u64,
    /// The size of a bulk message.
    msg: usize,
    /// A small message on stream 0 every 100 ms, on the first flow.
    ping: bool,
    /// I-DATA (RFC 8260 message interleaving).
    idata: bool,
    seed: u64,
}

impl Row {
    fn new(rtt_ms: u64) -> Self {
        Self {
            rtt_ms,
            loss: 0.0,
            burst: None,
            reorder: 0.0,
            rate_mbit: 0,
            queue_ms: 50,
            flows: 1,
            secs: 20,
            total: 0,
            msg: 64 << 10,
            ping: false,
            idata: false,
            seed: 1,
        }
    }

    fn loss(self, percent: f64) -> Self {
        Self {
            loss: percent / 100.0,
            ..self
        }
    }

    fn line(self, rate_mbit: u64, queue_ms: u64) -> Self {
        Self {
            rate_mbit,
            queue_ms,
            ..self
        }
    }

    fn reorder(self, percent: f64) -> Self {
        Self {
            reorder: percent / 100.0,
            ..self
        }
    }

    fn burst(self, burst: Burst) -> Self {
        Self {
            burst: Some(burst),
            ..self
        }
    }

    fn ping(self) -> Self {
        Self { ping: true, ..self }
    }

    fn idata(self) -> Self {
        Self {
            idata: true,
            ..self
        }
    }

    fn flows(self, flows: usize) -> Self {
        Self { flows, ..self }
    }

    fn secs(self, secs: u64) -> Self {
        Self { secs, ..self }
    }

    fn total(self, total: u64) -> Self {
        Self { total, ..self }
    }

    fn seed(self, seed: u64) -> Self {
        Self { seed, ..self }
    }

    /// A short name for the printed table.
    fn name(&self) -> String {
        let mut name = format!("{}ms loss={}%", self.rtt_ms, self.loss * 100.0);
        if self.rate_mbit > 0 {
            name += &format!(" {}Mbit/{}ms", self.rate_mbit, self.queue_ms);
        }
        if self.reorder > 0.0 {
            name += &format!(" reorder={}%", self.reorder * 100.0);
        }
        if let Some(b) = self.burst {
            name += &format!(" burst={:.0}pk", 1.0 / b.stop);
        }
        if self.flows > 1 {
            name += &format!(" flows={}", self.flows);
        }
        if self.ping {
            name += " ping";
        }
        if self.idata {
            name += " idata";
        }
        name + &format!(" seed={}", self.seed)
    }
}

/// What one flow got.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Flow {
    /// Bulk bytes the receiver got.
    got: u64,
    /// Microseconds from the time the flow was up to the end.
    span: u64,
    /// Packets the sender sent, and the most bytes in one.
    packets: u64,
    max_packet: usize,
    /// Packets the receiver sent (SACKs and the rest), and the most bytes
    /// in one.
    packets_back: u64,
    max_packet_back: usize,
    /// From the metrics of the sender at the end.
    rtx_packets: usize,
    cwnd: usize,
    /// The longest time (in microseconds) with no bulk bytes in, after the
    /// first ones: a stall shows here.
    longest_gap: u64,
    /// The way to the receiver.
    path: PathStats,
}

impl Flow {
    /// Megabytes (10^6 bytes) per second.
    fn mb_s(&self) -> f64 {
        if self.span == 0 {
            0.0
        } else {
            self.got as f64 / self.span as f64
        }
    }
}

/// What a row gave. The same row and seed give the same one every time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Outcome {
    flows: Vec<Flow>,
    /// How long each ping waited, in microseconds, from short to long.
    pings: Vec<u64>,
    /// Errors and aborts the sockets gave.
    errors: Vec<String>,
}

impl Outcome {
    fn mb_s(&self) -> f64 {
        self.flows[0].mb_s()
    }

    /// The share `p` of pings waited this many milliseconds or less.
    fn ping_ms(&self, p: f64) -> f64 {
        if self.pings.is_empty() {
            return -1.0;
        }
        let i = ((self.pings.len() - 1) as f64 * p) as usize;
        self.pings[i] as f64 / 1000.0
    }

    /// Jain's fairness index of the flows: 1 is a fair share each.
    fn fairness(&self) -> f64 {
        let x: Vec<f64> = self.flows.iter().map(Flow::mb_s).collect();
        let sum: f64 = x.iter().sum();
        let squares: f64 = x.iter().map(|v| v * v).sum();
        if squares == 0.0 {
            0.0
        } else {
            sum * sum / (x.len() as f64 * squares)
        }
    }

    fn line(&self, row: &Row) -> String {
        let mut line = format!("{:<44}", row.name());
        for (i, f) in self.flows.iter().enumerate() {
            line += &format!(
                " | f{i} {:>7.3} MB/s rtx {:>5} lost {:>5} cwnd {:>7} gap {:>6.0}ms",
                f.mb_s(),
                f.rtx_packets,
                f.path.lost(),
                f.cwnd,
                f.longest_gap as f64 / 1000.0,
            );
        }
        if self.flows.len() > 1 {
            line += &format!(" | jain {:.3}", self.fairness());
        }
        if !self.pings.is_empty() {
            line += &format!(
                " | ping p50 {:.0} p99 {:.0} max {:.0} ms",
                self.ping_ms(0.5),
                self.ping_ms(0.99),
                self.ping_ms(1.0)
            );
        }
        if !self.errors.is_empty() {
            line += &format!(" | errors {:?}", self.errors);
        }
        line
    }
}

/// Things in the queue of the [`Net`].
#[derive(Debug)]
enum Event {
    /// A packet gets to socket `to`.
    Packet { to: usize, data: Bytes },
    /// Time to send a ping on the first flow.
    Ping,
    /// Time for flow `i` to start.
    Connect(usize),
}

/// The time of the sockets at `us` microseconds.
fn socket_time(us: u64) -> SocketTime {
    SocketTime::zero() + Duration::from_micros(us)
}

/// The time between the starts of two flows, in microseconds.
const START_GAP: u64 = 1_000_000;

/// The microsecond at or after `time`, so a timer is never early.
fn micros(time: SocketTime) -> u64 {
    if time == SocketTime::infinite_future() {
        return u64::MAX;
    }
    let nanos = (time - SocketTime::zero()).as_nanos().div_ceil(1000);
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

/// The sockets and what the run has seen so far. Socket `2 * i` sends flow
/// `i`, and socket `2 * i + 1` gets it.
struct Run {
    row: Row,
    net: Net<Event>,
    sockets: Vec<Box<dyn DcSctpSocket>>,
    /// For each socket, the path its packets take.
    paths: Vec<super::PathId>,
    flows: Vec<Flow>,
    /// For each flow: the time it was up, and the time it had `total`.
    up: Vec<Option<u64>>,
    done: Vec<Option<u64>>,
    /// Bulk bytes given to each sender.
    queued: Vec<u64>,
    /// For each flow, the last time bulk bytes came in.
    last_in: Vec<Option<u64>>,
    next_ping: u64,
    ping_sent: Vec<u64>,
    pings: Vec<u64>,
    errors: Vec<String>,
}

impl Run {
    fn new(row: &Row) -> Self {
        // dcsctp draws its verification tags and first TSNs from fastrand.
        seed_thread(row.seed);
        let mut net = Net::new(row.seed);
        let line = (row.rate_mbit > 0)
            .then(|| net.add_bottleneck(Bottleneck::mbit(row.rate_mbit, row.queue_ms)));
        let half = row.rtt_ms * 500;
        let options = Options {
            max_receiver_window_buffer_size: 5 << 20,
            max_send_buffer_size: BUFFER * 2,
            per_stream_send_queue_limit: BUFFER * 2,
            enable_message_interleaving: row.idata,
            max_message_size: 16 << 20,
            ..Options::default()
        };
        let mut sockets = Vec::new();
        let mut paths = Vec::new();
        for i in 0..row.flows {
            sockets.push(dcsctp::new_socket(&format!("send{i}"), &options));
            sockets.push(dcsctp::new_socket(&format!("recv{i}"), &options));
            paths.push(net.add_path(Path {
                loss: row.loss,
                burst: row.burst,
                reorder: row.reorder,
                reorder_delay: 2000,
                bottleneck: line,
                ..Path::with_delay(half)
            }));
            paths.push(net.add_path(Path {
                loss: row.loss,
                ..Path::with_delay(half)
            }));
        }
        let n = row.flows;
        Self {
            row: row.clone(),
            net,
            sockets,
            paths,
            flows: vec![Flow::default(); n],
            up: vec![None; n],
            done: vec![None; n],
            queued: vec![0; n],
            last_in: vec![None; n],
            next_ping: 0,
            ping_sent: Vec::new(),
            pings: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// Polls every socket until none has more to do.
    fn settle(&mut self) {
        let now = self.net.now();
        loop {
            let mut busy = false;
            for k in 0..self.sockets.len() {
                while let Some(event) = self.sockets[k].poll_event() {
                    busy = true;
                    self.event(k, now, event);
                }
                while let Some(message) = self.sockets[k].get_next_message() {
                    busy = true;
                    self.message(k, now, &message);
                }
            }
            for i in 0..self.row.flows {
                busy |= self.fill(i);
            }
            if !busy {
                break;
            }
        }
    }

    fn event(&mut self, k: usize, now: u64, event: SocketEvent) {
        let flow = &mut self.flows[k / 2];
        match event {
            SocketEvent::SendPacket(data) => {
                if k.is_multiple_of(2) {
                    flow.packets += 1;
                    flow.max_packet = flow.max_packet.max(data.len());
                } else {
                    flow.packets_back += 1;
                    flow.max_packet_back = flow.max_packet_back.max(data.len());
                }
                let len = data.len();
                let _ = self
                    .net
                    .send(self.paths[k], len, Event::Packet { to: k ^ 1, data });
            }
            SocketEvent::OnConnected() if k.is_multiple_of(2) => {
                self.up[k / 2] = Some(now);
                if k == 0 && self.row.ping {
                    self.next_ping = now;
                    self.net.sched().at(now, Event::Ping);
                }
            }
            SocketEvent::OnAborted(kind, why) | SocketEvent::OnError(kind, why) => {
                self.errors.push(format!("{k} {now} {kind:?} {why}"));
            }
            _ => {}
        }
    }

    fn message(&mut self, k: usize, now: u64, message: &Message) {
        if k.is_multiple_of(2) {
            return;
        }
        let i = k / 2;
        if message.stream_id == PING {
            let id = u64::from_le_bytes(message.payload[..8].try_into().unwrap_or_default());
            if let Some(&sent) = self.ping_sent.get(id as usize) {
                self.pings.push(now - sent);
            }
        } else if message.stream_id == BULK {
            let flow = &mut self.flows[i];
            flow.got += message.payload.len() as u64;
            if let Some(last) = self.last_in[i] {
                flow.longest_gap = flow.longest_gap.max(now - last);
            }
            self.last_in[i] = Some(now);
            if self.row.total > 0 && flow.got >= self.row.total && self.done[i].is_none() {
                self.done[i] = Some(now);
            }
        }
    }

    /// Keeps the send buffer of flow `i` full. Gives `true` when it sent.
    fn fill(&mut self, i: usize) -> bool {
        if self.up[i].is_none() {
            return false;
        }
        let msg = self.row.msg;
        let socket = &mut self.sockets[2 * i];
        let mut sent = false;
        while socket.buffered_amount(BULK) + msg <= BUFFER
            && (self.row.total == 0 || self.queued[i] < self.row.total)
        {
            let message = Message::new(BULK, BINARY, Bytes::from(vec![7_u8; msg]));
            if socket.send(message, &SendOptions::default()).is_err() {
                break;
            }
            self.queued[i] += msg as u64;
            sent = true;
        }
        sent
    }

    fn ping(&mut self) {
        let now = self.net.now();
        let id = self.ping_sent.len() as u64;
        let mut payload = vec![0_u8; 16];
        payload[..8].copy_from_slice(&id.to_le_bytes());
        let message = Message::new(PING, BINARY, Bytes::from(payload));
        if self.sockets[0]
            .send(message, &SendOptions::default())
            .is_ok()
        {
            self.ping_sent.push(now);
        }
        self.next_ping = now + PING_EVERY;
        self.net.sched().at(self.next_ping, Event::Ping);
    }

    fn advance(&mut self) {
        let now = socket_time(self.net.now());
        for socket in &mut self.sockets {
            socket.advance_time(now);
        }
    }

    fn go(mut self) -> Outcome {
        let end = self.row.secs * 1_000_000;
        for i in 0..self.row.flows {
            self.net.sched().at(i as u64 * START_GAP, Event::Connect(i));
        }
        loop {
            self.settle();
            if self.done.iter().all(Option::is_some) {
                break;
            }
            let timer = self.sockets.iter().map(|s| micros(s.poll_timeout())).min();
            let limit = timer.unwrap_or(u64::MAX).min(end);
            match self.net.next_until(limit) {
                Some((_, event)) => {
                    self.advance();
                    match event {
                        Event::Packet { to, data } => self.sockets[to].handle_input(data),
                        Event::Ping => self.ping(),
                        Event::Connect(i) => self.sockets[2 * i].connect(),
                    }
                }
                None if self.net.now() >= end => break,
                None => self.advance(),
            }
        }
        let now = self.net.now();
        for (i, flow) in self.flows.iter_mut().enumerate() {
            let up = self.up[i].unwrap_or(now);
            flow.span = self.done[i].unwrap_or(now) - up;
            if let Some(m) = self.sockets[2 * i].get_metrics() {
                flow.rtx_packets = m.rtx_packets_count;
                flow.cwnd = m.cwnd_bytes;
            }
            flow.path = self.net.stats(self.paths[2 * i]);
        }
        self.pings.sort_unstable();
        Outcome {
            flows: self.flows,
            pings: self.pings,
            errors: self.errors,
        }
    }
}

fn run(row: &Row) -> Outcome {
    Run::new(row).go()
}

/// Runs every row twice on a few threads, checks that both runs of a row
/// are the same, and prints one line for each row.
fn matrix(rows: &[Row]) -> Vec<Outcome> {
    let jobs = rows.len() * 2;
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<Outcome>>> = Mutex::new(vec![None; jobs]);
    let workers = thread::available_parallelism()
        .map_or(4, usize::from)
        .min(jobs);
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    if job >= jobs {
                        break;
                    }
                    let out = run(&rows[job / 2]);
                    done.lock().expect("a row panicked")[job] = Some(out);
                }
            });
        }
    });
    let mut done = done.into_inner().expect("a row panicked").into_iter();
    rows.iter()
        .map(|row| {
            let a = done.next().flatten().expect("every row ran");
            let b = done.next().flatten().expect("every row ran");
            println!("{}", a.line(row));
            assert_eq!(a, b, "{} gave two outcomes", row.name());
            a
        })
        .collect()
}

#[test]
fn reno_stays_at_the_mathis_bound_at_30ms_and_1_percent_loss() {
    let rows: Vec<Row> = (1..=3)
        .map(|seed| Row::new(30).loss(1.0).seed(seed))
        .collect();
    for (row, out) in rows.iter().zip(matrix(&rows)) {
        assert!(out.errors.is_empty(), "{}", out.line(row));
        assert!((0.35..0.60).contains(&out.mb_s()), "{}", out.line(row));
        // The SACK always fits in one packet.
        assert!(out.flows[0].max_packet_back <= 1191, "{}", out.line(row));
    }
}

#[test]
fn wfq_keeps_a_ping_behind_bulk_near_95ms() {
    let row = Row::new(30).loss(1.0).ping();
    let out = matrix(std::slice::from_ref(&row)).remove(0);
    assert!(out.pings.len() > 150, "{}", out.line(&row));
    assert!(
        (60.0..140.0).contains(&out.ping_ms(0.5)),
        "{}",
        out.line(&row)
    );
    assert!(
        (150.0..400.0).contains(&out.ping_ms(0.99)),
        "{}",
        out.line(&row)
    );
}

/// The T3 stall of stock dcsctp: a full queue at the bottleneck gives a T3
/// timeout in fast recovery, and cwnd stayed at one MTU (0.2 MB/s). Our
/// fork (vendor/dcsctp, change 3 in its FORK.md) leaves fast recovery on
/// a T3 timeout, so the same row gets more than 10 MB/s.
#[test]
fn our_dcsctp_fork_does_not_stall_after_a_t3_on_a_full_bottleneck() {
    let row = Row::new(30).line(100, 50).secs(10);
    let out = matrix(std::slice::from_ref(&row)).remove(0);
    let flow = &out.flows[0];
    assert!(flow.path.dropped_queue > 0, "{}", out.line(&row));
    assert!(out.mb_s() >= 10.0, "{}", out.line(&row));
    assert!(flow.cwnd > 2 * 1191, "{}", out.line(&row));
}

#[test]
fn dcsctp_takes_reordering_as_loss() {
    let row = Row::new(30).reorder(1.0).secs(10);
    let out = matrix(std::slice::from_ref(&row)).remove(0);
    assert!(out.flows[0].path.lost() == 0, "{}", out.line(&row));
    assert!(out.flows[0].rtx_packets > 0, "{}", out.line(&row));
    assert!(out.mb_s() < 2.0, "{}", out.line(&row));
}

#[test]
fn two_flows_share_one_bottleneck() {
    let row = Row::new(30).line(10, 50).flows(2).secs(20);
    let out = matrix(std::slice::from_ref(&row)).remove(0);
    let total: f64 = out.flows.iter().map(Flow::mb_s).sum();
    // Both flows move, and together they do not go over the line.
    assert!(out.flows.iter().all(|f| f.got > 0), "{}", out.line(&row));
    assert!(total < 1.25, "{}", out.line(&row));
}

#[test]
fn every_part_of_the_model_gives_the_same_run_per_seed() {
    let row = Row::new(30)
        .loss(0.5)
        .burst(Burst::of(4.0, 0.005))
        .reorder(0.5)
        .line(20, 20)
        .flows(2)
        .ping()
        .secs(5);
    let a = run(&row);
    let b = thread::spawn({
        let row = row.clone();
        move || run(&row)
    })
    .join()
    .ok();
    assert_eq!(Some(&a), b.as_ref(), "{}", a.line(&row));
    let c = run(&row.clone().seed(2));
    assert_ne!(a, c, "another seed gives another run");
    let f = &a.flows[0].path;
    assert!(
        f.lost_random > 0 && f.lost_burst > 0 && f.held_back > 0,
        "{f:?}"
    );
}

/// The slow matrix: every line and loss the decision names, with three
/// seeds. In release it takes some minutes; in debug, much longer.
#[test]
#[ignore = "slow: the whole congestion matrix"]
fn matrix_of_lines_losses_and_rates() {
    let mut rows = Vec::new();
    for seed in 1..=3 {
        for rtt in [30, 100, 200] {
            for loss in [0.0, 1.0, 5.0] {
                rows.push(Row::new(rtt).loss(loss).seed(seed).total(256 << 20));
                for (rate, queue) in [(100, 50), (400, 15)] {
                    rows.push(Row::new(rtt).loss(loss).line(rate, queue).seed(seed));
                }
            }
            for reorder in [0.01, 0.1, 1.0] {
                rows.push(Row::new(rtt).reorder(reorder).seed(seed).total(256 << 20));
            }
            rows.push(Row::new(rtt).loss(1.0).ping().seed(seed));
            rows.push(Row::new(rtt).loss(1.0).ping().idata().seed(seed));
            rows.push(Row::new(rtt).line(100, 50).ping().seed(seed));
            rows.push(Row::new(rtt).burst(Burst::of(8.0, 0.01)).seed(seed));
            rows.push(Row::new(rtt).line(100, 50).flows(2).seed(seed));
        }
    }
    let _ = matrix(&rows);
}
