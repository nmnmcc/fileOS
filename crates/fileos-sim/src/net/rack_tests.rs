// SPDX-License-Identifier: AGPL-3.0-only

//! RACK-TLP and pacing in our dcsctp fork (change 7 in vendor/dcsctp/FORK.md),
//! measured over the [`Net`] model.
//!
//! Each row runs in three modes:
//!
//! - `stock`: what dcsctp does with no settings: Reno, the 3-dupack rule and
//!   no pacing.
//! - `rack`: Reno and RACK-TLP (RFC 8985).
//! - `rack+pacing`: Reno, RACK-TLP and pacing. This is the fileOS default,
//!   which str0m-dc gives every association.
//!
//! A sender keeps 1 MiB of 64 KiB messages in its send buffer, as in
//! `congestion_tests`. The same row, mode and seed give the same outcome
//! every time. The whole matrix is behind `#[ignore]`:
//!
//! ```sh
//! cargo test -p fileos-sim --release -- --ignored --nocapture rack_matrix
//! ```

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use dcsctp::api::{
    Congestion, DcSctpSocket, LossDetection, Message, Options, PpId, SendOptions, SocketEvent,
    SocketTime, StreamId,
};

use super::{Bottleneck, Net, Path, PathId, PathStats};
use crate::sched::seed_thread;

const BULK: StreamId = StreamId(1);
/// WebRTC binary (RFC 8831).
const BINARY: PpId = PpId(53);
/// The bulk a sender keeps in its send buffer.
const BUFFER: usize = 1 << 20;
/// The size of a bulk message.
const MSG: usize = 64 << 10;

/// The congestion settings a row runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Stock,
    Rack,
    RackPacing,
}

impl Mode {
    const ALL: [Mode; 3] = [Mode::Stock, Mode::Rack, Mode::RackPacing];

    fn congestion(self) -> Congestion {
        match self {
            Mode::Stock => Congestion::default(),
            Mode::Rack => Congestion {
                loss_detection: LossDetection::Rack,
                ..Congestion::default()
            },
            Mode::RackPacing => Congestion::fileos(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Mode::Stock => "stock",
            Mode::Rack => "rack",
            Mode::RackPacing => "rack+pacing",
        }
    }
}

/// What the line is like.
#[derive(Debug, Clone, Copy)]
struct Row {
    /// Round-trip time, in milliseconds.
    rtt_ms: u64,
    /// The share of packets lost at random, each way.
    loss: f64,
    /// The share of packets held back for 2 ms, on the way to the receiver.
    reorder: f64,
    /// The bottleneck on the way to the receiver, in Mbit/s, or 0.
    rate_mbit: u64,
    /// The queue of the bottleneck, in milliseconds.
    queue_ms: u64,
    /// Virtual seconds the row runs at most.
    secs: u64,
    /// The row stops when the receiver has this many bytes, if not 0.
    total: u64,
    seed: u64,
}

impl Row {
    fn new(rtt_ms: u64) -> Self {
        Self {
            rtt_ms,
            loss: 0.0,
            reorder: 0.0,
            rate_mbit: 0,
            queue_ms: 0,
            secs: 10,
            total: 0,
            seed: 1,
        }
    }

    fn loss(self, percent: f64) -> Self {
        Self {
            loss: percent / 100.0,
            ..self
        }
    }

    fn reorder(self, percent: f64) -> Self {
        Self {
            reorder: percent / 100.0,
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

    fn secs(self, secs: u64) -> Self {
        Self { secs, ..self }
    }

    fn total(self, total: u64) -> Self {
        Self { total, ..self }
    }

    fn seed(self, seed: u64) -> Self {
        Self { seed, ..self }
    }

    fn name(&self) -> String {
        let mut name = format!("{} ms", self.rtt_ms);
        if self.loss > 0.0 {
            name += &format!(", loss {}%", self.loss * 100.0);
        }
        if self.reorder > 0.0 {
            name += &format!(", reorder {}%", self.reorder * 100.0);
        }
        if self.rate_mbit > 0 {
            name += &format!(", {} Mbit/{} ms", self.rate_mbit, self.queue_ms);
        }
        name
    }
}

/// What a run gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Outcome {
    /// Bulk bytes the receiver got.
    got: u64,
    /// Microseconds from the time the sender was up to the end.
    span: u64,
    /// Packets with retransmitted chunks (the metrics of the sender).
    rtx_packets: usize,
    /// The way to the receiver.
    path: PathStats,
    /// The longest time (in microseconds) with no bulk bytes in.
    longest_gap: u64,
    /// Errors and aborts the sockets gave.
    errors: Vec<String>,
}

impl Outcome {
    /// Megabytes (10^6 bytes) per second.
    fn mb_s(&self) -> f64 {
        if self.span == 0 {
            0.0
        } else {
            self.got as f64 / self.span as f64
        }
    }

    /// Packets of data that did not get to the receiver.
    fn drops(&self) -> u64 {
        self.path.lost()
    }

    fn cell(&self) -> String {
        format!("{:.2} ({}/{})", self.mb_s(), self.drops(), self.rtx_packets)
    }
}

/// Things in the queue of the [`Net`].
#[derive(Debug)]
enum Event {
    /// A packet gets to socket `to` (0 sends, 1 gets).
    Packet { to: usize, data: Bytes },
}

/// The microsecond at or after `time`, so a timer is never early.
fn micros(time: SocketTime) -> u64 {
    if time == SocketTime::infinite_future() {
        return u64::MAX;
    }
    let nanos = (time - SocketTime::zero()).as_nanos().div_ceil(1000);
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

/// One sender and one receiver.
struct Run {
    row: Row,
    net: Net<Event>,
    sockets: [Box<dyn DcSctpSocket>; 2],
    paths: [PathId; 2],
    up: Option<u64>,
    done: Option<u64>,
    got: u64,
    last_in: Option<u64>,
    longest_gap: u64,
    errors: Vec<String>,
}

impl Run {
    fn new(row: &Row, mode: Mode) -> Self {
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
            max_message_size: 16 << 20,
            congestion: mode.congestion(),
            ..Options::default()
        };
        let sockets = [
            dcsctp::new_socket("send", &options),
            dcsctp::new_socket("recv", &options),
        ];
        let paths = [
            net.add_path(Path {
                loss: row.loss,
                reorder: row.reorder,
                reorder_delay: 2000,
                bottleneck: line,
                ..Path::with_delay(half)
            }),
            net.add_path(Path {
                loss: row.loss,
                ..Path::with_delay(half)
            }),
        ];
        Self {
            row: *row,
            net,
            sockets,
            paths,
            up: None,
            done: None,
            got: 0,
            last_in: None,
            longest_gap: 0,
            errors: Vec::new(),
        }
    }

    /// Polls both sockets until neither has more to do.
    fn settle(&mut self) {
        let now = self.net.now();
        loop {
            let mut busy = false;
            for k in 0..2 {
                while let Some(event) = self.sockets[k].poll_event() {
                    busy = true;
                    self.event(k, now, event);
                }
                while let Some(message) = self.sockets[k].get_next_message() {
                    busy = true;
                    if k == 1 && message.stream_id == BULK {
                        self.got += message.payload.len() as u64;
                        if let Some(last) = self.last_in {
                            self.longest_gap = self.longest_gap.max(now - last);
                        }
                        self.last_in = Some(now);
                        if self.row.total > 0 && self.got >= self.row.total && self.done.is_none() {
                            self.done = Some(now);
                        }
                    }
                }
            }
            busy |= self.fill();
            if !busy {
                break;
            }
        }
    }

    fn event(&mut self, k: usize, now: u64, event: SocketEvent) {
        match event {
            SocketEvent::SendPacket(data) => {
                let len = data.len();
                let _ = self
                    .net
                    .send(self.paths[k], len, Event::Packet { to: k ^ 1, data });
            }
            SocketEvent::OnConnected() if k == 0 => self.up = Some(now),
            SocketEvent::OnAborted(kind, why) | SocketEvent::OnError(kind, why) => {
                self.errors.push(format!("{k} {now} {kind:?} {why}"));
            }
            _ => {}
        }
    }

    /// Keeps the send buffer full. Gives `true` when it sent.
    fn fill(&mut self) -> bool {
        if self.up.is_none() {
            return false;
        }
        let socket = &mut self.sockets[0];
        let mut sent = false;
        while socket.buffered_amount(BULK) + MSG <= BUFFER {
            let message = Message::new(BULK, BINARY, Bytes::from(vec![7_u8; MSG]));
            if socket.send(message, &SendOptions::default()).is_err() {
                break;
            }
            sent = true;
        }
        sent
    }

    fn advance(&mut self) {
        let now = SocketTime::zero() + Duration::from_micros(self.net.now());
        for socket in &mut self.sockets {
            socket.advance_time(now);
        }
    }

    fn go(mut self) -> Outcome {
        let end = self.row.secs * 1_000_000;
        self.sockets[0].connect();
        loop {
            self.settle();
            if self.done.is_some() {
                break;
            }
            let timer = self.sockets.iter().map(|s| micros(s.poll_timeout())).min();
            let limit = timer.unwrap_or(u64::MAX).min(end);
            match self.net.next_until(limit) {
                Some((_, Event::Packet { to, data })) => {
                    self.advance();
                    self.sockets[to].handle_input(data);
                }
                None if self.net.now() >= end => break,
                None => self.advance(),
            }
        }
        let now = self.net.now();
        let up = self.up.unwrap_or(now);
        Outcome {
            got: self.got,
            span: self.done.unwrap_or(now) - up,
            rtx_packets: self.sockets[0]
                .get_metrics()
                .map_or(0, |m| m.rtx_packets_count),
            path: self.net.stats(self.paths[0]),
            longest_gap: self.longest_gap,
            errors: self.errors,
        }
    }
}

fn run(row: &Row, mode: Mode) -> Outcome {
    Run::new(row, mode).go()
}

/// Runs every row in every mode on a few threads. Gives the outcomes in
/// the order of `rows`, then of [`Mode::ALL`].
fn runs(rows: &[Row], modes: &[Mode]) -> Vec<Vec<Outcome>> {
    let jobs = rows.len() * modes.len();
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
                    let out = run(&rows[job / modes.len()], modes[job % modes.len()]);
                    done.lock().expect("a run panicked")[job] = Some(out);
                }
            });
        }
    });
    let done: Vec<Outcome> = done
        .into_inner()
        .expect("a run panicked")
        .into_iter()
        .map(|o| o.expect("every run ran"))
        .collect();
    done.chunks(modes.len()).map(<[Outcome]>::to_vec).collect()
}

/// Stock dcsctp takes 1% reordering by 2 ms as loss and gets 0.57 MB/s
/// (`congestion_tests`). RACK waits a quarter of the round trip before it
/// takes a chunk as lost, so the receive window is the limit.
#[test]
fn one_percent_reordering_at_30_ms_reaches_20_mb_s() {
    let rows: Vec<Row> = (1..=2)
        .map(|seed| Row::new(30).reorder(1.0).secs(3).seed(seed))
        .collect();
    let modes = [Mode::Stock, Mode::RackPacing];
    for (row, outs) in rows.iter().zip(runs(&rows, &modes)) {
        let [stock, fileos] = outs.as_slice() else {
            unreachable!()
        };
        let line = format!(
            "{} seed {}: stock {}, rack+pacing {}",
            row.name(),
            row.seed,
            stock.cell(),
            fileos.cell()
        );
        println!("{line}");
        assert!(
            stock.errors.is_empty() && fileos.errors.is_empty(),
            "{line}"
        );
        assert!(fileos.path.held_back > 0 && fileos.drops() == 0, "{line}");
        assert!(stock.mb_s() < 2.0, "{line}");
        assert!(fileos.mb_s() >= 20.0, "{line}");
    }
}

/// On a line that drops packets (a full bottleneck queue, random loss and
/// some reordering), the fileOS default sends a lost chunk again about once:
/// fewer retransmitted packets than two for each packet the line dropped.
#[test]
#[ignore = "slow: 1 GiB over the model"]
fn no_retransmission_storm_on_a_1_gib_run() {
    let rows: Vec<Row> = (1..=2)
        .map(|seed| {
            Row::new(30)
                .loss(0.01)
                .reorder(0.1)
                .line(400, 15)
                .secs(600)
                .total(1 << 30)
                .seed(seed)
        })
        .collect();
    for (row, outs) in rows.iter().zip(runs(&rows, &[Mode::RackPacing])) {
        let out = &outs[0];
        let line = format!(
            "{} seed {}: {} MB in {:.1} s, {} drops, {} rtx packets, gap {} ms",
            row.name(),
            row.seed,
            out.got >> 20,
            out.span as f64 / 1e6,
            out.drops(),
            out.rtx_packets,
            out.longest_gap / 1000
        );
        println!("{line}");
        assert!(out.errors.is_empty(), "{line}");
        assert!(out.got >= 1 << 30, "{line}");
        assert!(out.drops() > 0, "{line}");
        assert!((out.rtx_packets as u64) < 2 * out.drops(), "{line}");
    }
}

/// The matrix of change 7 in vendor/dcsctp/FORK.md: each row in each mode,
/// with seeds 1 and 2, 10 s of virtual time. It prints a Markdown table:
/// MB/s, then (packets dropped / packets retransmitted).
#[test]
#[ignore = "slow: the whole RACK matrix"]
fn rack_matrix() {
    let mut lines = Vec::new();
    for rtt in [30, 100] {
        for loss in [0.0, 1.0] {
            for reorder in [0.01, 0.1, 1.0] {
                lines.push(Row::new(rtt).loss(loss).reorder(reorder));
            }
        }
        for (rate, queue) in [(100, 50), (400, 15)] {
            for loss in [0.0, 1.0] {
                lines.push(Row::new(rtt).loss(loss).line(rate, queue));
            }
            lines.push(Row::new(rtt).reorder(1.0).line(rate, queue));
        }
    }
    let rows: Vec<Row> = lines
        .iter()
        .flat_map(|row| [row.seed(1), row.seed(2)])
        .collect();
    let outs = runs(&rows, &Mode::ALL);
    let mut table = String::from("| Line | Seed |");
    for mode in Mode::ALL {
        table += &format!(" {} |", mode.name());
    }
    table += "\n|---|---|---|---|---|\n";
    for (row, outs) in rows.iter().zip(&outs) {
        table += &format!("| {} | {} |", row.name(), row.seed);
        for out in outs {
            assert!(out.errors.is_empty(), "{}: {:?}", row.name(), out.errors);
            table += &format!(" {} |", out.cell());
        }
        table += "\n";
    }
    println!("{table}");
    // The same row, mode and seed give the same outcome.
    let again = runs(&rows[..1], &Mode::ALL);
    assert_eq!(again[0], outs[0]);
}
