<!-- SPDX-License-Identifier: Apache-2.0 -->

# The fileOS fork of dcsctp

This folder is our own fork of dcsctp, the Rust SCTP for WebRTC data channels
from the Google WebRTC team. fileOS owns this fork. We do not send changes
upstream.

- Upstream: <https://github.com/webrtc/dcsctp>
- Started from: the crates.io package `dcsctp` 0.1.18 (SHA-256 of the
  `.crate` file
  `4dfcd59db998bb8dfba4238b5c71390a52389714b1d108a9f8cfb163dca671de`), made
  from upstream commit `7f0984aec82d98539b25d0c7a774cca6d1405bd2`.
- License: Apache-2.0, the same as upstream. `LICENSE` and `AUTHORS` are the
  upstream files. Upstream source files keep their headers. New files have an
  `SPDX-License-Identifier: Apache-2.0` header. Where we added or changed
  code in an upstream file, a comment that starts with `fileOS fork:` says so.

## What we left out of the package

- `build.rs`, `src/ffi.rs`, the `cxx` feature and the `staticlib` crate type:
  the C++ bridge. fileOS uses the Rust API only, and builds no code in
  `build.rs`.
- `examples/` (a C++ example), `.github/`, `.clang-format`, `Cargo.lock`,
  `Cargo.toml.orig`, `.cargo_vcs_info.json` and `rust-toolchain.toml`. The
  fileOS workspace gives the toolchain and the lock file.
- `AGENTS.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `SECURITY.md`: they
  are for the upstream project. Report problems in this fork to fileOS.

## Changes

1. `Cargo.toml` is ours. It keeps the package name, version, license and
   lints of upstream. Its dependencies come from `[workspace.dependencies]` in
   the fileOS root `Cargo.toml`, with the same features as upstream.
2. No hex dump of every packet. Upstream `log_packet` wrote each sent and
   received packet as hex at info level, even with no logger, and that was
   most of the CPU time in our runs. We took the upstream commit
   `47da144588680d084d8b3774320d5ac791fbf2be` ("Stop logging packets and
   socket events", 2026-11-16, after 0.1.18) as it is. It also adds its line
   to `CHANGELOG.md`.
3. Leave Fast Recovery when T3-rtx expires
   (`RetransmissionQueue::handle_timeout` in `src/tx/retransmission_queue.rs`).
   Upstream kept `fast_recovery_exit_tsn`, so after a T3 expiry during Fast
   Recovery, cwnd stayed at one MTU until the old exit point was acked. In our
   two-socket simulation with a 100 Mbit link, 30 ms and a 50 ms queue, that
   gave 0.22 MB/s; with the fix it gave 10.95 MB/s. TCP does the same on an
   RTO (RFC 5681 section 3.1, RFC 6582 section 4). The C++ dcsctp in browsers
   has the same code. Test: `a_t3_during_fast_recovery_lets_slow_start_grow`.
4. The socket is `Send` and `Sync`. The event sink that the socket, the send queue and
   the retransmission queue share was `Rc<RefCell<dyn EventSink>>`; it is now
   `Arc<Mutex<dyn EventSink>>`, and `EventSink` needs `Send` (`src/lib.rs`,
   `src/socket/*.rs`, `src/tx/send_queue.rs`,
   `src/tx/retransmission_queue.rs`). The socket time was
   `Rc<RefCell<SocketTime>>` and is now a plain `SocketTime` field. The
   callback of `ThresholdWatcher` needs `Send` and `Sync`. The `DcSctpSocket`
   trait needs `Send` and `Sync`, so `Box<dyn DcSctpSocket>` is `Send` and
   `Sync`. str0m checks that its `Rtc` is `Send` and `Sync` (upstream str0m's
   `rtc_is_send` test). The lock is never held across a call, so it is never
   taken twice. Test: `tests/send.rs` (`socket_is_send`).
5. Runs that give the same result for a seed, for fileos-sim.
   - The new `dcsctp::seed_thread_rng(seed)` (`src/lib.rs`) seeds the
     fastrand generator of the calling thread. Sockets take their
     verification tags, initial TSNs and tie-tags from it. Without a call,
     each thread has a random seed, as before.
   - The maps of streams are `BTreeMap` and `BTreeSet` in place of `HashMap`
     and `HashSet` (`src/tx/send_queue.rs`, `src/rx/reassembly_queue.rs`,
     `src/rx/traditional_reassembly_streams.rs`,
     `src/rx/interleaved_reassembly_streams.rs`). A `HashMap` has a random
     order in each run, and the send queue gave the streams of a stream reset
     request in that order.
   - Tests: `tests/seed.rs`.

6. Undo a spurious T3-rtx expiry
   (`RetransmissionQueue::maybe_undo_rto` in `src/tx/retransmission_queue.rs`).
   When T3-rtx expires, cwnd goes to one MTU and ssthresh to half of cwnd.
   If the round trip time only went up (the SACK was late, nothing was lost),
   congestion avoidance then needs one round trip for each MTU to get back.
   The peer reports each TSN that it gets again (RFC 9260, section 6.2). When
   the TSN that T3-rtx expired for is reported as many times as T3-rtx sent it
   again, every copy arrived, the first one too, so the expiry was spurious:
   cwnd and ssthresh go back to what they were. This is the undo of RFC 3708
   (D-SACK in TCP) for SCTP. A lost report only means no undo; any fast
   retransmit (real loss) stops the undo. The str0m test `data_channel_flood`
   (1 s of one-way delay that comes all at once) found it: 6022 of 10000
   writes went in before, 9612 after (more than 9000 is needed).

## Tests we added

All upstream tests are kept and pass (548 run, 2 are `#[ignore]` upstream).
Our tests:

- `a_t3_during_fast_recovery_lets_slow_start_grow` in
  `src/tx/retransmission_queue.rs` (change 3).
- `a_spurious_t3_is_undone_when_the_peer_reports_a_duplicate`,
  `a_t3_is_undone_when_every_copy_arrived` and
  `a_t3_is_not_undone_when_only_some_copies_arrived` in
  `src/tx/retransmission_queue.rs` (change 6).
- `tests/send.rs`: `socket_is_send` (change 4).
- `tests/seed.rs`: the same seed gives the same packets and the same stream
  reset (change 5).
- `tests/link.rs`: two sockets on a simulated line, with no DTLS.
  - `a_full_queue_at_30ms_and_100_mbit_moves_at_least_10_mb_per_s`: 20
    simulated seconds into a 100 Mbit bottleneck with a 50 ms queue. Upstream
    0.1.18 moves 0.22 MB/s here; this fork moves 10.95 MB/s.
  - `sack_always_fits_the_mtu`: a large window with every second packet lost
    and every packet sent twice. The SACKs report 20 gap blocks (the limit),
    and no packet is larger than the MTU (1191, 1200 and 512).
  - `the_same_seed_gives_the_same_run`: two streams, loss and a bottleneck.

The root `Cargo.toml` builds this crate with `opt-level = 1` in the dev
profile, as it builds other dependencies, so these tests take about one
second.

## Change 7: congestion control, RACK-TLP and pacing

The congestion control of a socket is now a policy that can be replaced,
and the socket can find loss with RACK-TLP (RFC 8985) and pace what it
sends. With no settings, dcsctp does what upstream does: Reno, the 3-dupack
rule and no pacing. str0m-dc gives every association the fileOS default:
Reno, RACK-TLP and pacing (`Congestion::fileos()`).

### The seam

- `Options::congestion` (`src/api/mod.rs`) is a `Congestion`: a policy, a
  `LossDetection` (`ThreeDupacks` or `Rack`) and an `Option<Pacing>`.
- The policy is the trait `CongestionControl` (`src/tx/congestion.rs`). The
  queue tells it of each SACK (`AckSample`: bytes acked, bytes in flight,
  RTT samples, delivered bytes, if the sender was limited by the
  application or by the window, if it is in fast recovery), of each loss
  (`LossEvent`), of each T3-rtx expiry (`TimeoutEvent`), of a spurious
  loss, and of each packet sent. It gives cwnd, how much may be sent now,
  and if it likes, a pacing rate. `state` and `restore` are for handover.
- `Reno` is the code that was in `RetransmissionQueue`, moved with no
  change. The test `the_reno_policy_gives_the_same_trace_as_before` runs
  two lines (loss and reordering at 30 ms; loss and an outage at 100 ms)
  for 10 s and checks a hash of every packet against the hash taken before
  the change: they are the same.
- The window is "fully used" (RFC 9260) when the bytes in flight were
  within one MTU of cwnd, as before, or when the pacer held back a packet
  that the window let go. Without this, a paced sender never filled the
  window and cwnd did not grow.

### RACK-TLP (`src/tx/rack.rs`, `src/tx/outstanding_data.rs`)

- A chunk is lost when a chunk sent after it was acked, and the RTT of
  that chunk and a reordering window have gone by. The window is
  `min_rtt / 4`, and never more than srtt. Until reordering is seen, it is
  0 in fast recovery and when three chunks are acked above a hole, so RACK
  is as fast as the 3-dupack rule then.
- When a loss was spurious, the window gets one `min_rtt / 4` larger (up to
  64 of them), and stays so for 16 loss recoveries.
- A spurious loss is found as for change 6: the peer reports each TSN it
  gets again as a duplicate. When every chunk that RACK took as lost in a
  recovery is reported as many times as it was sent again (or was acked
  before it was sent again), the cut of cwnd is undone, fast recovery ends,
  and the window grows.
- RTT samples (for RACK and pacing) come only from chunks sent once
  (Karn's rule), and only from the highest TSN a SACK reports.
- The tail loss probe: when no SACK comes for 2 srtt (and 200 ms more when
  one chunk is in flight; at least 2 ms), the queue sends new data, or the
  highest TSN again, before T3-rtx. Its SACK lets RACK find the lost tail.
  No probe is sent in fast recovery.
- One loss gets one cut of cwnd (RFC 8985, section 7.4). When a probe sent a
  chunk again and the peer does not report it twice, the probe repaired a
  loss: cwnd is cut, and the cut is a recovery for all that is in flight, so
  a loss RACK finds in it next does not cut again. When RACK finds a loss
  while a probe is out, the fast recovery for it ends the probe episode (as
  Linux does in `tcp_init_cwnd_reduction`), so the end of the episode does
  not cut a second time. A repair in the recovery after T3-rtx does not
  cut either: it is the same loss event. (Probes still go out in that
  recovery: with no probes then, `data_channel_flood` got 4348 writes in, not
  9406.)
- After a probe, T3-rtx runs again in full (RFC 8985, section 7.3), but it
  keeps its backoff (RFC 9260, rule E2): the new
  `Timer::restart_keeping_backoff` (`src/timer.rs`). `Timer::start` sets the
  backoff to 0. With `start`, in an outage each probe after an expiry put T3-rtx
  back to the base RTO, and with the default `max_retransmissions` (10)
  every outage of 10 s or more ended the association ("Too many
  retransmissions"). Now there is one probe after each expiry, and the
  expiries back off as without RACK. Test:
  `a_long_outage_keeps_the_t3_backoff` (outages of 5 to 59 s at 30 ms: no
  errors, and data goes again after the outage; in the last 58 s of a 59 s
  outage, 15 packets with RACK-TLP and 8 without).
- The timers of RACK and TLP are in `RetransmissionQueue::next_timeout`,
  and the socket handles them in `advance_time`.

What is not as in RFC 8985, and why:

- SCTP has no timestamps. RFC 8985 takes the ack of a retransmitted chunk
  as an ack of the first send when it comes sooner than `min_RTT`. When the
  RTT goes up, `min_RTT` is too small, and the ack of a first send was
  taken as the ack of the retransmission; every chunk sent in between then
  seemed lost. The str0m test `data_channel_flood` (the RTT goes from 0 to
  1 s at once) found it: 4306 of 10000 writes went in. So for a
  retransmitted chunk, RACK uses the time of the first send, and the time
  from then to the ack as its RTT. That is sure: a copy sent at that time or
  later came, and it can not have taken longer. Now 9405 writes go in.
- dcsctp (and so Chrome) reports at most 20 gap ack blocks, the lowest
  ones. A SACK with 20 blocks may leave out chunks the peer has. RACK marks
  no chunk above the last reported block of such a SACK, and takes no RTT
  sample from it.
- After a T3-rtx expiry, a loss that RACK finds before the TSN that was
  highest at the expiry is acked does not cut cwnd again (it is the same
  loss event). Without this, the exit point of a new fast recovery covered
  the whole backlog and cwnd stayed at 4 MTUs for seconds.

### Pacing (`src/tx/pacing.rs`)

A token bucket. The rate is `gain * cwnd / srtt` (`slow_start_gain` 2.0 in
slow start, `gain` 1.2 after, as Linux), or the rate of the policy. A packet
may go when the budget has one MTU. The burst is `burst_mtus` MTUs (2), or
1 ms of the rate if that is more. When the budget is short, the pacer sets
a timer to the microsecond it has one MTU again (always after now), and the
socket gives that time in `poll_timeout`: no busy loop. Fast retransmissions
and the tail loss probe do not wait for the pacer. Before the first RTT
sample there is no pacing.

### What else changed, and why

- `src/socket/mod.rs`: `advance_time` calls
  `RetransmissionQueue::handle_send_timers`.
- `src/tx/outstanding_data.rs`: `AckInfo::newly_acked` (each chunk acked,
  with its send time), the time each chunk was first sent, the RACK loss
  scan, and marking the tail for a probe. With RACK on, the 3-dupack
  marking (`nack_between_ack_blocks`) does not run.
- `Options` must stay `Clone`, so `Congestion` holds an
  `Arc<dyn CongestionPolicy>` that makes one `Box<dyn CongestionControl>`
  for each association, not a `Box` in the options.

### Tests

In `src/tx/retransmission_queue.rs`: `upstream_tests_pass_with_the_reno_policy`,
`rack_finds_a_lost_chunk_without_three_dupacks`,
`rack_does_not_take_reordering_for_loss`,
`no_rtt_sample_from_a_retransmitted_chunk`, `a_spurious_loss_is_undone`,
`a_real_loss_is_not_undone`, `a_tail_loss_probe_ends_a_tail_loss_before_t3`
and `pacing_spreads_a_window_over_the_rtt`. In `src/tx/congestion.rs`:
`the_reno_policy_gives_the_same_trace_as_before` and
`pacing_never_busy_loops` (four lines, both settings: every time a socket
asks to be woken, the time is after now) and
`a_long_outage_keeps_the_t3_backoff`. In `src/timer.rs`:
`restart_keeping_backoff_keeps_the_backoff`. Unit tests in `src/tx/rack.rs`
and `src/tx/pacing.rs`. All upstream tests pass with the default options,
and the 13 data channel tests of str0m-dc pass with the fileOS default.

### Numbers

`crates/fileos-sim/src/net/rack_tests.rs`, `rack_matrix`, in release, with
seeds 1 and 2, 10 s of virtual time each. One flow keeps 1 MiB of 64 KiB
messages in its send buffer; the receive window is 5 MiB. Reordering holds
a packet back by 2 ms. Each cell is MB/s, then (data packets the line
dropped / packets with retransmitted chunks). The rows with a bottleneck and
no loss or reordering draw no random numbers, so both seeds give the same.

| Line                               | Seed | stock             | rack              | rack+pacing       |
| ---------------------------------- | ---- | ----------------- | ----------------- | ----------------- |
| 30 ms, reorder 0.01%               | 1    | 11.27 (0/9)       | 123.11 (0/30)     | 148.72 (0/1)      |
| 30 ms, reorder 0.01%               | 2    | 4.69 (0/8)        | 114.36 (0/45)     | 148.06 (0/1)      |
| 30 ms, reorder 0.1%                | 1    | 1.53 (0/12)       | 136.41 (0/1)      | 144.93 (0/1)      |
| 30 ms, reorder 0.1%                | 2    | 1.90 (0/11)       | 137.28 (0/1)      | 144.88 (0/1)      |
| 30 ms, reorder 1%                  | 1    | 0.54 (0/34)       | 136.85 (0/1)      | 137.58 (0/2)      |
| 30 ms, reorder 1%                  | 2    | 0.54 (0/36)       | 136.92 (0/1)      | 138.40 (0/4)      |
| 30 ms, loss 1%, reorder 0.01%      | 1    | 0.50 (45/45)      | 0.46 (41/79)      | 0.50 (42/44)      |
| 30 ms, loss 1%, reorder 0.01%      | 2    | 0.49 (44/44)      | 0.45 (46/89)      | 0.42 (47/56)      |
| 30 ms, loss 1%, reorder 0.1%       | 1    | 0.45 (47/50)      | 0.48 (43/72)      | 0.51 (41/41)      |
| 30 ms, loss 1%, reorder 0.1%       | 2    | 0.49 (44/44)      | 0.47 (45/48)      | 0.43 (44/45)      |
| 30 ms, loss 1%, reorder 1%         | 1    | 0.35 (38/58)      | 0.47 (44/48)      | 0.49 (42/42)      |
| 30 ms, loss 1%, reorder 1%         | 2    | 0.34 (37/58)      | 0.47 (43/45)      | 0.42 (51/54)      |
| 30 ms, 100 Mbit/50 ms              | 1    | 10.37 (759/1316)  | 10.37 (759/1316)  | 10.31 (752/1099)  |
| 30 ms, 100 Mbit/50 ms              | 2    | 10.37 (759/1316)  | 10.37 (759/1316)  | 10.31 (752/1099)  |
| 30 ms, loss 1%, 100 Mbit/50 ms     | 1    | 0.55 (39/39)      | 0.45 (48/48)      | 0.43 (44/45)      |
| 30 ms, loss 1%, 100 Mbit/50 ms     | 2    | 0.49 (39/39)      | 0.46 (43/43)      | 0.43 (42/42)      |
| 30 ms, reorder 1%, 100 Mbit/50 ms  | 1    | 0.51 (0/37)       | 10.42 (594/1250)  | 10.27 (609/1062)  |
| 30 ms, reorder 1%, 100 Mbit/50 ms  | 2    | 0.50 (0/39)       | 10.37 (535/1176)  | 10.31 (573/1037)  |
| 30 ms, 400 Mbit/15 ms              | 1    | 29.33 (1613/3016) | 29.31 (1613/3021) | 29.69 (1693/2948) |
| 30 ms, 400 Mbit/15 ms              | 2    | 29.33 (1613/3016) | 29.31 (1613/3021) | 29.69 (1693/2948) |
| 30 ms, loss 1%, 400 Mbit/15 ms     | 1    | 0.55 (39/39)      | 0.45 (48/48)      | 0.44 (42/43)      |
| 30 ms, loss 1%, 400 Mbit/15 ms     | 2    | 0.49 (39/39)      | 0.47 (43/43)      | 0.47 (39/39)      |
| 30 ms, reorder 1%, 400 Mbit/15 ms  | 1    | 0.49 (0/37)       | 22.17 (764/2318)  | 22.90 (835/1786)  |
| 30 ms, reorder 1%, 400 Mbit/15 ms  | 2    | 0.52 (0/36)       | 22.77 (929/2410)  | 21.69 (570/1579)  |
| 100 ms, reorder 0.01%              | 1    | 7.72 (0/5)        | 32.73 (0/13)      | 20.29 (0/3)       |
| 100 ms, reorder 0.01%              | 2    | 2.10 (0/5)        | 32.11 (0/10)      | 40.02 (0/1)       |
| 100 ms, reorder 0.1%               | 1    | 0.36 (0/4)        | 33.94 (0/1)       | 39.89 (0/1)       |
| 100 ms, reorder 0.1%               | 2    | 0.35 (0/4)        | 33.70 (0/1)       | 39.82 (0/1)       |
| 100 ms, reorder 1%                 | 1    | 0.17 (0/11)       | 32.90 (0/1)       | 39.62 (0/0)       |
| 100 ms, reorder 1%                 | 2    | 0.17 (0/12)       | 33.03 (0/1)       | 38.89 (0/7)       |
| 100 ms, loss 1%, reorder 0.01%     | 1    | 0.15 (13/13)      | 0.15 (14/25)      | 0.16 (13/13)      |
| 100 ms, loss 1%, reorder 0.01%     | 2    | 0.13 (15/15)      | 0.13 (14/27)      | 0.12 (14/17)      |
| 100 ms, loss 1%, reorder 0.1%      | 1    | 0.13 (15/15)      | 0.15 (14/25)      | 0.17 (11/12)      |
| 100 ms, loss 1%, reorder 0.1%      | 2    | 0.13 (15/15)      | 0.13 (12/15)      | 0.13 (13/14)      |
| 100 ms, loss 1%, reorder 1%        | 1    | 0.10 (12/20)      | 0.15 (10/13)      | 0.15 (11/12)      |
| 100 ms, loss 1%, reorder 1%        | 2    | 0.10 (12/18)      | 0.13 (16/16)      | 0.16 (10/11)      |
| 100 ms, 100 Mbit/50 ms             | 1    | 5.62 (1422/2607)  | 5.62 (1422/2608)  | 5.50 (1404/2423)  |
| 100 ms, 100 Mbit/50 ms             | 2    | 5.62 (1422/2607)  | 5.62 (1422/2608)  | 5.50 (1404/2423)  |
| 100 ms, loss 1%, 100 Mbit/50 ms    | 1    | 0.17 (13/13)      | 0.15 (15/14)      | 0.13 (14/15)      |
| 100 ms, loss 1%, 100 Mbit/50 ms    | 2    | 0.14 (11/11)      | 0.13 (12/12)      | 0.13 (14/14)      |
| 100 ms, reorder 1%, 100 Mbit/50 ms | 1    | 0.17 (0/12)       | 4.98 (1092/2358)  | 5.28 (1170/2205)  |
| 100 ms, reorder 1%, 100 Mbit/50 ms | 2    | 0.15 (0/13)       | 5.14 (1201/2491)  | 4.97 (1086/2116)  |
| 100 ms, 400 Mbit/15 ms             | 1    | 6.77 (752/1341)   | 6.77 (752/1335)   | 9.41 (634/1421)   |
| 100 ms, 400 Mbit/15 ms             | 2    | 6.77 (752/1341)   | 6.77 (752/1335)   | 9.41 (634/1421)   |
| 100 ms, loss 1%, 400 Mbit/15 ms    | 1    | 0.17 (13/13)      | 0.15 (15/14)      | 0.13 (14/14)      |
| 100 ms, loss 1%, 400 Mbit/15 ms    | 2    | 0.14 (11/11)      | 0.13 (12/12)      | 0.13 (14/14)      |
| 100 ms, reorder 1%, 400 Mbit/15 ms | 1    | 0.17 (0/11)       | 8.88 (294/856)    | 9.50 (378/1058)   |
| 100 ms, reorder 1%, 400 Mbit/15 ms | 2    | 0.17 (0/11)       | 6.55 (152/305)    | 9.80 (244/457)    |

What the numbers say:

- Reordering: stock takes it as loss and gets 0.17 to 11 MB/s. RACK gets
  the receive window: 114 to 137 MB/s at 30 ms and 32 to 34 MB/s at 100 ms
  (5 MiB per round trip is about 50 MB/s at 100 ms). With pacing, 138 to
  149 MB/s at 30 ms and about 40 MB/s at 100 ms, with one exception: 100 ms
  and 0.01% with seed 1 got 20 MB/s.
- 1% random loss: all three are at the Reno bound (about 0.45 MB/s at 30 ms
  and 0.15 MB/s at 100 ms). RACK without pacing sends more chunks again than
  were lost (up to 89 for 46): its window is 0 before reordering is seen.
  With pacing it is near one for one.
- A full bottleneck queue: about the same as stock. At 100 ms and 400 Mbit
  with a 15 ms queue, pacing gets 9.4 MB/s (stock 6.8). At 30 ms and
  100 Mbit, pacing sends 1099 packets again for 752 drops (stock 1316 for
  759). The rate is still Reno's: a full queue drops packets in each cycle.
- Reordering and a bottleneck: stock gets 0.15 to 0.52 MB/s, RACK 5 to
  23 MB/s.

`one_percent_reordering_at_30_ms_reaches_20_mb_s` (3 s, seeds 1 and 2, in
`cargo test`): stock 0.58 and 0.56 MB/s, the fileOS default 116 and 119 MB/s.

`no_retransmission_storm_on_a_1_gib_run` (`#[ignore]`, release): 1 GiB at
30 ms, 0.01% loss, 0.1% reordering, 400 Mbit with a 15 ms queue, the fileOS
default. Seed 1: 201 s, 1667 drops, 3088 packets sent again (1.85 for each
drop). Seed 2: 221 s, 104 drops, 108 packets sent again. The test asks for
fewer than 2 for each drop.

## Change 8: CRC32C with the CRC instruction of the CPU

`src/packet/crc32c.rs` takes the checksum from the `crc32c` crate (0.6.9,
MIT OR Apache-2.0). It uses the CRC32C instruction of the CPU (SSE 4.2 on
x86-64, the CRC extension on ARMv8) and a table in software where there is
none. Upstream computed it with its own slice-by-8 table. The `Crc32c` type
and its use in `src/packet/sctp_packet.rs` are the same as before.

Tests (`src/packet/crc32c.rs`):

- `crc32c_gives_the_same_checksums_as_before`: the five vectors of RFC 3720
  (appendix B.4), and 2000 random packets of 0 to 9000 bytes, in one piece
  and in three pieces (as a received packet is checked), against the
  upstream table code. That code is kept in the test module (`mod old`).
- The upstream tests of the file (`test_table_0`, `test_crc32c_vectors`,
  `test_vs_reference`) run as before; `test_table_0` and
  `test_vs_reference` use the old table in `mod old`.
- The whole suite passes (552 run, 2 `#[ignore]` upstream), and so do the
  str0m fork's tests on it.

What it saves: CPU seconds for each GB that a data channel moves, between
two str0m-dc ends in two processes over loopback, 1 GiB each run, the
plain socket (one system call for each datagram), str0m's datagram size
of 1150 bytes, 64 KiB messages, 4 MiB in flight
(`crates/fileos-net/benches/line.rs`). The rows took turns, so a change of
load hit both alike. The machine was not quiet: other work ran on it all
the time; the load is given.

| machine (load)                                                                | upstream table: send, receive       | `crc32c`: send, receive             | change (median) |
| ----------------------------------------------------------------------------- | ----------------------------------- | ----------------------------------- | --------------- |
| Linux 7.2 (OrbStack VM, Apple M5 Pro), lo MTU 1500, offloads off (host 24-41) | 2.37, 2.65, 2.13 / 2.40, 2.70, 2.16 | 2.36, 1.85, 2.18 / 2.38, 1.89, 2.23 | -8 %, -7 %      |
| the same, 5 runs (host load 95-174)                                           | median 3.77 / 3.82                  | median 3.27 / 3.35                  | -13 %, -12 %    |
| macOS 27.2, Apple M5 Pro, lo0 (load 6-10)                                     | 6.56, 6.80, 6.57 / 5.71, 5.92, 5.72 | 6.26, 7.15, 6.22 / 5.41, 6.31, 5.37 | -5 %, -5 %      |

On macOS the system calls are most of the cost (about 80 % of the CPU is
system time), so the share of the CRC is smaller there. All runs and the
other steps (batched UDP, zero checksum) are in the pull request that made
this change.
