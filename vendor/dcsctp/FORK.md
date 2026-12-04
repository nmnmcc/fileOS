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
4. The socket is `Send`. The event sink that the socket, the send queue and
   the retransmission queue share was `Rc<RefCell<dyn EventSink>>`; it is now
   `Arc<Mutex<dyn EventSink>>`, and `EventSink` needs `Send` (`src/lib.rs`,
   `src/socket/*.rs`, `src/tx/send_queue.rs`,
   `src/tx/retransmission_queue.rs`). The socket time was
   `Rc<RefCell<SocketTime>>` and is now a plain `SocketTime` field. The
   callback of `ThresholdWatcher` needs `Send`. The `DcSctpSocket` trait needs
   `Send`, so `Box<dyn DcSctpSocket>` is `Send`. str0m checks that its `Rtc`
   is `Send`. The lock is never held across a call, so it is never taken
   twice. Test: `tests/send.rs` (`socket_is_send`).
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
