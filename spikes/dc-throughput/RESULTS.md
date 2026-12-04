# Spike S2: how fast str0m data channels are

This is design test 2 of `dev/selfhost` (draft PR #57). This branch is never
merged. Its draft pull request is the record of what was measured.

## Short answer

- **No loss and no reordering:** str0m and sctp-proto get close to
  window ÷ round trip. On Linux with a 4 MiB window at 30 ms that is 107 MB/s.
- **CPU:** a data channel costs about **7 to 10 times** the CPU of rustls on
  TCP when TCP sends packets of the same size (MSS 1448), on Linux and on
  macOS (section 1). The cost is the work for each 1.2 KB datagram (a system
  call, DTLS and SCTP), **not the crypto**: RustCrypto, aws-lc-rs and str0m's
  own provider all cost the same.
- **The absolute CPU numbers are too high.** The Mac had other work on it,
  and the same run gave anything from 6 to 14 s of CPU for each GB. Use the
  ratios, not the s/GB, and get numbers for a NAS from the owner check.
- **Loss and reordering:** sctp-proto uses RFC 4960 Reno with a 1 s RTO.min,
  no pacing and no way to accept packets out of order. With 1 % loss it gets
  2 to 16 times less than Linux TCP on the same path: 0.4 MB/s at 30 ms and
  0.1 MB/s at 100 ms. 11 packets out of order in 100 000 (netem on `lo` does
  this) took a 4 MiB window at 30 ms from 107 MB/s down to 16 MB/s.
- **One line for everything is bad:** a 16-byte message on a second channel
  waits behind the bulk data. It waits 150–300 ms (p99) with no loss, 2–2.7 s
  behind a 100 Mbit/s bottleneck, and 3.7 s with 1 % loss. With a 4 MiB
  buffer and 1 % loss, new channels took more than 30 s to open.
- **A bug that ends the line:** with heavy loss, sctp-proto makes a SACK
  bigger than 2000 bytes. str0m then gives `BufferTooSmall(2001)` and the
  `Rtc` is dead. It is the same every time in the simulation (command below).
- **Browsers:** headless Chrome downloads 256 MiB from a node at 21–46 MB/s
  on the Mac. Headless Firefox gets 11–24 MB/s. Browser CPU is high: about
  35 s for each GB in Chrome and about 60 s for each GB in Firefox (on the
  busy Mac, so too high; see "Machines").

**Recommendation:** use data channels for requests, small files and the
browser. Do not move big content (video sync between nodes) over the same
`Rtc` as requests. Give content its own `Rtc`, or better, its own transport
when a direct path exists (see "Recommendation").

## What was run

All code is in this folder. `cargo build --release` builds it, and it is
not part of the fileOS workspace.

| Part                     | What it is                                                                                                                                                                                                                             |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/dc.rs`              | A str0m peer on one UDP socket (non-blocking, `poll`). The receiver makes the offer and N channels, like a browser. The sender answers and writes 64 KiB messages round robin. Every message has a sequence number, and it is checked. |
| `src/relay.rs`           | A UDP relay that adds delay and loss (macOS has no netem). Each way gets half the round trip and the full loss chance. It can also add a bottleneck (rate and a tail-drop queue). Fixed seed: same loss pattern each time.             |
| `src/tls.rs`             | rustls 0.23 with ring on kernel TCP: TLS 1.3, AES-128-GCM (the same AEAD as the DTLS of the data channel). Self-signed certificate.                                                                                                    |
| `src/sim.rs`             | Both peers in one process on a clock we move ourselves: delay, loss, bottleneck. CPU time does not count, so this shows SCTP itself. This is the shape `fileos-sim` will use.                                                          |
| `src/browser.rs`, `web/` | A tiny HTTP server for the page and the SDP. The page makes the offer and the channels; the node sends 256 MiB; the page posts its numbers back.                                                                                       |
| `src/provider.rs`        | A str0m crypto provider with only RustCrypto (dimpl `rust-crypto`). See "Crypto".                                                                                                                                                      |
| `scripts/*.sh`           | The runs: `matrix.sh` (macOS and Linux), `linux.sh` (Linux in a container with netem), `sim.sh`, `hol.sh`, `browsers.sh`.                                                                                                              |
| `results/*.jsonl`        | Every run, one JSON line each. `scripts/*table.py` make the tables below.                                                                                                                                                              |

CPU is `getrusage` of each process (user + system) over the time of the
transfer. Each side runs in its own process. "s/GB" is CPU seconds for each
GB (10⁹ bytes) that arrived. MB is 10⁶ bytes.

Versions: str0m 0.26.0, sctp-proto 0.10.9, dimpl 0.9.0, rustls 0.23.48,
ring 0.17.14. Rust 1.100 on macOS and Rust 1.97.1 on Linux.

Machines:

- **macOS:** Apple M5 Pro, 15 cores (5 performance, 10 efficiency), 48 GiB,
  macOS 27.2.1. **The Mac was busy with other work** the whole time (load
  average 25 to 100 from other builds in the first runs, 11 to 18 in the
  reruns of section 1). `lo0` has an MTU of 16384; it was not changed (that
  needs root). See section 1 for what this does to TCP.
- **Linux:** a container (Ubuntu 24.04) in the OrbStack VM on the same Mac,
  kernel 7.2.12. It has its own network namespace. `lo` has an MTU of 1500 and
  no segment offloads (TSO, GSO, GRO off), so TCP sends real-sized packets
  and netem drops single packets. TCP is CUBIC (the kernel has no BBR).
  `tcp_wmem` max is 4 MiB. The VM uses the same busy CPUs; its own load
  average (0 to 2 in `load1`) does not show the load of the Mac.

**What the busy Mac does to the numbers.** MB/s on macOS is low and changes
a lot from run to run. CPU s/GB is **also too high**, not only MB/s: with
other work on the machine, a thread gets a slower clock and likely an
efficiency core, so one CPU second does less work. On this Mac the same
data channel run (1 GiB, buffer 1 MiB) gave 12.5–14.1 s/GB at load 25 to 76,
7.6–12.1 s/GB at load 11 to 18 (the reruns of section 1 and the
simulation pairs), and a review rerun at load about 8 gave
5.9–6.7 s/GB. The load average does not predict it well. Linux in the VM
went from 4.6–5.0 to 2.7–2.9 s/GB (and 2.2–2.3 in the review rerun). So
**every absolute CPU number in this report is an upper bound**, maybe 2
times too high. Ratios between runs made at the same time (data channel
against TCP, one crypto against another) hold much better. A NAS must be
measured on the NAS (see the owner checks).

## Results

### 1. Node to node on one machine (bench `node_to_node_1gib_lan`)

No relay, no delay, no loss. 1 GiB, or 20 s at most. Median of 3 runs.
These are the reruns (`results/macos-lan-rerun.jsonl`,
`results/linux-lan-rerun.jsonl`, Mac load 11 to 18). The Mac was still not
quiet, so the CPU numbers are still upper bounds (see "Machines"); look at
the ratios.

| Where | Setup                  | MB/s (median, best) | recv CPU s/GB | send CPU s/GB |
| ----- | ---------------------- | ------------------- | ------------- | ------------- |
| Linux | dc, buffer 128 KiB     | 168, 171            | 3.30          | 2.94          |
| Linux | dc, buffer 1 MiB       | 308, 321            | 2.90          | 2.69          |
| Linux | dc, 4 MiB / rwnd 4 MiB | 212, 238            | 4.22          | 3.78          |
| Linux | rustls TCP             | 2426, 2501          | 0.39          | 0.31          |
| Linux | rustls TCP, MSS 1448   | 2476, 2492          | 0.40          | 0.31          |
| macOS | dc, buffer 128 KiB     | 114, 127            | 7.70          | 8.33          |
| macOS | dc, buffer 1 MiB       | 98, 118             | 9.00          | 9.78          |
| macOS | dc, 4 MiB / rwnd 4 MiB | 83, 84              | 10.55         | 11.45         |
| macOS | rustls TCP (16 KB)     | 2462, 2494          | 0.36          | 0.38          |
| macOS | rustls TCP, MSS 1448   | 659, 661            | 0.99          | 1.39          |

**TCP on macOS `lo0` is not like for like without an MSS.** `lo0` has an
MTU of 16384, so TCP with no limit sends segments of about 16 KB, while the
data channel sends datagrams of about 1.2 KB. The cost is for each packet,
so this favors TCP. The rows with "MSS 1448" set TCP_MAXSEG on both sockets
(the sender reads it back with `getsockopt`: 1448), so TCP sends
Ethernet-sized segments. On Linux `lo` already has an MTU of 1500, so the
MSS changes nothing there. Like for like, a data channel with a 1 MiB buffer
costs about 7 to 9 times the CPU of TCP on both systems (macOS 1 MiB: 9.00
against 0.99 and 9.78 against 1.39; Linux: 2.90 against 0.39 and 2.69
against 0.31). Against TCP with 16 KB segments on macOS it is about 25
times, but that number does not carry over to a real network. TCP still
makes one system call for each 64 KiB write, not one for each packet; that
part of its lead is real.

The first runs (`results/macos-lan.jsonl`, `results/linux-lan.jsonl`, Mac
load 25 to 76, no MSS row) gave 12.5–14.4 s/GB on macOS and 4.1–5.0 s/GB on
Linux for the data channel, and 0.40–0.56 s/GB for TCP: 1.3 to 1.7 times
the CPU of the reruns, for the same work.

On one machine, a data channel is CPU bound: one core for each side. The
simulation (no system calls) used 2.0–2.3 s/GB for each side, and the real
data channel run right after it used 10.5–12.1 s/GB (three pairs,
`results/macos-sim-vs-dc.jsonl`, load 11 to 12). So on macOS about 4/5 of
the CPU is the IO: one `sendto` or `recvfrom` for each datagram of about
1.2 KB. A profile of the sender showed `sendto` and `recvfrom` at the top,
then SCTP CRC32 and malloc; AES was small. On Linux `sendmmsg` and UDP GSO
could cut this; str0m is sans-IO, so that is in our IO code, not in str0m.

### 2. Round trip and loss, and rustls TCP on the same path (bench `node_to_node_rtt_100ms_loss_1pct`)

Median MB/s. 1 GiB or 15 s. "netem" is Linux netem on `lo`; TCP and the data
channel go over the very same netem. "relay" is our relay on Linux. Our relay
keeps the order of packets, and netem on `lo` does not always:
`scripts/reorder.py` found 11 out of order in 100 000 at full speed.

| RTT ms | loss % | rustls TCP (netem) | dc 1 MiB (netem) | dc 4 MiB (netem) | dc 1 MiB (relay) | dc 4 MiB (relay) | dc 16 MiB (relay) |
| ------ | ------ | ------------------ | ---------------- | ---------------- | ---------------- | ---------------- | ----------------- |
| 1      | 0      | 742.8              | 65.7             | 73.1             | -                | -                | -                 |
| 1      | 1      | 10.4               | 1.7              | 1.5              | -                | -                | -                 |
| 30     | 0      | 90.2               | 16.2             | 16.6             | 27.2             | 107.3            | 92.5              |
| 30     | 1      | 0.7                | 0.3              | 0.3              | 0.4              | 0.4              | 0.4               |
| 100    | 0      | 32.4               | 9.0              | 17.6             | 8.7              | 35.7             | 79.8              |
| 100    | 1      | 1.6                | 0.1              | 0.2              | 0.1              | 0.1              | 0.1               |
| 200    | 0      | 8.4                | 3.8              | 17.8             | -                | -                | -                 |
| 200    | 1      | 0.3                | 0.1              | 0.1              | -                | -                | -                 |

"dc 1 MiB" is `sctp_max_buffered_amount` 1 MiB with the default receive
window (1 MiB). "dc 4 MiB" is 4 MiB of each. TCP at 100 and 200 ms is held
back by the 4 MiB `tcp_wmem` and the 15 s run (CUBIC is still growing).

What this shows:

- With 1 % loss, the window does not matter. SCTP gets what Reno gets
  (the Mathis formula gives 0.48 MB/s at 30 ms). TCP is 2–16 times better.
- netem on `lo` puts a few packets out of order. SCTP takes 3 missing
  reports as a loss, halves its window, and with Reno grows back by one
  packet each round trip. Debug logs showed "exit fast-recovery" 3–6 times
  in 8 s with no packet dropped anywhere (netem, UDP `RcvbufErrors` and
  `SndbufErrors` were all 0). TCP has RACK and does not care. Wi-Fi and
  phone networks also put packets out of order, so this is not only a lab
  problem.
- The macOS relay numbers (`results/macos-relay.jsonl`) were CPU bound by
  the busy Mac (CPU 20–60 % of a core, going up and down with the load), so
  they are not in this table. The pattern is the same: 1 % loss gives 2.8,
  0.3 and 0.1 MB/s at 1, 30 and 100 ms for every buffer size.

### 3. SCTP alone: the simulation

`scripts/sim.sh`. MB/s on the made clock, 256 MiB or 20 s. "dies" means the
`Rtc` ended with `BufferTooSmall(2001)` (see "Bugs").

No bottleneck:

| RTT ms | loss % | buf 128KiB | buf 1MiB | buf 4MiB | buf 16MiB |
| ------ | ------ | ---------- | -------- | -------- | --------- |
| 1      | 0      | 65.5       | 958.7    | 3627.5   | 9942.1    |
| 1      | 1      | 2.9        | 2.9      | 2.9      | 2.9       |
| 30     | 0      | 2.2        | 32.0     | 120.9    | 331.4     |
| 30     | 1      | 0.4        | 0.4      | 0.4      | 0.4       |
| 100    | 0      | 0.6        | 9.5      | 36.3     | 99.4      |
| 100    | 1      | 0.1        | 0.1      | 0.1      | 0.1       |
| 200    | 0      | 0.3        | 4.6      | 18.1     | 49.7      |
| 200    | 1      | 0.1        | 0.1      | 0.1      | 0.1       |

A 100 Mbit/s bottleneck with a 50 ms tail-drop queue (like a home uplink):

| RTT ms | loss % | buf 128KiB | buf 1MiB | buf 4MiB      | buf 16MiB     |
| ------ | ------ | ---------- | -------- | ------------- | ------------- |
| 1      | 0      | 11.5       | 10.9     | 10.4          | 10.9          |
| 30     | 0      | 2.2        | 10.0     | 9.8           | 10.0          |
| 100    | 0      | 0.6        | 9.5      | dies at 1.7 s | dies at 1.7 s |
| 200    | 0      | 0.3        | 4.6      | 0.8           | 1.1           |

A 1000 Mbit/s bottleneck: 4 MiB gets 114, 103, 36 and 18 MB/s at 1, 30, 100
and 200 ms, and 16 MiB dies at 1 and 30 ms. All rows with 1 % loss are the
same as with no bottleneck. Full tables: `python3 scripts/simtable.py`.

What this shows:

- With no loss, the protocol is fine: MB/s is window ÷ RTT.
- With no pacing, a big window fills the bottleneck queue in one burst, many
  packets drop at once, and the line gets slower (4 MiB at 200 ms: 0.8 MB/s
  against 4.6 MB/s with 1 MiB) or dies.
- RTO.min of 1 s: with the str0m patch in `patches/` and
  `S2_SCTP_RTO_MIN_MS=200`, 1 ms with 1 % loss went from 2.7 to 6.1 MB/s.
  At 30 ms it did not help (0.32 against 0.33 MB/s).

### 4. Four channels against one (bench `four_channels_vs_one`)

| Where | Path                 | 1 channel MB/s | 4 channels MB/s |
| ----- | -------------------- | -------------- | --------------- |
| Linux | direct, 128 KiB      | 118            | 116             |
| Linux | relay 30 ms, 128 KiB | 1.8            | 1.8             |
| macOS | direct, 128 KiB      | 18             | 18              |
| macOS | relay 30 ms, 128 KiB | 1.6            | 1.6             |

No gain. All channels of an `Rtc` share one SCTP association, one
congestion window and one send buffer (`sctp_max_buffered_amount` is the
sum over all channels). With 4 channels, 4 MiB and 100 ms with 1 % loss,
all 6 runs (3 on macOS, 3 on Linux) did not finish in 50 s. In a rerun
with logs, only 1 of 4 channels was open after 38 s while data flowed on
that one; in another, all 4 opened, but late. The DCEP messages
that open the other channels wait in the same queue behind megabytes of
data. The bench now starts its clock at the first open channel.

### 5. A small message behind bulk data in the same `Rtc`

`scripts/hol.sh`, macOS, our relay, 30 ms round trip. Channel `c0` sends
16 bytes every 100 ms with the time it was due. Channel `c1` sends bulk.
The wait is from when the message was due to when it arrived (one way is 15
ms; with no bulk the Mac loop gives 21–22 ms).

| loss % | bottleneck | send buffer | bulk MB/s | p50 ms                  | p99 ms    | max ms    |
| ------ | ---------- | ----------- | --------- | ----------------------- | --------- | --------- |
| 0      | none       | no bulk     | 0         | 22                      | 23–34     | 37–43     |
| 0      | none       | 128 KiB     | 2.1–2.2   | 22                      | 57–63     | 141–154   |
| 0      | none       | 1 MiB       | 21–25     | 20                      | 150–187   | 258–279   |
| 0      | none       | 4 MiB       | 30–49     | 16–21                   | 195–212   | 305–308   |
| 0      | 100 Mbit/s | 1 MiB       | 7.3–8.0   | 85–90                   | 2057–2675 | 2095–2712 |
| 0      | 100 Mbit/s | 4 MiB       | 6.0–7.5   | 480–575                 | 1804–2407 | 1885–2408 |
| 1      | none       | 128 KiB     | 0.3       | 301–322                 | 687–695   | 687–714   |
| 1      | none       | 1 MiB       | 0.3       | 3242–3405               | 3738–3924 | 3739–3960 |
| 1      | none       | 4 MiB       | 0.3       | only 3 messages in 10 s |           |           |

So requests and page loads must not share an `Rtc` with big transfers. The
per-channel fairness planned in N1 on top of `set_sctp_max_buffered_amount`
does not fix this: once bytes are in the SCTP queue, a later message on
another channel waits for all of them.

### 6. Browser to node (bench `browser_download_256mib`)

`scripts/browsers.sh`, macOS, headless Chrome 158 and headless Firefox 159,
256 MiB, two rounds. The node is the sender. "browser CPU" is the CPU time
of all browser processes, including about 2.5 s (Chrome) and 6 s (Firefox)
to start.

| browser | channels | node buffer | RTT ms | loss % | MB/s                         | browser CPU s | node CPU s |
| ------- | -------- | ----------- | ------ | ------ | ---------------------------- | ------------- | ---------- |
| Chrome  | 1        | 128 KiB     | 0      | 0      | 44.3, 29.5                   | 11.5, 12.3    | 4.2, 4.1   |
| Chrome  | 1        | 1 MiB       | 0      | 0      | 46.5, 36.0                   | 11.8, 12.1    | 4.6, 4.8   |
| Chrome  | 1        | 4 MiB       | 0      | 0      | 28.8, (failed)               | 11.8          | 4.7        |
| Chrome  | 4        | 4 MiB       | 0      | 0      | 23.4, 33.9                   | 13.2, 14.2    | 5.4, 6.8   |
| Chrome  | 1        | 4 MiB       | 30     | 0      | 21.6, 7.2 (not done in 30 s) | 14.6, 12.9    | 3.9, 4.0   |
| Chrome  | 1        | 4 MiB       | 100    | 0      | 20.9, 5.0 (not done in 30 s) | 14.6, 9.8     | 3.9, 2.8   |
| Chrome  | 1        | 4 MiB       | 30     | 1      | 0.3, 0.3                     | 3.0, 2.9      | 0.2, 0.2   |
| Firefox | 1        | 128 KiB     | 0      | 0      | 23.8, 13.5                   | 21.4, 19.5    | 4.5, 4.0   |
| Firefox | 1        | 1 MiB       | 0      | 0      | 12.8, 13.9                   | 23.6, 21.1    | 5.1, 5.0   |
| Firefox | 1        | 4 MiB       | 0      | 0      | 15.6, 12.0                   | 23.7, 22.6    | 5.3, 5.0   |
| Firefox | 4        | 4 MiB       | 0      | 0      | 11.6, 10.6                   | 23.6, 24.4    | 5.0, 5.0   |
| Firefox | 1        | any         | 30/100 | 0/1    | failed                       | -             | -          |

- The failed Chrome run was when the bench binary was being built again at
  the same time; it is not a WebRTC failure.
- Firefox through our relay always failed in ICE (state "failed" after 11 s),
  while Firefox with no relay worked every time. The relay folds every
  address of the browser into one learned address; Firefox checks from many
  addresses. The cause is likely our relay, but it is not proven. This is a
  hole in this spike, not a finding about Firefox.
- The node used 15–19 s of CPU for each GB it sent to a browser (macOS,
  load 25 to 40). Like every CPU number from the busy Mac this is too high
  (see "Machines"). In the same hours a node sending to another node used
  14 s/GB (the first runs of section 1), so a browser costs the node about
  the same as a node does.

### 7. Crypto

`results/macos-crypto.jsonl`, macOS, 1 GiB, buffer 1 MiB, 3 runs each, load
24 to 34. The absolute numbers are too high (see "Machines"); the point is
that the three are the same.

| DTLS crypto                               | recv CPU s/GB | send CPU s/GB |
| ----------------------------------------- | ------------- | ------------- |
| dimpl RustCrypto only (`src/provider.rs`) | 12.38         | 14.49         |
| str0m `rust-crypto` feature               | 12.49         | 15.15         |
| str0m `aws-lc-rs` feature                 | 12.56         | 14.88         |

The crypto is not what costs. For G1, dimpl with RustCrypto is fine for
speed. Two things N1 must know:

- str0m's `rust-crypto` feature is **not** RustCrypto only:
  `str0m-rust-crypto` 0.7 turns on dimpl's `rcgen` feature, which turns on
  `aws-lc-rs`, and dimpl then does AES-GCM with AWS-LC (seen in a profile:
  `aws_lc_0_47_0_aesv8_gcm_8x_enc_128`). Our own provider is needed, as N1
  plans. With it, `cargo tree -i aws-lc-rs` is empty.
- str0m derives SRTP keys and makes SRTP contexts after every DTLS
  handshake, also with no media. So the provider must have a real
  `srtp_aes_128_ecb_round` (done here with the `aes` crate). The SRTP
  ciphers can be ones that refuse all work.

## Bugs and limits found

1. **sctp-proto SACK has no size limit.** `get_gap_ack_blocks` gives every
   gap. With many gaps the SACK is more than 2000 bytes, dimpl asks for a
   bigger buffer, and str0m (with a fixed 2000-byte `dtls_buf`) returns
   `Dtls(Io("Unexpected DTLS output: BufferTooSmall(2001)"))`. The `Rtc` is
   dead. Repro, the same each time:
   `cargo run --release -- sim --delay-ms 15 --rate-mbit 400 --queue-ms 50 --buf 16MiB --max-msg 16MiB --total 1GiB`
   (the receiver dies at 0.6 s after 3476 queue drops). A peer that sends
   DATA with gaps on purpose may be able to do this too; not tried. To file
   upstream (sctp-proto and str0m); N1 must handle the error for one peer
   only, and S5 should fuzz it.
2. **RTO.min is 1 s** and str0m gives no way to change it
   (`webrtc_transport_config` in `src/sctp/snap.rs`). Linux TCP uses
   200 ms.
3. **The receive window is tied to the message size:** str0m makes it
   max(`sctp_max_message_size`, 1 MiB). For a 4 MiB window you must also
   take 4 MiB messages. A separate setting would be better.
4. **No pacing, Reno, and no reordering tolerance** in sctp-proto (see 2 and
   3). This is the main reason for the slow numbers on real paths.
5. A 128 KiB send buffer with 64 KiB messages lets only 1–2 messages be in
   flight: 1.6–1.8 MB/s at 30 ms. The buffer must be many times the message
   size.
6. Our IO loop: str0m only runs timers on `Input::Timeout`. The loop now also
   gives a due timeout right after a datagram (off with `S2_NO_TIMER_FIX=1`).
   It made no difference that we could measure.

## Recommendation

1. **Content needs its own line.** Requests, page loads, signaling and other
   small messages go on one `Rtc` with a small send buffer (256 KiB).
   Content (sync, big files) goes on a second `Rtc` with a 4 MiB buffer and
   a 4 MiB receive window (`sctp_max_message_size` 4 MiB until str0m has a
   separate setting). The numbers in section 5 are the reason.
2. **Defaults for N1** (as a policy that can be changed, with these
   defaults): send buffer 1 MiB for one `Rtc` that does both, 256 KiB for a
   request-only `Rtc`, 4 MiB for a content `Rtc`. Messages of 64 KiB. Never a
   buffer under 8 messages. One channel for each stream of work is fine, but
   more channels do not make it faster.
3. **Big content between nodes should not depend on sctp-proto as it is.**
   With 1 % loss or a little reordering it is 2–16 times slower than TCP.
   Options for the owner, from small to big:
   a. Fix sctp-proto upstream: SACK size limit (a must in any case), RTO.min
   200 ms, pacing, RACK-like loss detection, CUBIC. This is real work in
   someone else's crate.
   b. Use the hole that ICE punched for a second protocol: QUIC (quinn-proto
   is sans-IO) or TCP when there is a direct path. This needs a design.
   c. Accept data channels for content and say plainly that sync on bad
   networks is slow.
   The N6 `done_when` should have a number for this, from a real home line
   (see the owner checks).
4. **Browser downloads** can use data channels: 21–46 MB/s in Chrome on the
   Mac is enough for pages, photos and most video. The browser pays a lot of
   CPU for it, which matters on phones (owner check).
5. **IO on Linux:** use `recvmmsg`/`sendmmsg` (and UDP GSO where it works) in
   the node IO loop; the system call for each datagram is the largest cost.
   This does not change str0m.
6. S2 does not gate N1, as the plan says. The SACK bug (1) should be fixed or
   caught before N6.

## What was not done, and why

- A NAS-class machine and a laptop as the plan says: only this Mac (and a
  Linux VM on it) was here.
- A quiet machine: the Mac was busy the whole time. MB/s on macOS is low,
  and every CPU s/GB is too high (6 to 14 s/GB for the same run). Only the
  ratios carry over. Absolute numbers for sizing a NAS must come from the
  owner check below.
- Safari: it has no headless mode, and a window on the owner's screen was not
  wanted for an automatic run.
- Firefox through the relay: failed, see section 6.
- The 1 GiB browser run: 256 MiB was used, as in the plan's browser bench.
- No real internet path. All loss here is random and equal both ways.

## Checks only the owner can do

- **NAS hardware** (for example an Intel Celeron J4125 or N100, or an ARM
  NAS), with nothing else running on it: run
  `dc-throughput bench --kind dc --total 1GiB --buf 1MiB` and
  `--kind tls --total 1GiB --mss 1448`, and give MB/s and CPU s/GB. This
  sets how many MB/s one core of a NAS can move over a data channel.
- **Phones:** Chrome on Android and Safari on iOS opening the bench page
  (`dc-throughput serve --http <lan-ip>:8080 --bind <lan-ip>:0 --total 256MiB --buf 1MiB`)
  on home Wi-Fi: MB/s, and whether the phone gets hot or the page is killed.
- **Safari on macOS and iOS** with the same page.
- **Real home lines and Wi-Fi:** node to node between two homes, and from a
  phone on 4G/5G. Real loss and reordering are the main question for
  section 2.
- **Networks in mainland China:** node to node and browser to node across
  ISPs (China Telecom, China Unicom, China Mobile), with the round trip and
  loss seen there. Some ISPs slow or drop UDP; that is a question for S5 too.

## How to run it again

```sh
cd spikes/dc-throughput
cargo build --release
scripts/matrix.sh results/macos-lan.jsonl lan chan        # macOS, direct
scripts/matrix.sh results/macos-relay.jsonl relay         # macOS, our relay
scripts/sim.sh results/sim.jsonl                          # the simulation
scripts/hol.sh results/macos-hol.jsonl                    # small messages behind bulk
scripts/browsers.sh results/macos-browser.jsonl           # Chrome and Firefox
# Linux with netem: see the top of scripts/linux.sh.
python3 scripts/table.py results/linux-netem.jsonl
```

`scripts/build-patched.sh` builds the RTO.min test (`target-rto/`). Build
with `--features aws-lc` or `--features str0m-rust-crypto` (into another
`CARGO_TARGET_DIR`) for the crypto comparison. `S2_LOG=debug` prints what
sctp-proto and str0m log.
