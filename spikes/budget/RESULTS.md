<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Spike S4: what str0m costs to build, which crypto it uses, and cargo-deny

This is design test 6 of the new design ("Build time and crypto"). The
branch is never merged. Its draft pull request is the evidence for the
owner's decision at G1: DTLS with dimpl on RustCrypto, or on ring.

Date: 2026-12-04. Base: `main` at 2df90f8.

## Short answer

- **No aws-lc and no OpenSSL come in**, with either back end, as long as
  str0m has `default-features = false` and no back end feature, and dimpl
  has `default-features = false`. `cargo tree -i aws-lc-rs`, `-i aws-lc-sys`,
  `-i openssl-sys`, `-i rcgen` and `-i cmake` print nothing for the native
  build in all six variants. Do NOT use str0m's `rust-crypto` feature: it
  turns on dimpl's `rcgen`, and that brings aws-lc-rs.
- **The budget holds.** In every variant and every run, the clean build was
  under `BUDGET_CLEAN` (360 s), the leaf rebuild under `BUDGET_LEAF` (5 s)
  and the core rebuild under `BUDGET_CORE` (20 s). The worst clean build
  seen was 313 s, with 4 jobs on a machine that other builds were using at
  the same time (see "Noise" below).
- **cargo deny fails today with str0m 0.26.0**, for one reason only: rand
  0.9 and rand_core 0.9 come from sctp-proto 0.10.9, beside rand 0.10 from
  dimpl. str0m `main` (not yet on crates.io) moved to sctp-proto 0.11 with no
  rand, and `cargo tree` on it shows no rand 0.9. So: wait for the next str0m
  release, or add two `skip` lines for a while.
- **"One version of each crate" is already not true**, as the critics said.
  Today the native build has two versions of syn, digest, sha2,
  block-buffer, crypto-common, cpufeatures, hashbrown and getrandom (deny
  passes because deny.toml skips them). str0m adds rand and rand_core (above)
  and getrandom 0.3.4 (through rand_core 0.9). Nothing else.
- **Taking libp2p out about pays for str0m with ring, but not for str0m
  with RustCrypto** (in CPU time; the wall times are too noisy, see section
  4). Without libp2p the clean build uses 41 to 65 s less CPU (5 runs).
  str0m then adds 31 to 108 s of CPU with ring and 66 to 133 s with
  RustCrypto (each against "no libp2p" in the same run, 6 builds each). So
  against today in the same run, "no libp2p + str0m with ring" used 7 to
  47 s more CPU (5 runs; 4 of them under the 40 s noise level), and "no
  libp2p + str0m with RustCrypto" 41 to 187 s more. The research said
  "removing libp2p should more than pay for this"; its number was made with
  cargo's default profile, not the fileOS one (deps at opt-level 1), which
  makes this stack about 2.5 times more work.
- **On a quiet 15-core machine, no clean-build wall-time gap between ring
  and RustCrypto can be measured.** In the quietest pairs (run 9, load 3 to
  8, and a reviewer's two pairs at load 1 to 14) the gap was -1.2, -0.5,
  +1.6 and -1.2 s (ring minus RustCrypto), far under the 30 s noise level.
  What is the same in every pair is how the build is made: the RustCrypto
  build has 30 or 31 more units (20 to 47 s of single-core time, depending
  on the load), and dimpl, which with its `rust-crypto` feature waits for
  x509-cert, starts later (5 to 8 s in the quietest pairs). But str0m, the
  long crate, starts on dimpl's metadata, so most of that wait goes away:
  in the quietest pairs str0m started only 2 to 5 s later, and the build
  ended between 1.5 s sooner and 1.3 s later. With 15 jobs str0m ended 1
  to 4 s before the fileos-node chain did (run 9), so today it is not what
  the build waits for. With 4 jobs str0m was the last crate to finish in
  every str0m build (all 6 timing pages kept), and the RustCrypto builds
  were slower in all 4 pairs, but the two big gaps (88 and 149 s) were at
  load 22 to 28 and the other two (3 and 20 s) are under the noise level.
  Whether there is a real gap on the 4-core reference machine or a slow
  NAS, once fileos-node waits for fileos-rtc (N6), is an owner check.
- **A ring back end for dimpl works.** I wrote one (a port of dimpl's own
  aws-lc-rs provider to ring) and it does DTLS 1.2 and 1.3 with itself (in
  the ring-only build that would ship) and with dimpl's RustCrypto
  provider, in both roles. It costs about 850 lines of our own code against
  about 340 for RustCrypto, and it saves the compile of about 30 RustCrypto
  crates. It adds one small crate, `aes`. Its weak points: with ring, the
  DTLS key and certificate can not come from the node seed (the node must
  make them once and keep them); and in the ring-only build dimpl is built
  without its `_crypto-common` feature, so its DTLS 1.3 code does not check
  that the curve of the peer's CertificateVerify scheme is the curve of the
  peer's certificate key (RFC 8446). See section 7.
- **Recommendation for G1: DTLS with dimpl on a ring provider**, if the
  browser tests of S1 pass with it and the owner takes the missing curve
  check (or one of the fixes in section 7); else dimpl's RustCrypto
  provider. The reasons are not build time: it keeps the rule "ring for
  TLS" for DTLS too, and it adds no crypto crate family. Build time does
  not pick between them on this machine (see the first point). The price
  is about 850 lines we keep (most of it a near copy of dimpl's aws-lc-rs
  provider, checked by dimpl's own test vectors when a config is built), a
  DTLS certificate the node keeps on disk, and the curve check above.
  Offer the provider to dimpl upstream, so that it can be a dimpl feature
  later.

Read the rest for the numbers and the causes.

## What I ran

Everything is in this folder:

- `fileos-rtc/`: a stub of the planned fileos-rtc crate, with the
  dependencies the plan gives fileos-rtc and fileos-turn: str0m 0.26.0
  (`default-features = false`), dimpl 0.9.0, `is` 0.12.1, md-5 0.11, sha2,
  hmac, and per back end:
  - feature `rust-crypto`: dimpl `rust-crypto`, sha1 0.11, p256 0.14,
    x509-cert 0.3.1 (builder), hkdf, aes-gcm, ctr. The str0m provider and the
    certificate from the node seed come from the research probe. The SRTP
    file is copied from str0m-rust-crypto 0.7.0 (MIT OR Apache-2.0).
  - feature `ring`: ring 0.17 (already in fileOS) and the `aes` crate. Our
    own dimpl provider on ring (`src/ring/dimpl_provider.rs`, a port of
    dimpl's aws-lc-rs provider, MIT OR Apache-2.0), str0m hashes and SRTP on
    ring, and a small DER writer and reader for the certificate in place of
    x509-cert.
  - `src/stun.rs`: an ICE STUN Binding request with `is`, and the TURN
    long-term key with md-5, so these crates are really compiled.
  - `tests/handshake.rs`: two str0m peers in memory on virtual time: SDP
    offer and answer, ICE, DTLS, SCTP, a data channel and 1 MiB through it.
    Each back end's own tests run with that back end alone, so the ring
    tests also run with the dimpl build that would ship with ring.
  - feature `ring-curve-check`: `ring` plus dimpl's `_crypto-common`, to
    test one fix for the missing curve check (section 7).
- `variants/apply.py`: puts the workspace in one of the variants. It copies
  the stub to `crates/fileos-rtc` (so it is a default member, and `budget`
  builds it), and with `--no-libp2p` it puts `variants/fileos-net-stub.rs`
  in place of fileos-net: the same public API with no libp2p (`start` always
  fails). `--reset` puts everything back.
- `variants/measure.py`: does what `scripts/budget.py` does (`cargo clean`,
  a clean `cargo build --locked --timings`, then a rebuild after touching
  `crates/fileos/src/main.rs`, then one after touching
  `crates/fileos-core/src/lib.rs`), and also writes down CPU time (user +
  system of cargo and rustc) and the load average.
- `variants/units.py`: compares the build units of two cargo timing pages.
- `variants/pairs.py`: for the RustCrypto and the ring build of one run,
  when dimpl and str0m start, when the build ends, and the units only one
  of the two has (`data/pairs.txt`).

Commands (from the worktree root, `CARGO_TARGET_DIR=$PWD/target`):

```sh
# The stub alone: each back end alone, then both (the cross tests):
cd spikes/budget && cargo test --features fileos-rtc/ring
cargo test --features fileos-rtc/rust-crypto
cargo test --features fileos-rtc/rust-crypto,fileos-rtc/ring
cargo test --features fileos-rtc/ring-curve-check
# Trees and deny, per variant:
python3 spikes/budget/variants/apply.py [--str0m ring|rust-crypto] [--no-libp2p]
cargo tree -e normal,build -i aws-lc-rs        # and openssl-sys, rcgen, ...
cargo tree -e normal,build -d --depth 0
cargo deny check bans licenses sources
# Build times:
python3 spikes/budget/variants/measure.py OUT today rc ring nolibp2p nolibp2p-rc nolibp2p-ring
python3 spikes/budget/variants/measure.py OUT --jobs 4 today nolibp2p nolibp2p-ring nolibp2p-rc
python3 spikes/budget/variants/pairs.py LABEL OUT/nolibp2p-rc-j15.html OUT/nolibp2p-ring-j15.html
python3 spikes/budget/variants/apply.py --reset
```

The machine: Apple M5 Pro, 15 cores, macOS, rustc 1.100.0, the fileOS dev
profile (deps at opt-level 1, `debug = "line-tables-only"`).

## Noise: read this before the numbers

Other agents were building other fileOS worktrees on the same machine the
whole time. The load average was 4 to 30 during the builds (and up to 95
just before the first one). So:

- Wall times move a lot between runs of the same variant (today: 57 s to
  100 s with 15 jobs; 101 s to 145 s with 4 jobs).
- CPU time moves less, but it moves too (today with 4 jobs: 381 s to 537 s
  of CPU). On Apple chips a busy machine puts work on the slower cores, so
  the same work takes more CPU seconds.
- So only big differences, and differences seen in every run, are real.
  Small ones (under about 40 s of CPU or 30 s of wall time) are not.
- The sum of all unit times of a build moves with the load too (run 8:
  486 s for "no libp2p", 463 s and 513 s for "no libp2p + str0m with
  RustCrypto"). What does not move is which units a build has: the units
  only one back end brings are the same in every run.

`--jobs 4` on this machine is NOT the 4-core reference machine: its cores
are faster, and other builds were running. It only shows how the variants
compare when only 4 jobs run at once. The real 4-core numbers are an owner
check (see the end).

## 1. aws-lc, OpenSSL, cmake

| Variant               | aws-lc-rs | aws-lc-sys | openssl-sys | rcgen | cmake |
| --------------------- | --------- | ---------- | ----------- | ----- | ----- |
| today                 | none      | none       | none        | none  | none  |
| + str0m, RustCrypto   | none      | none       | none        | none  | none  |
| + str0m, ring         | none      | none       | none        | none  | none  |
| no libp2p (all three) | none      | none       | none        | none  | none  |

("none" for today and the libp2p variants: aws-lc-rs is in Cargo.lock
through libp2p's optional QUIC, but not in the native build. Without
libp2p it is not in Cargo.lock at all.)

Checked from the other side: with str0m's own `rust-crypto` feature, the
research found rcgen 0.14 → aws-lc-rs → aws-lc-sys, and str0m-rust-crypto
0.7.0 on crates.io still turns on dimpl `rcgen` and does not pass a provider
to dimpl (I read its `src/dtls.rs` and `Cargo.toml`), so dimpl would pick
AWS-LC at run time. Our own provider avoids both.

## 2. cargo deny (bans, licenses, sources)

deny.toml has `[graph] all-features = true`, so deny sees BOTH back ends of
the stub in every str0m variant. Its result is the same for RustCrypto and
ring.

| Variant           | bans                                        | licenses | sources |
| ----------------- | ------------------------------------------- | -------- | ------- |
| today             | ok                                          | ok       | ok      |
| + str0m           | FAILED: duplicate rand, duplicate rand_core | ok       | ok      |
| no libp2p         | ok (5 skip lines no longer match)           | ok       | ok      |
| no libp2p + str0m | FAILED: duplicate rand, duplicate rand_core | ok       | ok      |

- rand 0.9.5 and rand_core 0.9.5 come from sctp-proto 0.10.9, which str0m
  0.26.0 uses. rand 0.10.4 comes from dimpl 0.9.0. No ban on a crate
  (openssl-sys, aws-lc-sys, async-trait) is hit, and all licenses are in the
  allow list (str0m, dimpl, is, sctp-proto: MIT OR Apache-2.0).
- str0m `main` (commit 481357da, 2026-12-03) uses sctp-proto 0.11.0, and
  `cargo tree -e normal -i rand` on it shows only rand 0.10.4 (from dimpl),
  and no fastrand. So the next str0m release should pass deny with no new
  skip. Until then, two skips are needed:
  `rand@0.9.5` and `rand_core@0.9.5` (reason: sctp-proto 0.10 in str0m
  0.26). The plan's test "cargo deny check passes with no rand 0.9" does
  NOT pass on str0m 0.26.0.
- Without libp2p, these skips in deny.toml match nothing any more and can
  go at N6: `getrandom@0.3.4`, `r-efi@5.3.0`, `thiserror@1.0.69`,
  `thiserror-impl@1.0.69`, `wit-bindgen@0.57.1`. (With str0m 0.26.0,
  getrandom 0.3.4 comes back through rand_core 0.9.)

## 3. How many packages, and two versions of one crate

Packages in the native default build (`cargo tree -e normal,build`, each
name and version once), and in Cargo.lock:

| Variant                       | native build | Cargo.lock |
| ----------------------------- | ------------ | ---------- |
| today                         | 303          | 468        |
| + str0m, RustCrypto           | 356          | 510        |
| + str0m, ring                 | 328          | 510        |
| no libp2p                     | 240          | 281        |
| no libp2p + str0m, RustCrypto | 294          | 343        |
| no libp2p + str0m, ring       | 265          | 343        |

(Cargo.lock is the same for both back ends: it has the optional crates of
both features of the stub.)

Two versions of one crate (`cargo tree -d`, native build; `cargo tree -d`
also lists some crates with one version, built twice with other features,
such as serde and anyhow; they are left out here):

| Variant       | Crates with two versions                                                                                                                              |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| today         | syn 2/3, digest 0.10/0.11, sha2 0.10/0.11, block-buffer 0.10/0.12, crypto-common 0.1/0.2, cpufeatures 0.2/0.3, hashbrown 0.16/0.17, getrandom 0.2/0.4 |
| no libp2p     | the same as today                                                                                                                                     |
| + str0m (any) | the same, plus rand 0.9/0.10, rand_core 0.9/0.10, and getrandom 0.3 (three versions of getrandom)                                                     |

digest, sha2 0.10 and the rest of that line come from wasmtime and
cranelift; deny.toml already has skips for them. So S4 and N1 must not
claim "one version of each crate": the honest claim is "str0m adds no new
duplicate once a str0m release with sctp-proto 0.11 is out". md-5 0.11 and
sha1 0.11 use digest 0.11, so they add no third digest.

## 4. Build times in the real workspace

`clean` / `leaf` / `core` are the three builds of `budget`, in seconds of
wall time. CPU is user + system time of the clean build. Load is the
1-minute load average just before the clean build.

All 15 jobs (what `budget` does on this machine):

| Variant                       | Run | clean | CPU (clean) | leaf | core | load |
| ----------------------------- | --- | ----- | ----------- | ---- | ---- | ---- |
| today                         | 1   | 99.5  | 614         | 2.1  | 5.8  | 25   |
| today                         | 2   | 81.2  | 560         | 1.8  | 8.9  | 29   |
| + str0m, RustCrypto           | 1   | 104.4 | 694         | 2.1  | 4.5  | 29   |
| + str0m, RustCrypto           | 2   | 94.7  | 694         | 1.6  | 4.2  | 27   |
| + str0m, ring                 | 1   | 155.3 | 680         | 1.9  | 5.2  | 28   |
| + str0m, ring                 | 2   | 94.1  | 638         | 1.7  | 4.7  | 23   |
| no libp2p                     | 1   | 176.5 | 553         | 2.1  | 4.3  | 30   |
| no libp2p                     | 2   | 92.5  | 495         | 2.0  | 6.2  | 26   |
| no libp2p + str0m, RustCrypto | 1   | 104.5 | 655         | 3.0  | 6.6  | 24   |
| no libp2p + str0m, RustCrypto | 2   | 90.1  | 601         | 1.5  | 9.1  | 28   |
| no libp2p + str0m, ring       | 1   | 235.0 | 661         | 2.0  | 6.1  | 27   |
| no libp2p + str0m, ring       | 2   | 78.7  | 570         | 1.8  | 6.6  | 30   |
| today                         | 6   | 57.2  | 489         | 1.3  | 6.6  | 4    |
| no libp2p                     | 6   | 52.4  | 431         | 1.1  | 5.0  | 11   |
| no libp2p + str0m, RustCrypto | 6   | 64.1  | 538         | 1.1  | 4.0  | 11   |
| no libp2p + str0m, ring       | 6   | 52.0  | 505         | 1.1  | 5.0  | 10   |
| no libp2p                     | 8   | 63.1  | 446         | 1.2  | 8.1  | 10   |
| no libp2p + str0m, ring       | 8   | 48.4  | 477         | 1.1  | 6.0  | 9    |
| no libp2p + str0m, RustCrypto | 8   | 51.7  | 512         | 1.1  | 2.9  | 8    |
| no libp2p + str0m, RustCrypto | 8   | 59.1  | 523         | 1.1  | 4.1  | 8    |
| no libp2p + str0m, ring       | 8   | 52.7  | 486         | 1.0  | 5.0  | 10   |
| no libp2p + str0m, RustCrypto | 9   | 50.8  | 476         | 1.2  | 6.5  | 3    |
| no libp2p + str0m, ring       | 9   | 49.6  | 480         | 1.0  | 3.9  | 7    |
| no libp2p + str0m, ring       | 9   | 44.8  | 457         | 1.1  | 8.2  | 7    |
| no libp2p + str0m, RustCrypto | 9   | 45.3  | 485         | 1.1  | 4.9  | 8    |

4 jobs (`--jobs 4`):

| Variant                       | Run | clean | CPU (clean) | leaf | core | load |
| ----------------------------- | --- | ----- | ----------- | ---- | ---- | ---- |
| today                         | 3   | 145.2 | 537         | 2.0  | 9.2  | 28   |
| today                         | 4   | 109.5 | 390         | 1.5  | 5.2  | 13   |
| no libp2p                     | 3   | 152.4 | 487         | 1.9  | 7.4  | 28   |
| no libp2p + str0m, ring       | 3   | 163.3 | 553         | 1.5  | 8.3  | 28   |
| no libp2p + str0m, ring       | 4   | 108.4 | 397         | 1.0  | 3.7  | 27   |
| no libp2p + str0m, RustCrypto | 3   | 312.7 | 620         | 2.7  | 6.0  | 27   |
| no libp2p + str0m, RustCrypto | 4   | 196.8 | 577         | 1.5  | 8.1  | 22   |
| no libp2p + str0m, RustCrypto | 5   | 124.2 | 438         | 1.5  | 10.4 | 7    |
| no libp2p + str0m, ring       | 5   | 121.2 | 425         | 1.5  | 7.2  | 16   |
| no libp2p + str0m, RustCrypto | 5   | 142.1 | 503         | 1.4  | 9.5  | 16   |
| no libp2p + str0m, ring       | 5   | 122.4 | 432         | 1.2  | 4.5  | 14   |
| today                         | 7   | 100.9 | 381         | 1.2  | 5.4  | 11   |
| no libp2p                     | 7   | 87.4  | 340         | 1.1  | 5.5  | 10   |

Runs 5 to 9 were the quietest (load 3 to 16), and run 9 the quietest of
all (load 3 to 8). Runs 5, 8 and 9 put the two back ends one after the
other, twice; run 9 changed the order in its second pair (ring first).
Runs 8 and 9 were made after reviews, to have more quiet pairs with 15
jobs.

What the numbers say, with the noise in mind:

- Every build is inside the budget: clean ≤ 313 s (budget 360), leaf
  ≤ 3.0 s (budget 5), core ≤ 10.4 s (budget 20). The leaf and core
  rebuilds do not change with str0m. In the stub, fileos-rtc does not
  depend on fileos-core, so a core rebuild does not touch it. The real
  fileos-rtc will depend on fileos-core and fileos-id, and then a core
  rebuild also rebuilds it. Its own code is small (the stub's took 0.6 s),
  so this should stay far under 20 s.
- Without libp2p the clean build takes 41 to 65 s less CPU in every pair
  of runs (614 → 553, 560 → 495, 537 → 487, 489 → 431, 381 → 340), and
  5 to 14 s less wall time in the quiet runs (57 → 52 with 15 jobs, 101 →
  87 with 4 jobs).
- str0m with RustCrypto adds 66 to 133 s of CPU on top of "no libp2p" in
  the same run (553 → 655, 495 → 601, 487 → 620, 431 → 538, 446 → 512 and
  523). Against today in the same run, "no libp2p + str0m with
  RustCrypto" used 41 to 187 s MORE CPU (runs 1, 2, 3, 4, 6), and more
  wall time in each of those runs (5 to 168 s).
- str0m with ring adds 31 to 108 s of CPU on top of "no libp2p" in the
  same run (553 → 661, 495 → 570, 487 → 553, 431 → 505, 446 → 477 and
  486). Against today in the same run, "no libp2p + str0m with ring" used 7
  to 47 s more CPU (runs 1, 2, 3, 4, 6; only run 1 over the 40 s noise
  level). Its wall time against today goes both ways: 5 s less in run 6,
  1 to 3 s less in runs 2 and 4, 18 s more in run 3 and 136 s more in run 1.
- ring against RustCrypto, pair by pair (the two builds of one run, with
  the same jobs; "gap" is ring minus RustCrypto, so less than 0 means ring
  was faster):

  | Run, jobs      | libp2p | load (rc / ring) | RustCrypto wall / CPU | ring wall / CPU | wall gap | CPU gap |
  | -------------- | ------ | ---------------- | --------------------- | --------------- | -------- | ------- |
  | 1, 15 jobs     | yes    | 29 / 28          | 104.4 / 694           | 155.3 / 680     | +50.9    | -14     |
  | 1, 15 jobs     | no     | 24 / 27          | 104.5 / 655           | 235.0 / 661     | +130.5   | +6      |
  | 2, 15 jobs     | yes    | 27 / 23          | 94.7 / 694            | 94.1 / 638      | -0.6     | -56     |
  | 2, 15 jobs     | no     | 28 / 30          | 90.1 / 601            | 78.7 / 570      | -11.4    | -31     |
  | 3, 4 jobs      | no     | 27 / 28          | 312.7 / 620           | 163.3 / 553     | -149.4   | -67     |
  | 4, 4 jobs      | no     | 22 / 27          | 196.8 / 577           | 108.4 / 397     | -88.4    | -180    |
  | 5 (1), 4 jobs  | no     | 7 / 16           | 124.2 / 438           | 121.2 / 425     | -3.0     | -13     |
  | 5 (2), 4 jobs  | no     | 16 / 14          | 142.1 / 503           | 122.4 / 432     | -19.7    | -71     |
  | 6, 15 jobs     | no     | 11 / 10          | 64.1 / 538            | 52.0 / 505      | -12.1    | -33     |
  | 8 (1), 15 jobs | no     | 8 / 9            | 51.7 / 512            | 48.4 / 477      | -3.3     | -35     |
  | 8 (2), 15 jobs | no     | 8 / 10           | 59.1 / 523            | 52.7 / 486      | -6.4     | -37     |
  | 9 (1), 15 jobs | no     | 3 / 7            | 50.8 / 476            | 49.6 / 480      | -1.2     | +4      |
  | 9 (2), 15 jobs | no     | 8 / 7            | 45.3 / 485            | 44.8 / 457      | -0.5     | -28     |

  By the rule above (gaps under about 30 s of wall time or 40 s of CPU are
  not real), the clean-build wall time does NOT show that either back end
  is faster. Every wall gap of a pair with load under 20 is under that
  line.
  Runs 1 to 4 (load 22 to 30) were too noisy: the gaps go from 131 s
  against ring in run 1 to 149 s for ring in run 3, far more than the back
  end could explain. In run 1 the cause was the load, not ring: str0m, the
  same crate with the same features in both builds, took 151 s in the ring
  build against 31 s in the RustCrypto build (seen with `units.py` on the
  timing pages). The quietest pairs say "no gap": run 9 (load 3 to 8) gave
  -1.2 s and -0.5 s, and a reviewer's two pairs (15 jobs, load 1 to 14,
  the same `measure.py`; not in `data/`) gave ring 43.4 s and 471 s of CPU
  against RustCrypto 41.8 s and 456 s (ring slower), and ring 41.9 s and
  469 s against RustCrypto 43.1 s and 498 s. In the less quiet pairs of
  runs 5, 6 and 8 ring was 3 to 20 s faster, but all of those are under
  the noise level too. In CPU, ring used less in 11 of the 13 pairs, but
  only 4 of those gaps are over the 40 s noise level.

- What IS the same in every pair is how the build is made
  (`variants/pairs.py`, `data/pairs.txt`, 10 pairs with timing pages; run
  5 kept only the second pair's pages):
  - The RustCrypto build has 30 or 31 units the ring build does not have
    (p256, p384, x509-cert, der, crypto-bigint and the rest; 23.2 to 47.2 s
    of single-core time in `data/`, depending on the load, and 20.1 and
    22.6 s in the reviewer's quieter run), and the ring build has no
    unit the RustCrypto build does not have. Against today, the ring back
    end needs only one crate that fileOS does not build already, `aes`
    (0.5 s); the RustCrypto build has it too, through aes-gcm.
  - The critical path. With RustCrypto, dimpl waits for x509-cert (its
    `rust-crypto` feature turns on dimpl's `_crypto-common`, which needs
    x509-cert, der, spki and pkcs8). dimpl started later with RustCrypto in
    all 12 pairs, and str0m, which needs dimpl, in 11 of them (seconds from
    the start of the build; "later" is RustCrypto minus ring):

    | Run, jobs          | dimpl later by | str0m later by | build ends later by |
    | ------------------ | -------------- | -------------- | ------------------- |
    | 1, 15 jobs, libp2p | 12.4           | -0.8           | -50.9               |
    | 1, 15 jobs         | 20.5           | 4.5            | -130.5              |
    | 2, 15 jobs, libp2p | 19.9           | 10.9           | 0.6                 |
    | 2, 15 jobs         | 20.9           | 18.7           | 11.5                |
    | 3, 4 jobs          | 57.9           | 96.6           | 149.3               |
    | 4, 4 jobs          | 76.4           | 81.8           | 88.3                |
    | 5 (2), 4 jobs      | 17.3           | 18.4           | 19.7                |
    | 6, 15 jobs         | 18.4           | 14.0           | 12.1                |
    | 8 (1), 15 jobs     | 9.3            | 6.5            | 3.3                 |
    | 8 (2), 15 jobs     | 5.4            | 3.9            | 6.4                 |
    | 9 (1), 15 jobs     | 5.4            | 4.2            | 1.1                 |
    | 9 (2), 15 jobs     | 5.9            | 4.9            | 0.5                 |

    The reviewer's two quiet pairs (not in `data/`): dimpl 6.1 and 8.4 s
    later, str0m 2.6 and 1.9 s later, build end 1.5 s sooner and 1.3 s
    later.

    With 15 jobs the delay of dimpl is 5 to 21 s, but most of it does not
    reach str0m: str0m starts on dimpl's metadata, not on its full build,
    so in the quietest pairs (runs 8 and 9 and the reviewer's) it started
    only 2 to 7 s later. And str0m is not the end of the path: in run 9 it
    ended 1 to 4 s before fileos-node did (39.4 to 47.1 s against 43.3 to
    49.2 s), and the reviewer saw it end
    within about 2 s of the fileos-node and `fileos` chain (39.8 to 42.5 s).
    So with 15 jobs the later start does not show in the build end beyond
    the noise. With 4 jobs str0m is the last unit of the whole build with
    either back end, in all 6 such timing pages kept (runs 3, 4 and 5), so
    there a delay goes straight into the clean build; but those pairs ran
    at load 14 to 28 (the 4-jobs pair of run 5 at load 7 and 16 has no
    timing pages). Today fileos-rtc is a leaf; at N6 fileos-node and the
    `fileos` program will wait for it, so str0m's end then counts more.
- So build time does not pick between ring and RustCrypto on this
  machine: the units and the later dimpl start are real, but a wall-time
  gap is not seen in the quiet pairs. On a 4-core or slower machine the
  later start may count; that is an owner check (the end of this page).

## 5. Which crates str0m brings (build units)

From the timing pages of the quiet run 6, "no libp2p" against "no libp2p +
str0m, RustCrypto": 60 new units, 100.2 s of single-core time in all
(runs 1 and 2: 146 s and 129 s, with more load). Against "no libp2p + str0m,
ring": 29 new units, 45.8 s. The biggest units (run 6):

| Crate                      | s    | Why it is there                                                                                                      |
| -------------------------- | ---- | -------------------------------------------------------------------------------------------------------------------- |
| str0m 0.26.0               | 21.0 | ICE, DTLS glue, SCTP glue, SDP, and all the media code                                                               |
| dimpl 0.9.0                | 9.7  | DTLS 1.2 and 1.3 (5.3 s in the ring build of run 6; over all pairs it moves too much to say the back end changes it) |
| sctp-proto 0.10.9          | 9.6  | SCTP                                                                                                                 |
| x509-cert 0.3.1            | 6.8  | RustCrypto only: certificates                                                                                        |
| crypto-bigint 0.7.11       | 5.4  | RustCrypto only (p256, p384)                                                                                         |
| combine 4.6.9              | 4.7  | str0m's SDP parser                                                                                                   |
| p384 0.14.0                | 4.4  | RustCrypto only                                                                                                      |
| zerocopy 0.8.66 (+ build)  | 5.0  | ppv-lite86 ← rand_chacha 0.9 ← rand 0.9 (sctp-proto)                                                                 |
| der_derive, der, const-oid | 10.5 | RustCrypto only (x509-cert)                                                                                          |
| nom 8.0.0                  | 3.0  | dimpl (Cargo.lock had an unused nom 7; it becomes 8)                                                                 |
| is 0.12.1                  | 2.5  | ICE agent and STUN codec                                                                                             |
| p256 0.14.0                | 2.0  | RustCrypto only                                                                                                      |
| time 0.3 + deranged        | 2.7  | dimpl ("formatting")                                                                                                 |
| rand_chacha 0.9 + rand 0.9 | 2.4  | sctp-proto 0.10                                                                                                      |
| md-5 0.11, sha1 0.11, crc  | 0.6  | TURN key, STUN (sha1 only with RustCrypto)                                                                           |
| the stub's own code        | 0.4  |                                                                                                                      |

Taken out with libp2p (run 6): 71 units, 65.2 s of single-core time
(hickory-proto 6.2, libp2p-relay 5.1, pin-project-internal 4.7,
data-encoding 4.3, libp2p-autonat 4.2, prost-derive 4.0, futures-macro 2.8,
libp2p-swarm 2.8, libp2p-identify 2.4, ...).

The str0m release with sctp-proto 0.11 should also take out rand 0.9,
rand_chacha, ppv-lite86 and zerocopy: about 7 to 14 s of single-core time.

str0m always builds its media code (RTP, bandwidth estimation, codecs);
there is no feature to leave it out. It is the longest single crate of the
stack (20 to 31 s).

## 6. Why the research number is low

The research gave 13 s wall and 39 s CPU for a clean build of its probe
(str0m `main` with RustCrypto). I built the same probe again here:

| What                                             | wall    | CPU     | load  |
| ------------------------------------------------ | ------- | ------- | ----- |
| probe, cargo's default dev profile (deps at -O0) | 21.1 s  | 62.7 s  | 29    |
| probe, fileOS dev profile (deps at opt-level 1)  | 41.3 s  | 151.8 s | 27    |
| this stub, RustCrypto, fileOS profile (2 runs)   | 41-45 s | 155.6 s | 30    |
| this stub, RustCrypto, deps at -O0               | 20.9 s  | 59.2 s  | 27    |
| this stub, ring, fileOS profile (2 runs)         | 39-44 s | 142 s   | 24-32 |

So the research number was with cargo's default profile, on a quiet
machine. fileOS builds dependencies at opt-level 1, and that makes this
stack about 2.5 times more CPU work. With the machine load here, the probe
was also about 1.6 times slower than in the research. The research's
statement "removing libp2p should more than pay for this" came from the
-O0 number; with the fileOS profile it does not hold (section 4).

In the stub alone (not in fileOS), ring and RustCrypto are close (142 s
against 156 s of CPU), because there ring itself (its C and assembly, built
with cc: 11 s) is new. In fileOS, ring and cc are already built for rustls
and fileos-auth, so they cost nothing more there.

## 7. The ring back end for dimpl

What works (all in `tests/handshake.rs` and the unit tests; all pass):

- ring to ring, DTLS 1.2 and DTLS 1.3, in the ring-only build
  (`--features fileos-rtc/ring`, 8 tests), which is the build that would
  ship. There dimpl has no features on.
- RustCrypto to RustCrypto, DTLS 1.2 and 1.3 (`--features
fileos-rtc/rust-crypto`, 6 tests).
- ring to RustCrypto and RustCrypto to ring (offerer and answerer), DTLS
  1.2 and 1.3, with both features on (13 tests). The test checks the
  version both sides agreed on. Note: with both on, dimpl is built with its
  `rust-crypto` feature, and that turns on `_crypto-common`, so the ring
  provider there runs on a different dimpl from the ring-only one. Before
  review all handshake tests ran only in this build; with ring alone the
  file had 0 tests.
- ring with `ring-curve-check` (ring plus dimpl's `_crypto-common`), 8
  tests.
- 1 MiB through a data channel in each case.
- dimpl checks a provider with test vectors when the config is built
  (`Config::build`). The ring provider passes it.

What the ring-only build does NOT do: dimpl 0.9.0 checks that the curve of
the peer's DTLS 1.3 CertificateVerify scheme is the curve of the peer's
certificate key (`verify_scheme_curve`, RFC 8446 section 4.4.3; in
`dtls13/client.rs` for the server's signature and `dtls13/server.rs` for the
client's) only under `cfg(feature = "_crypto-common")`. The ring-only build
does not have that feature, so the check is not compiled. Our ring
`Verifier` (`src/ring/dimpl_provider.rs`) calls dimpl's
`check_verify_scheme`, which, like dimpl's own providers, takes P-256 with
SHA-384 and P-384 with SHA-256 too (TLS 1.2 allows those). So with ring
alone, a DTLS 1.3 peer with a P-384 certificate that signs with
`ecdsa_secp256r1_sha256` (P-384 key, SHA-256) is taken. The signature is
still checked against the key in the certificate, and the certificate is
still checked against the signed fingerprint, so this does not let anyone
in without the key; it is a missing protocol check, not a missing
signature check. The provider can not do the check itself: dimpl gives it
the hash and the signature kind, but not the DTLS version or the scheme.
Fixes, for the owner to pick from:

- Turn on dimpl's `_crypto-common` with ring (`ring-curve-check`). It
  works (8 tests pass). It brings back x509-cert, der, der_derive,
  const-oid, spki, pkcs8, sec1, pem-rfc7468, flagset and base16ct: about
  18 s of the 31 s of single-core time of the RustCrypto-only units in run
  9 (1) (x509-cert alone 6.1 s), and dimpl waits for x509-cert again.
  Not p256, p384, crypto-bigint or ecdsa.
- Let the ring `Verifier` take only P-256 with SHA-256 and P-384 with
  SHA-384. That gives the DTLS 1.3 check, but it also refuses a DTLS 1.2
  peer that signs P-256 with SHA-384, which TLS 1.2 allows. Browsers
  should sign P-256 with SHA-256, but this spike did not test browsers.
- Ask dimpl upstream to do the check without `_crypto-common` (for
  example with the curve from the provider's own certificate reader), as
  part of offering the ring provider.

What it costs and what is different:

|                                                  | RustCrypto                                                                                                                                                                                                                                           | ring                                                                                                                                                                                                                    |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Our code (lines, no blank, no comment, no tests) | about 340 (226 of them the SRTP file copied from str0m-rust-crypto)                                                                                                                                                                                  | about 850 (444 dimpl provider port, 251 str0m provider and SRTP, 159 certificate DER)                                                                                                                                   |
| Code we must keep in step with dimpl             | none (dimpl's own provider)                                                                                                                                                                                                                          | the provider port, when dimpl's provider traits change                                                                                                                                                                  |
| New crates in fileOS (native build)              | about 30: p256, p384, ecdsa, elliptic-curve, crypto-bigint, primefield, primeorder, ff, group, wnaf, rfc6979, sec1, der, der_derive, const-oid, spki, pkcs8, pem-rfc7468, base16ct, x509-cert, flagset, sha1, aes-gcm, ghash, polyval, ctr, ccm, ... | 1: `aes` (ring has no single AES block, needed for SRTP key steps, AES-CM and the DTLS 1.3 record number mask)                                                                                                          |
| Single-core build time of those crates           | 20 to 47 s (in-workspace runs, every pair; it moves with the load), 30 s (stub alone)                                                                                                                                                                | 0.5 s (`aes`; the RustCrypto build has it too)                                                                                                                                                                          |
| Effect on the clean build (wall)                 | dimpl starts later than with ring in every pair (5 to 21 s with 15 jobs, 17 to 76 s with 4), str0m in 11 of 12 pairs, but only 2 to 7 s later in the quietest pairs                                                                                  | no wait for x509-cert. No wall-time gap can be measured on a quiet 15-core machine (quietest pairs: -1.2, -0.5, +1.6, -1.2 s); 4 cores or a slow machine: owner check (section 4)                                       |
| DTLS 1.3 scheme-curve check (RFC 8446)           | yes (dimpl's `_crypto-common` is on)                                                                                                                                                                                                                 | NO in the ring-only build; yes with `ring-curve-check`, which brings x509-cert and der back (see above)                                                                                                                 |
| DTLS key and certificate from the node seed      | yes: HKDF → P-256 key, and RFC 6979 signatures, so the same seed gives the same bytes                                                                                                                                                                | NO: ring can not load a private key without its public key, can not compute the public key from given bytes, and its ECDSA signatures are random. The node must make the key once and keep the key and the certificate. |
| Cipher suites                                    | dimpl's: AES-GCM, ChaCha20-Poly1305, and PSK AES-CCM-8                                                                                                                                                                                               | the same without PSK AES-CCM-8 (ring has no CCM; WebRTC does not use PSK)                                                                                                                                               |
| Private key formats                              | PKCS#8, SEC1, PEM                                                                                                                                                                                                                                    | PKCS#8 only (fileOS always gives PKCS#8)                                                                                                                                                                                |
| Certificate reading                              | x509-cert                                                                                                                                                                                                                                            | our small DER reader (takes v1 and v3; refuses cut input)                                                                                                                                                               |

Things I learned on the way, which a ring provider must keep in mind:

- dimpl's provider check wants all 16 bytes of the AES record number mask.
  ring's QUIC header protection key gives only 5 (enough for DTLS 1.3 in
  practice, but the check failed with "encrypt_sn produced wrong mask"). So
  `aes` is needed for AES; ChaCha20 works with ring's QUIC key.
- str0m makes SRTP keys after every DTLS handshake, also with data channels
  only, so the SRTP provider must work even though data channels never use
  it.

## 8. Other findings for later packages

- **`is` is an ICE STUN codec, not a general one (affects T1 and N3).**
  `is::stun::StunMessage::parse` 0.12.1 refuses a Binding request with no
  MESSAGE-INTEGRITY, USERNAME or PRIORITY, and a Binding answer with no
  MESSAGE-INTEGRITY. A browser's request to a STUN server, and the answer
  of a public STUN server, have none of them. So the plan's "STUN binding
  server on the `is::stun` codec" (T1) and the STUN binding client (N3) can
  not use `parse` for those; they need their own small reader (or a change
  upstream). The builder (`StunMessageBuilder`) is fine for writing them.
  Test: `is_does_not_read_a_binding_request_or_answer_with_no_integrity`.
- **str0m 0.26.0 makes the ICE password with fastrand**, not a secure random
  source (`Id::random` uses `NonCryptographicRng`). RFC 8445 says it MUST be
  unguessable. In fileOS the signed fingerprint protects the line, but the
  next str0m release (with `secure_random` in the provider) fixes this; do
  not ship N6 on 0.26.0 without setting the ICE credentials from a secure
  source.
- `cargo update` turns the unused nom 7.1.3 in Cargo.lock into nom 8 (dimpl).

## Recommendation

1. **G1: DTLS with dimpl on our ring provider**, and str0m with no back end
   feature, if S1's browser tests (Chrome, Firefox, Safari) pass against
   it. If they do not, or if the owner does not want to keep a crypto
   provider of our own, use dimpl's RustCrypto provider; it also fits the
   budget today.
   - For ring: it is the rule fileOS has for TLS already, and it adds no
     crypto crate family (one small crate, `aes`). It also has 30 or 31
     fewer build units (20 to 47 s of single-core time), and dimpl does not
     wait for x509-cert. But on a quiet 15-core machine no clean-build
     wall-time gap can be measured (quietest pairs: -1.2, -0.5, +1.6 and
     -1.2 s), so build time is not a reason for ring here. Whether it is on
     the 4-core reference machine or a slow NAS, once fileos-node depends on
     fileos-rtc (N6), is an owner check.
   - Against ring: about 850 lines of our own code to keep in step with
     dimpl, and the node must keep its DTLS key and certificate on disk
     (a few hundred bytes) to keep one fingerprint; it can not make them again
     from its seed. dimpl checks the provider with its own test vectors when
     a config is built, which lowers the risk of a wrong port. The dimpl
     that ships with ring is not the dimpl of the cross tests: with ring
     alone dimpl has no `_crypto-common`, so its DTLS 1.3 code does not
     check that the peer's scheme curve is its certificate curve (section
     7). The ring-only build has its own handshake tests (DTLS 1.2 and 1.3,
     1 MiB), and they pass. To get the check back, use `ring-curve-check`
     (this gives back much of the build gain), make the `Verifier`
     stricter, or get dimpl to change.
   - Offer the ring provider to dimpl upstream (dimpl already has one for
     aws-lc-rs that is almost the same code), so that it can become a dimpl
     feature and leave our tree.
   - Rule text for CONTRIBUTING if ring is chosen: "TLS is rustls with ring.
     DTLS in WebRTC is dimpl with the fileOS ring provider. No aws-lc, no
     OpenSSL." If RustCrypto is chosen: "DTLS in WebRTC is dimpl with its
     RustCrypto provider."
2. **Wait for the str0m release after 0.26.0** (sctp-proto 0.11, no rand
   0.9, `secure_random` in the provider) before N1 merges, or merge N1 with
   two deny skips (`rand@0.9.5`, `rand_core@0.9.5`) and a note to take them
   out. Do not use a git dependency: deny.toml refuses unknown git sources.
3. Take libp2p out at N6 as planned. Then take out the deny skips that
   match nothing any more (section 2).
4. T1 and N3 need their own reader for plain STUN Binding messages
   (section 8).

## Raw data

`data/` has the raw results: `run*.jsonl` (one line per variant and run,
from `measure.py`), `pairs.txt` (`pairs.py` on the RustCrypto and ring
timing pages of each run), `tree-deny-*.txt` (the trees and deny result per
variant) and `standalone.txt` (the stub and the research probe built
alone). The cargo timing pages (about 300 KB each) are not kept; run
`measure.py` again to get them. Run 5 measured each back end twice, but
`measure.py` names a timing page after its variant, so only the second
pair's pages were left; `pairs.txt` has no line for its first pair. Run 9
used one output folder per pair, so both of its pairs are in `pairs.txt`.

## Deviations from the plan

- The plan's file list for S4 was only `spikes/budget/RESULTS.md`. I added
  the stub crate, the variant scripts and the libp2p-free fileos-net stub,
  because the plan's tests need them.
- I did not add `[workspace] exclude = ["spikes/*"]` to the root
  Cargo.toml: cargo did not need it. `spikes/budget` is a workspace of its
  own (own Cargo.lock), and the root workspace only lists `crates/*` and
  `apps/*`.
- The stub uses str0m 0.26.0 from crates.io, not str0m `main` as the
  research probe did, because fileOS takes only crates.io sources. So the
  stub has no `secure_random` in its provider, and it has sctp-proto 0.10
  with rand 0.9.
- "budget" numbers come from `measure.py`, which runs the same cargo
  commands as `scripts/budget.py` and adds CPU time and load. I did not
  change budget.py.
- "The 4-core reference" was not available to me: the `--jobs 4` runs are on
  a 15-core machine that other builds were using.
- The plan's test "cargo deny check passes with no rand 0.9" fails on str0m
  0.26.0 (section 2). I did not add skips to make it pass.
- The plan chose dimpl's RustCrypto provider at G1. I recommend ring, with
  S1's browser tests and the missing DTLS 1.3 curve check (section 7) as
  the conditions. The reasons are the "ring for TLS" rule and no new
  crypto crate family, not build time: on a quiet 15-core machine no
  clean-build wall-time gap between the two can be measured (section 4).
  With ring, the DTLS certificate can not come from the node seed (plan I8
  and N1 assume it can); the node keeps it on disk instead.

## Checks only the owner can do

- Run `budget` (and `measure.py --jobs 4 today nolibp2p-rc nolibp2p-ring`)
  on the 4-core reference machine with nothing else running, to get clean
  numbers; this machine was shared the whole time.
- Run the same on a NAS-class machine (for example an x86 Synology or an
  ARM box), where the fileOS build may really be done.
- Decide G1 (RustCrypto or ring for DTLS) and the wording of the DTLS rule
  in CONTRIBUTING.md and CONTRIBUTING.zh-CN.md. If ring: decide how to get
  the DTLS 1.3 scheme-curve check back (section 7).
- Decide whether N1 may merge on str0m 0.26.0 with two deny skips, or must
  wait for the next str0m release.
- A real browser against the ring provider and the RustCrypto provider
  (Chrome, Firefox, Safari on desktop, and Safari on iPhone and Chrome on
  Android phones): this spike only tested str0m against str0m. S1 does the
  browser matrix; it should run once with each provider if ring stays an
  option.
- Networks in mainland China and phone networks are not touched by this
  spike (no network code ran outside one process).
