#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# How long a small message waits behind bulk data in the same Rtc: channel
# c0 sends a 16-byte message every 100 ms, channel c1 sends bulk data.
set -u
out=${1:-results/macos-hol.jsonl}
BIN=${BIN:-target/release/dc-throughput}
run() {
  for _ in 1 2; do
    "$BIN" bench --kind dc --relay --channels 2 --ping-ms 100 --total 1GiB --max-secs 10 "$@" |
      grep '^BENCH ' | sed 's/^BENCH //' >>"$out"
    tail -n1 "$out" | cut -c1-200
  done
}
for buf in 128KiB 1MiB 4MiB; do
  run --delay-ms 15 --loss 0 --buf $buf --max-msg 4MiB
  run --delay-ms 15 --loss 0 --buf $buf --max-msg 4MiB --rate-mbit 100 --queue-ms 50
done
for buf in 128KiB 1MiB 4MiB; do
  run --delay-ms 15 --loss 1 --buf $buf --max-msg 4MiB
done
# No bulk at all: what the ping alone sees.
run --delay-ms 15 --loss 0 --buf 1MiB --max-msg 4MiB --no-bulk
run --delay-ms 15 --loss 0 --buf 1MiB --max-msg 4MiB --no-bulk --rate-mbit 100 --queue-ms 50
