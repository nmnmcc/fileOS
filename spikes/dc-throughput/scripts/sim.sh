#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The simulation matrix: both peers in one process on a made clock, so the
# numbers show SCTP itself, not the CPU or the IO loop. Same seed, same result.
set -u
out=${1:-results/sim.jsonl}
BIN=${BIN:-target/release/dc-throughput}
for rate in 0 100 1000; do
  for rtt in 1 30 100 200; do
    half=$(awk "BEGIN{print $rtt/2}")
    for loss in 0 1; do
      for buf in 128KiB 1MiB 4MiB 16MiB; do
        mm=$buf
        [ "$buf" = 128KiB ] && mm=256KiB
        line=$("$BIN" sim --delay-ms "$half" --loss "$loss" --rate-mbit "$rate" --queue-ms 50 \
          --buf "$buf" --max-msg "$mm" --total 256MiB --max-secs 20 | grep -E '^SIM')
        echo "{\"rtt\":$rtt,\"loss\":$loss,\"rate_mbit\":$rate,\"buf\":\"$buf\",\"out\":\"${line%% *}\",\"r\":${line#* }}" | tee -a "$out" | cut -c1-160
      done
    done
  done
done
