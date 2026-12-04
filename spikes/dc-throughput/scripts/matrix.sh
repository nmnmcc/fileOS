#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The S2 matrix. Usage: scripts/matrix.sh <out.jsonl> <part>...
# Parts: lan, relay, tls, chan. BIN and REPEAT can be set from outside.
# With NETEM=1 (Linux, root) the delay and loss come from netem on lo, not
# from our relay, and TCP goes through the same netem.
set -u
out=$1
shift
BIN=${BIN:-target/release/dc-throughput}
REPEAT=${REPEAT:-3}
SECS=${SECS:-20}

run() {
  for _ in $(seq "$REPEAT"); do
    "$BIN" bench --max-secs "$SECS" "$@" | grep '^BENCH ' | sed 's/^BENCH //' >>"$out"
    tail -n1 "$out" | cut -c1-220
  done
}

# Each way gets half the round trip and the full loss chance.
net() { # rtt loss -> relay flags, or set netem
  local half
  half=$(awk "BEGIN{print $1/2}")
  if [ "${NETEM:-0}" = 1 ]; then
    tc qdisc replace dev lo root netem delay "${half}ms" loss "$2%" limit 100000
    echo "--delay-ms $half --loss $2 --label netem"
  else
    echo "--relay --delay-ms $half --loss $2"
  fi
}

for part in "$@"; do
  case $part in
  lan)
    # Straight over loopback: no relay, no delay, no loss.
    for buf in 128KiB 1MiB 4MiB; do
      run --kind dc --total 1GiB --buf "$buf"
    done
    run --kind dc --total 1GiB --buf 4MiB --max-msg 4MiB
    run --kind tls --total 1GiB
    # TCP with segments of an Ethernet-sized packet. macOS lo0 has an MTU
    # of 16384, so with no limit TCP moves 16 KB segments there.
    run --kind tls --total 1GiB --mss 1448
    ;;
  chan)
    for ch in 1 4; do
      run --kind dc --total 1GiB --channels "$ch"
      # shellcheck disable=SC2046
      run --kind dc --total 1GiB --channels "$ch" $(net 30 0)
      # shellcheck disable=SC2046
      run --kind dc --total 1GiB --channels "$ch" --buf 4MiB --max-msg 4MiB $(net 100 1)
    done
    ;;
  relay | netem)
    for rtt in ${RTTS:-1 30 100 200}; do
      for loss in 0 1; do
        f=$(net "$rtt" "$loss")
        for cfg in "--buf 128KiB" "--buf 1MiB" "--buf 4MiB" "--buf 4MiB --max-msg 4MiB" "--buf 16MiB --max-msg 16MiB"; do
          # shellcheck disable=SC2086
          run --kind dc --total 1GiB $cfg $f
        done
        if [ "${NETEM:-0}" = 1 ]; then
          # shellcheck disable=SC2086
          run --kind tls --total 1GiB $f
        fi
      done
    done
    if [ "${NETEM:-0}" = 1 ]; then tc qdisc del dev lo root; fi
    ;;
  esac
done
