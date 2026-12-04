#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Spike S5, no TURN: (1) plain UDP as a baseline, (2) ICE-TCP, where the node
# has only a passive TCP candidate, (3) the empty-message check.
#   LAN_IP  an address of this machine that browsers use for host candidates
#   RUNS    runs per case (default 3)
set -euo pipefail
cd "$(dirname "$0")"
LAN_IP=${LAN_IP:-192.168.124.11}
RUNS=${RUNS:-3}
OUT=results
mkdir -p "$OUT"

node() { # label, node flags
  ./target/release/s5node --http 127.0.0.1:18581 $2 > "$OUT/node-$1.log" 2>&1 &
  NODE=$!
  sleep 1
}
run() { # label, query
  for i in $(seq "$RUNS"); do
    uv run --offline browsers.py --url "http://localhost:18581/?$2" --label "$1" --out "$OUT/direct.jsonl" > /dev/null
  done
}

node udp "--udp $LAN_IP:50000"
run udp-direct "policy=all&n=8"
run empty-message "policy=all&empty=1"
kill $NODE

node ice-tcp "--tcp $LAN_IP:50001"
run ice-tcp-passive "policy=all&n=8"
kill $NODE
