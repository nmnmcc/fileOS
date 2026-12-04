#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Linux runs, in a container of its own (its own network namespace), so
# netem on lo touches nothing else. From the spike folder on the Mac:
#
#   docker build -t fileos-s2-linux scripts/linux-image
#   docker run --rm -v "$PWD":/s -w /s -e CARGO_TARGET_DIR=/s/target-linux \
#     -e CARGO_HOME=/s/.cargo-linux fileos-s2-linux cargo build --release
#   docker run --rm --cap-add NET_ADMIN -v "$PWD":/s -w /s fileos-s2-linux scripts/linux.sh <part>...
#
# lo gets an MTU of 1500 and no segment offloads, so TCP sends packets of
# the same size as a real network, and netem drops single packets, not
# 64 KiB blocks.
set -eu
ip link set lo mtu 1500
ethtool -K lo tso off gso off gro off >/dev/null 2>&1 || true
export BIN=target-linux/release/dc-throughput
for part in "$@"; do
  case $part in
  lan) REPEAT=${REPEAT:-3} SECS=20 scripts/matrix.sh results/linux-lan.jsonl lan chan ;;
  netem) NETEM=1 REPEAT=${REPEAT:-2} SECS=15 scripts/matrix.sh results/linux-netem.jsonl netem ;;
  relay) REPEAT=${REPEAT:-2} SECS=15 scripts/matrix.sh results/linux-relay.jsonl relay ;;
  esac
done
