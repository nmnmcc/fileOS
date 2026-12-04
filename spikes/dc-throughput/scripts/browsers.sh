#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The browser part of S2 on macOS: headless Chrome and Firefox download
# 256 MiB from a node. Safari has no headless mode; see RESULTS.md.
set -u
out=${1:-results/macos-browser.jsonl}
for b in chrome firefox; do
  for _ in 1 2; do
    scripts/browser.sh "$out" $b 256MiB 1 128KiB
    scripts/browser.sh "$out" $b 256MiB 1 1MiB
    scripts/browser.sh "$out" $b 256MiB 1 4MiB
    scripts/browser.sh "$out" $b 256MiB 4 4MiB
    scripts/browser.sh "$out" $b 256MiB 1 4MiB 30 0
    scripts/browser.sh "$out" $b 256MiB 1 4MiB 100 0
    scripts/browser.sh "$out" $b 256MiB 1 4MiB 30 1
  done
done
