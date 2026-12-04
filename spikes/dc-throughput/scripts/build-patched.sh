#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Build with a str0m that takes S2_SCTP_RTO_MIN_MS from the environment
# (patches/str0m-sctp-rto-min.patch), into target-rto/.
set -eu
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/str0m-0.26.0 | head -n1)
rm -rf vendor-str0m
cp -R "$src" vendor-str0m
chmod -R u+w vendor-str0m
patch -d vendor-str0m -p1 <patches/str0m-sctp-rto-min.patch
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target-rto} cargo build --release \
  --config 'patch.crates-io.str0m.path="vendor-str0m"' "$@"
# The patch writes itself into Cargo.lock; put the crates.io str0m back.
cargo tree --offline >/dev/null
