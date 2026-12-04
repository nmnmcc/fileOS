# SPDX-License-Identifier: AGPL-3.0-only
# Ubuntu 24.04 with Rust 1.97, tc (netem) and ethtool, for scripts/linux.sh.
FROM ubuntu:24.04
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends rustc-1.97 cargo-1.97 gcc libc6-dev iproute2 ethtool ca-certificates procps python3 && rm -rf /var/lib/apt/lists/*
ENV PATH=/usr/lib/rust-1.97/bin:$PATH
