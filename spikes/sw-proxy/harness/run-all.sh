#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Runs every measurement of the spike, one after the other (they share the
# node's request log). The node and the services must run.
set -u
cd "$(dirname "$0")"
mkdir -p out
node lab.mjs chromium,firefox,webkit A,B > out/run-lab.log 2>&1
node memory.mjs chromium,firefox,webkit 3 > out/run-memory.log 2>&1
node services.mjs chromium,firefox,webkit B,A immich,jellyfin,hass > out/run-services.log 2>&1
SPIKE_HTTPS=1 node services.mjs chromium,firefox,webkit B,A vaultwarden > out/run-services-https.log 2>&1
echo done > out/run-all.done
