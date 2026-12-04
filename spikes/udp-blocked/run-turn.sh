#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Spike S5: browsers on a "UDP-blocked" network reach a str0m node only
# through coturn (relay-only ICE policy, TURN over TCP, TLS or UDP).
# Needs: Docker (OrbStack), uv, the Playwright browsers, a release build.
#
#   NODE_IP   the Mac's address on the OrbStack bridge (coturn relays to it)
#   LAN_IP    an address of the Mac that Firefox can reach (not loopback)
#   CERTS     a folder for cert.pem and key.pem; a self-signed P-256 pair
#             (named curve: BoringSSL refuses explicit curve parameters) is
#             made there if it is missing
#   RUNS      how many times to run each case (default 3)
set -euo pipefail
cd "$(dirname "$0")"
NODE_IP=${NODE_IP:-192.168.139.3}
LAN_IP=${LAN_IP:-192.168.124.11}
CERTS=${CERTS:?set CERTS}
RUNS=${RUNS:-3}
OUT=results
mkdir -p "$OUT" vectors "$CERTS"
if [ ! -f "$CERTS/cert.pem" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve \
    -nodes -keyout "$CERTS/key.pem" -out "$CERTS/cert.pem" -days 30 -subj /CN=localhost \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  chmod 644 "$CERTS/key.pem"
fi

docker rm -f s5-coturn >/dev/null 2>&1 || true
docker run -d --name s5-coturn -p 443:3478/tcp -p 3478:3478/tcp -p 3478:3478/udp -p 8443:5349/tcp \
  -v "$PWD/coturn.conf:/etc/coturn/turnserver.conf:ro" -v "$CERTS:/certs:ro" \
  coturn/coturn -c /etc/coturn/turnserver.conf >/dev/null
sleep 3

./target/release/s5node --http 127.0.0.1:18580 --udp "$NODE_IP:50000" > "$OUT/node-turn.log" 2>&1 &
NODE=$!
trap 'kill $NODE 2>/dev/null; docker logs s5-coturn > "$OUT/coturn.log" 2>&1; docker rm -f s5-coturn >/dev/null' EXIT
sleep 1

run() { # label, turn url, browsers, extra browsers.py flags
  for i in $(seq "$RUNS"); do
    uv run --offline browsers.py --url "http://localhost:18580/?policy=relay&n=8&turn=$2" \
      --browsers "$3" --label "$1" --out "$OUT/turn.jsonl" ${4:-} > /dev/null
  done
}

# 1. TURN over TCP on port 443, straight to coturn.
run tcp-443 "turn:127.0.0.1:443?transport=tcp" chromium,webkit
run tcp-443-lan "turn:$LAN_IP:443?transport=tcp" firefox
# 2. TURN over TLS (self-signed certificate), straight to coturn.
run tls-8443-selfsigned "turns:localhost:8443?transport=tcp" chromium,webkit,firefox
#    The same with Chrome told to take any certificate: shows the cause.
run tls-8443-ignore-cert-errors "turns:localhost:8443?transport=tcp" chromium --chrome-arg=--ignore-certificate-errors
# 3. UDP TURN, for comparison (a network that lets UDP out).
run udp-3478 "turn:$LAN_IP:3478" chromium,webkit,firefox

# 4. Capture the TURN messages each browser sends (one run each).
cap() { # label, proxy flags, turn url, browser, extra browsers.py flags
  python3 -I capture/turnproxy.py $2 --to 127.0.0.1:3478 --out "vectors/turn-$1-$4.jsonl" &
  local P=$!
  sleep 1
  uv run --offline browsers.py --url "http://localhost:18580/?policy=relay&n=1&turn=$3" \
    --browsers "$4" --label "capture-$1" --out "$OUT/capture.jsonl" ${5:-} > /dev/null
  kill $P
}
for b in chromium webkit firefox; do
  rm -f vectors/turn-*-$b.jsonl
  cap tcp "--tcp 0.0.0.0:4443" "turn:$LAN_IP:4443?transport=tcp" $b
  cap udp "--udp 0.0.0.0:3479" "turn:$LAN_IP:3479" $b
done
# TLS: only Chrome told to take any certificate gets through (see above).
cap tls "--tls 0.0.0.0:4444 --cert $CERTS/cert.pem --key $CERTS/key.pem" "turns:localhost:4444?transport=tcp" \
  chromium --chrome-arg=--ignore-certificate-errors
