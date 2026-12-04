#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Browser to node download, on macOS: scripts/browser.sh <out.jsonl> <browser> <total> <channels> <buf> [rtt loss]
# <browser> is chrome or firefox (both headless). With rtt and loss, the
# packets go through our relay. Writes one JSON line per run.
set -u
out=$1 browser=$2 total=$3 channels=$4 buf=$5 rtt=${6:-} loss=${7:-0}
BIN=${BIN:-target/release/dc-throughput}
tmp=$(mktemp -d)
lan=$(ipconfig getifaddr en0)
port() { python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
http=127.0.0.1:$(port)
node=$(port)
relay_pid=
if [ -n "$rtt" ]; then
  ra=$(port) rb=$(port)
  half=$(awk "BEGIN{print $rtt/2}")
  mkfifo "$tmp/relay-in"
  "$BIN" relay --a "0.0.0.0:$ra" --b "127.0.0.1:$rb" --to-b "127.0.0.1:$node" --delay-ms "$half" --loss "$loss" \
    <"$tmp/relay-in" >"$tmp/relay.out" &
  relay_pid=$!
  exec 3>"$tmp/relay-in"
  bind=127.0.0.1:$node advertise=$lan:$ra
else
  bind=$lan:$node advertise=$lan:$node
fi
"$BIN" serve --http "$http" --bind "$bind" --advertise "$advertise" --total "$total" --buf "$buf" >"$tmp/serve.out" &
serve_pid=$!
sleep 0.5
bytes=$(python3 -c "
s='$total'
m={'GiB':1<<30,'MiB':1<<20,'KiB':1<<10}
print(next((int(s[:-3])*v for k,v in m.items() if s.endswith(k)), s))")
url="http://$http/?total=$bytes&channels=$channels&max-secs=${SECS:-30}"
case $browser in
chrome)
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --user-data-dir="$tmp/profile" \
    --no-first-run --no-default-browser-check "$url" >"$tmp/browser.log" 2>&1 &
  ;;
firefox)
  mkdir -p "$tmp/profile"
  /Applications/Firefox.app/Contents/MacOS/firefox --headless --no-remote --profile "$tmp/profile" "$url" \
    >"$tmp/browser.log" 2>&1 &
  ;;
esac
for _ in $(seq 150); do
  grep -q '^RESULT ' "$tmp/serve.out" && break
  sleep 0.5
done
# CPU time of every process of this browser run (it has its own profile folder).
bcpu=$(ps -A -o time=,command= | grep -F "$tmp/profile" | grep -v grep | awk '{
  n=split($1,a,":"); s=0; for(i=1;i<=n;i++) s=s*60+a[i]; t+=s } END {print t+0}')
pkill -f "$tmp/profile" 2>/dev/null
kill "$serve_pid" 2>/dev/null
relay='null'
if [ -n "$relay_pid" ]; then
  exec 3>&-
  wait "$relay_pid"
  relay=$(sed -n 's/^RELAY //p' "$tmp/relay.out")
fi
b=$(sed -n 's/^BROWSER //p' "$tmp/serve.out")
r=$(sed -n 's/^RESULT //p' "$tmp/serve.out")
load=$(sysctl -n vm.loadavg | awk '{print $2}')
echo "{\"browser\":\"$browser\",\"total\":\"$total\",\"channels\":$channels,\"buf\":\"$buf\",\"rtt\":\"${rtt:-0}\",\"loss\":\"$loss\",\"load1\":$load,\"browser_cpu_s\":$bcpu,\"page\":${b:-null},\"node\":${r:-null},\"relay\":${relay:-null}}" | tee -a "$out"
rm -rf "$tmp"
