# Spike S3: the Service Worker web proxy, results

This spike checks test 7 of the design page (`dev/selfhost`, draft pull
request #57): can a Service Worker on a service's own origin send the
requests of an outside service's web pages, as they are, over a WebRTC line
that a "fileos.app" page holds, to a str0m node that is the reverse proxy?

The owner's rules for this spike were followed: nothing in the proxied pages
is rewritten (no HTML, JS or CSS changes, no injected script, no `Location`
or CSP edits), there is no cookie mirror through `document.cookie` hooks, and
WebSocket is not made to work (another task checks it). This branch is never
merged. Its draft pull request is the evidence.

All numbers below were measured on one machine, on 2026-12-04. None is made
up. Where a number is from one run only, it says so.

## In short

- **It works with the pages as they are.** Immich, Jellyfin, Vaultwarden and
  the Home Assistant sign-in page load, sign in and do their main work
  through the line in Chromium, Firefox and WebKit: photos, upload, video
  with seeking (Range and 206), making a vault item. No page was changed.
  The services had their fileOS address set as their public address, and
  the node set `Host` and `X-Forwarded-*`. In topology B, over every request
  of each flow, from the first load to the last step, only one answer had a
  `Location` (Jellyfin's relative `web/`), and none pointed at the
  service's own port, so no `Location` mapping was needed.
- **Use topology B, not A.** B: the service origin is the top page, and a
  hidden "fileos.app" frame holds the line. A: "fileos.app" is the top page,
  and each service is a frame of another site in it. A breaks real services:
  Home Assistant (`X-Frame-Options: SAMEORIGIN`) and Vaultwarden
  (`frame-ancestors 'self'`) will not show in a frame of another site, in
  all three engines; in WebKit, cookies in such a frame are blocked, so
  Immich cannot sign in. B has none of these problems.
- **The design needs one change to work with "nothing is injected".** Our
  code (the frame that holds the hidden line frame and gives the Service
  Worker its port) cannot be in the service's page. So the top page of a
  service origin is fileOS's own small frame page, and the service's page
  is in a frame of the same origin in it. All services worked like this.
- **WebSocket:** Home Assistant does not work without it (after sign-in it
  shows "Unable to connect to Home Assistant"). Immich, Jellyfin and
  Vaultwarden work without it but lose live updates.
- **The Cookie Store API works** in all three engines (Chromium 159,
  Firefox 159, WebKit 27.2) on the service origin at the top. HttpOnly
  cookies stay in the node's jar and never reach the browser.
- **Problems to fix before production:** the line carries only 30 to 55
  MiB/s on one machine (the line is the limit, not the Service Worker); the
  first video seek on a new line, made at once after the video starts,
  takes 1.1 to 4.2 s (in all engines); other seeks take 44 to 376 ms
  through the line against 53 to 183 ms straight, but 11 of 287 took 0.6 to
  1.3 s (see "Video seek" below); in B the "fileos.app" frame's storage is
  in a partition (it is a frame of another site), so it does not see the
  keys of fileos.app itself.
- **Memory:** during a 500 MiB download, Chromium and WebKit grew less
  through the line than straight from the service. Firefox grew by 1.3 GB
  or more in both ways; through the line it had 360 to 460 MiB more 10 s
  after the end (see "Memory" below). Most of Firefox's growth is not the
  line.

## What was built

All of it is in `spikes/sw-proxy/`. It is not in the fileOS workspace: the
node has its own `Cargo.toml` (with an empty `[workspace]`) and lockfile.

| Part                             | File                                  | What it does                                                                                                                                                                                                                                                                                                                                   |
| -------------------------------- | ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Node (Rust, str0m 0.26)          | `node/src/main.rs`                    | Takes WebRTC offers (HTTP POST of the SDP), keeps one str0m `Rtc` and UDP socket for each line, and is the reverse proxy (reqwest) to the services. One data channel, frames with a request id, credit both ways (1 MiB window). Sets `Host`, `X-Forwarded-Host/Proto/For`, `Origin` for non-GET, `Accept-Encoding: gzip`. Logs every request. |
| Cookie jar                       | `node/src/jar.rs`                     | One jar for each browser session and service. HttpOnly cookies stay here. Cookies scripts can read are also sent to the Service Worker.                                                                                                                                                                                                        |
| Lab service                      | `node/src/lab.rs`                     | A small outside service on 127.0.0.1:9000 with exact tests: big bodies, Range, upload hash, cookies, redirect, SSE, gzip, `X-Frame-Options`, `frame-ancestors`, its own Service Worker.                                                                                                                                                        |
| Static host                      | `node/src/main.rs` (`service_host`)   | What the project's static host for the app domain would do: gives `frame.html` for every path, `/__fileos/sw.js`, and **404 for any other Service Worker script** (requests with `Service-Worker: script`).                                                                                                                                    |
| The line page ("fileos.app")     | `web/fileos/line.js`, `line.html`     | Holds the RTCPeerConnection. Binds each MessagePort to one service, from the origin of the frame that gave it (`event.origin`), never from the message.                                                                                                                                                                                        |
| Topology A shell                 | `web/fileos/shell.html`               | "fileos.app" at the top with the service as a frame of another site.                                                                                                                                                                                                                                                                           |
| fileOS frame on a service origin | `web/service/frame.html`, `frame.js`  | Registers the Service Worker, makes the hidden line frame (B) or uses the parent (A), gives the worker a port, shows the service's page as it is in a frame of the same origin, keeps the address bar in step (B).                                                                                                                             |
| Service Worker                   | `web/service/sw.js`                   | Only a router. Other origins go to the network; `/__fileos/` goes to the static host; a top-level page load gets `frame.html`; the rest goes on the port as a stream with credit. Finds a port again after a cold start (`clients.matchAll` and a "need-port" message to the fileOS frames).                                                   |
| Outside services                 | `docker-compose.yml`, `hass/`, `tls/` | Immich 3.4.2, Jellyfin 12.4.0, Vaultwarden 1.37.5 (web vault 2026.10.1), Home Assistant 2026.12.0, each with its fileOS origin as its public address. Caddy for HTTPS (only for Vaultwarden, see below).                                                                                                                                       |
| Set-up                           | `setup/setup.py`                      | Accounts, Immich's public address and onboarding, a Jellyfin library, Home Assistant onboarding and its reverse proxy settings.                                                                                                                                                                                                                |
| Measurements                     | `harness/*.mjs`                       | Playwright 1.65.1: `lab.mjs`, `services.mjs`, `throughput.mjs`, `seekprobe.mjs` (one video seek, the same way through the line and straight), `seek.mjs`, `memory.mjs` with `rss.mjs` (memory of the one browser under test), `run-all.sh`.                                                                                                    |

Origins: "fileos.app" is `http://fileos.localhost:8080`; a service is
`http://<svc>.fam.localhost:8080`, the design's `<app>.<family>.<app domain>`
with `localhost` as the app domain. `localhost` is not in the Public Suffix
List, so browsers take it as a public suffix: `fileos.localhost` and
`fam.localhost` are different sites, and all services of one family are one
site (see "Problems found in the design" below). All three engines treat
`*.localhost` as a secure context with Service Workers, Cookie Store and
RTCPeerConnection (checked first).

## How to run it again

```sh
cd spikes/sw-proxy
docker compose up -d                       # Immich, Jellyfin, Vaultwarden, Home Assistant, Caddy
python3 -I setup/setup.py .data/media      # after making .data/media (see below)
python3 -I setup/setup.py --promote-hass
(cd node && cargo build --release)         # use CARGO_TARGET_DIR=../target
./target/release/sw-proxy-node &           # http://fileos.localhost:8080
(cd harness && npm ci && ./run-all.sh)     # results in harness/out/
```

`.data/media` holds `test-720p.mp4` (120 s, 1280x720, H.264 at 4 Mbit/s,
AAC, faststart) and some JPEG files made with ffmpeg (`testsrc2` and
`mandelbrot`). For the Vaultwarden run, start the services with
`VW_DOMAIN=https://vaultwarden.fam.localhost:9443` and run
`SPIKE_HTTPS=1 node services.mjs ... vaultwarden`.

## Where and how it was measured

- Apple M5 Pro, 48 GiB, macOS 27.2.1. Browsers from Playwright 1.65.1:
  Chromium 159.0.8154.6, Firefox 159.0, WebKit 27.2. All headless.
- The node offered a host candidate on the LAN address (192.168.124.11), not
  loopback, because Firefox does not use loopback candidates by default.
  Browser and node are on one machine, so every network time here is
  close to zero. Real lines will add their own time.
- Other programs were building Rust on the same machine during the runs
  (load average from 2 to over 70). Throughput numbers moved by up to 2x
  between runs because of this. The lab run in the tables had a load of
  about 10 to 16.
- **Playwright is not like the real browsers in two ways that matter here,
  and the harness undoes both** (`harness/launch.mjs`): it starts Chromium
  with `ThirdPartyStoragePartitioning` turned off, and it starts Firefox
  with `network.cookie.cookieBehavior = 4` and CHIPS off. With those, a
  frame of another site does not get a storage partition, which would have
  hidden the main problem of topology B. Playwright's WebKit did not put the
  frame's storage in a partition either; Safari does (the owner must check
  on a real Safari, see the end).

## Results: the lab service

From `results/run-lab.log` (one run of each line; the "rerun" values are from `results/run-lab-webkit-A-rerun.log`,
after the WebKit fix described below).

| Check                                             | Chromium A          | Chromium B        | Firefox A       | Firefox B         | WebKit A                  | WebKit B              |
| ------------------------------------------------- | ------------------- | ----------------- | --------------- | ----------------- | ------------------------- | --------------------- |
| First load, no Service Worker yet (ms)            | 217                 | 182               | 169             | 289               | 373                       | 238                   |
| Load again, worker running (ms)                   | 147                 | 184               | 158             | 97                | 220                       | 157                   |
| New line: offer to channel open, at the node (ms) | 5.0                 | 5.9               | 9.1             | 6.0               | 63.5                      | 3.1                   |
| Page change inside the frame (ms), line kept      | 53                  | 79                | 69              | 92                | 74                        | 72                    |
| Small GET p50 / p95 through the line (ms)         | 0.4 / 0.5           | 0.8 / 3.2         | 1 / 2           | 1 / 2             | 1 / 1                     | 1 / 1                 |
| Same, straight to the service (ms)                | 0.3 / 0.4           | 0.7 / 4.3         | 1 / 1           | 0 / 1             | 1 / 1                     | 1 / 1                 |
| 50 GETs of 20 kB at once (ms)                     | 28                  | 21                | 44              | 42                | 29                        | 28                    |
| 500 MiB download (MiB/s), straight                | 37.7 (3501)         | 36.3 (3249)       | 16.9 (929)      | 48.5 (2336)       | 40 (2101); rerun 35.2     | 47.4 (2660)           |
| 100 MiB upload, hash checked (MiB/s)              | 50.2                | 40.5              | 15.0            | 34.1              | hangs; rerun 63.3         | 33.1                  |
| Slow 48 MiB answer over 60 s                      | ok                  | ok                | ok              | ok                | ok                        | ok                    |
| First video seek on a new line (ms, two runs)     | 3197, 4202          | 2181, 1160        | 1188, 1139      | 1139, 1127        | 1365, 2129                | 1116, 1123            |
| Video requests with Range, all 206                | 2 of 2              | 2 of 2            | 4 of 4          | 4 of 4            | 20 of 20                  | 21 of 21              |
| Redirect, SSE (5 events), gzip, form POST         | all ok              | all ok            | all ok          | all ok            | form POST hangs; rerun ok | all ok                |
| Cookies (see below)                               | partly (CHIPS)      | ok                | ok              | ok                | blocked                   | ok                    |
| Service's own Service Worker                      | refused, ours stays | same              | same            | same              | same                      | same                  |
| Request to another service origin on the line     | never               | never             | never           | never             | never                     | never                 |
| Forged service name in the head                   | went to lab         | went to lab       | went to lab     | went to lab       | went to lab               | went to lab           |
| `X-Frame-Options` / `frame-ancestors 'self'` page | blocked             | shown             | blocked         | shown             | blocked                   | shown                 |
| "fileos.app" frame sees first-party storage       | yes (it is top)     | **no, partition** | yes (it is top) | **no, partition** | yes                       | yes (not like Safari) |
| Worker cold start: restarted, first request (ms)  | yes, 6.5            | yes, 6.3          | yes, 72         | yes, 51           | not stopped in 70 s       | not stopped in 70 s   |

Notes on the table:

- **Video seek.** The seek row is from `results/seek/`, not from
  `run-lab.log`: it is the seek to 90 s at once after `play()` of the first
  video on the page's line, to the "seeked" event. Other seeks, and the
  same seeks straight to the lab service, are in "Video seek" under "Speed"
  below. (The seek numbers in the first `run-lab.log` were made in a
  different way, and are not used.)
- **Cold start.** Chromium: the worker was stopped with the DevTools
  protocol (`ServiceWorker.stopAllWorkers`). Firefox: in its own browser
  with `dom.serviceWorkers.idle_timeout` = 1 s, then 8 s idle. In both, the
  new worker had no port, asked the fileOS frames with `clients.matchAll`
  and a "need-port" message, got a new port, and the first request was
  served (`askedForPort` = 1). WebKit kept the worker alive for 70 s with
  the page open, and Playwright has no way to stop it, so the cold start is
  not tested on WebKit (owner check on iOS).
- **Firefox and long answers.** In an early run Firefox ended answers early
  and lost uploads. The cause was the 1 s idle timeout I had set for the
  cold start test: Firefox then stops a worker that still streams an
  answer. With Firefox's own settings (30 s), a 60 s slow answer and a
  500 MiB download (31 s) both finished. The cold start test now runs in
  its own browser.
- **WebKit, topology A, request bodies.** In a Service Worker of a frame of
  another site, WebKit cannot read any Blob: `blob.slice().arrayBuffer()`
  fails with `NotFoundError`, also for a Blob the worker made itself. So
  every POST body hung (uploads, form POST, the Jellyfin and Immich
  sign-in). The worker now checks this and then reads the body as one
  ArrayBuffer (`sw.js`, `bodyInMemory`). That works ("rerun"), but it keeps
  the whole upload in memory. B does not have this problem.
- **Chromium, topology A, cookies.** In a frame of another site, the Cookie
  Store API works only with `sameSite: "none", partitioned: true`, and
  `cookieStore.delete()` fails there ("Cookie was malformed"); setting the
  cookie with an end time in the past works. Cookies that the page's own
  script sets with `document.cookie` (with no SameSite, so Lax) do not
  reach the node in A, because Chromium does not keep them in a frame of
  another site (`results/run-lab-chromium-A-cookies.log`, after the cookie
  fixes in `sw.js`). In B all of this just works.
- **Memory** is not in this table. `run-lab.log` has memory numbers from
  the download test, but they are wrong and not used: that sampler added
  up every process on the machine with `ms-playwright` in its command
  line, so other Playwright browsers running at the same time were
  counted, and there was no straight download to compare with. See
  "Memory" below for the numbers measured again.

### Memory

From `results/memory/` (`harness/memory.mjs`, topology B, three runs, load
about 1.5 to 2.6). Each download is in a new browser: "line" is the lab
service's page in fileOS's frame page, through the Service Worker and the
line; "straight" is a page of the lab service on `127.0.0.1:9000`, with no
Service Worker and no line. The page reads 500 MiB and keeps nothing. Only
the browser under test is counted (`harness/rss.mjs`: the processes under
the harness, and for WebKit its XPC processes; all samples were "clean",
with no other Playwright WebKit running). RSS counts shared memory in each
process, so only the growth is of use.

| Growth from before the download (MiB) | Chromium                   | Firefox                            | WebKit                     |
| ------------------------------------- | -------------------------- | ---------------------------------- | -------------------------- |
| Line: peak                            | 185, 188, 187              | 1573, 1700, 1556                   | 90, 91, 95                 |
| Line: 10 s after the end              | 185, 188, 187              | 1299, 1250, 1276                   | 64, 60, 64                 |
| Straight: peak                        | 236, 217, 357              | 1303, 1306, 1376                   | 606, 551, 612              |
| Straight: 10 s after the end          | 236, 217, 357              | 844, 893, 852                      | 605, 551, 611              |
| Before the download (MiB)             | line 309-310, straight 267 | line 1045-1053, straight 1003-1005 | line 381-382, straight 347 |

- Chromium and WebKit grew less through the line than straight. The
  straight download is about 40 to 100 times faster (2212 to 4310 MiB/s
  against 42 to 55 MiB/s), so the two are not the same work for the
  browser, but nothing here says the line makes memory grow.
- Firefox grows by 1.3 to 1.7 GB at the peak in both ways, so most of it
  is Firefox itself, not the line. Through the line it had 180 to 390 MiB
  more at the peak, and 360 to 460 MiB more 10 s after the end, in 3 of 3
  runs (the runs paired by number).
  The credit window keeps the worker and the node to 1 MiB for each
  answer, so this is not data waiting on the line. Whether it is kept or
  only not yet collected was not checked.

## Results: outside services

From `results/services/` (`run-services.log` and `run-services-https.log`,
with all numbers in the `svc-*.json` files), with screenshots in
`results/shots/`. "ok" means the step was checked in the page and in the
node's log. All browsers ran with an English locale (the Vaultwarden test
looks for English button text). In the full run, Chromium B's Jellyfin
sign-in click timed out once; it was run again on its own
(`run-services-chromium-B-jellyfin-rerun.log`, `svc-chromium-B-jellyfin.json`),
and the table has that run.

| Service and step                                        | Chromium B                 | Firefox B       | WebKit B          | Chromium A                     | Firefox A       | WebKit A                  |
| ------------------------------------------------------- | -------------------------- | --------------- | ----------------- | ------------------------------ | --------------- | ------------------------- |
| Immich: sign in, photo grid, reload stays signed in     | ok                         | ok              | ok                | ok                             | ok              | **fails**: cookie blocked |
| Immich: video plays, seek (ms), Range requests, all 206 | ok, 244, 2                 | ok, 145, 4      | ok, 296, 10       | ok, 250, 2                     | ok, 141, 4      | not reached               |
| Immich: upload through the page's own file picker       | ok (201)                   | ok (201)        | ok (201)          | ok (201)                       | ok (201)        | not reached               |
| Immich: `immich_is_authenticated` readable by the page  | yes                        | yes             | yes               | yes (partitioned)              | yes             | no                        |
| Jellyfin: sign in, home                                 | ok                         | ok              | ok                | ok                             | ok              | ok with the body fix      |
| Jellyfin: video plays (direct play), seek (ms), all 206 | ok, 1254, 2 of 2           | ok, 146, 4 of 4 | ok, 376, 10 of 10 | ok, 239, 2 of 2                | ok, 150, 4 of 4 | ok, 339, 9 of 9           |
| Vaultwarden (HTTPS): make account, sign in, add a login | ok (POST /api/ciphers 200) | ok              | ok                | **blocked**: `frame-ancestors` | **blocked**     | **blocked**               |
| Home Assistant: sign-in page, sign in, token            | ok, then breaks            | ok, then breaks | ok, then breaks   | **blocked**: `X-Frame-Options` | **blocked**     | **blocked**               |

- **Seek** in this table is the service's own player, seeking to 90 s after
  1.5 s of play, to the "seeked" event. It holds no playback time. (The
  first version of this table gave the time until playback was 0.5 s past
  the seek point, which holds about 0.5 s of playback; those numbers are
  not used.) Like-for-like numbers, through the line and straight, are in
  "Video seek" under "Speed" below.
- **Location and fixed addresses:** with the public address set in each
  service, no answer of any service had a `Location` with the service's own
  port or `127.0.0.1` (`locationsToUpstream` = 0 everywhere). This counts
  every request of each flow: the harness keeps the node's log before each
  time it clears it. In topology B the flows had 36 (Vaultwarden) to 981
  (Immich) requests. The only `Location` in all of them was Jellyfin's
  relative `web/` (once in each flow). Nothing had to be mapped. In
  topology A, Home Assistant and Vaultwarden never got past the first load
  (1 request), so for them this says nothing about A. (In the first version
  of this file, the harness cleared the log in the middle of the flows, so
  for Immich, Jellyfin and Vaultwarden the sign-in and first load were not
  counted. That is fixed, and these numbers are from the run again.)
- **The services' own Service Workers.** Immich (`/service-worker.js`) and
  Jellyfin (`/web/serviceworker.js`) try to register one. The static host
  answered 404, registration failed, our worker stayed in control, and both
  services went on working. Nothing was injected for this.
- **Vaultwarden needs HTTPS.** On `http://vaultwarden.fam.localhost` the web
  vault refuses to start ("Insecure URL not allowed. All URLs must use
  HTTPS"), because it takes only `localhost` itself as safe. In production
  every origin is HTTPS, so this is not a fileOS problem. For the test, a
  Caddy with its own local CA was put in front (`tls/Caddyfile`), and the
  browsers were told to take that certificate.
- **Home Assistant 2026.12 setup:** its reverse proxy settings in
  `configuration.yaml` are now moved to storage as "pending", and they go
  back to the old settings if a person does not confirm them in the UI in
  5 minutes. Until that, Home Assistant answered 400 to every request from
  the node. `setup.py --promote-hass` does the confirm step. People who use
  fileOS will meet this too: fileOS docs must say it.

### WebSocket: what breaks without it

No WebSocket goes over the line (a Service Worker does not see it). The
browser opens it to the app domain, and the spike's static host answers with
`frame.html` (status 200), so the browser says "Unexpected response code:
200". The production static host should answer such requests with a clear
4xx.

| Service        | What uses WebSocket                          | Without it                                                                                                                      |
| -------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Home Assistant | `/api/websocket`: the whole UI after sign-in | **Does not work.** Sign-in and the token work (`POST /auth/token` 200), then "Unable to connect to Home Assistant. Retrying..." |
| Immich         | socket.io (`transport=websocket` only)       | Works. No live updates (for example, new uploads from other devices do not show until a reload). 5 to 6 failed tries per page.  |
| Jellyfin       | `/socket`                                    | Works, video plays. No remote control, no live session updates. 7 to 12 failed tries.                                           |
| Vaultwarden    | `/notifications/hub` (SignalR)               | Works. No live sync between devices; a reload syncs.                                                                            |

## Why topology B, and what it needs

| Problem                                        | A: "fileos.app" at top, service frame                             | B: service origin at top, hidden line frame                  |
| ---------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------ |
| `X-Frame-Options: SAMEORIGIN` (Home Assistant) | blocked in all three                                              | shown (the frame and its parent are one origin)              |
| `frame-ancestors 'self'` (Vaultwarden)         | blocked in all three                                              | shown                                                        |
| Cookies of the page's scripts                  | blocked in WebKit; partitioned only in Chromium; Lax cookies lost | first-party, all work                                        |
| Request bodies in WebKit's worker              | Blobs cannot be read (fixed by reading all into memory)           | no problem                                                   |
| Address bar                                    | always fileos.app                                                 | the service's own address (kept in step by `frame.js`)       |
| Storage of the line page                       | first-party: sees fileos.app's keys                               | **in a partition for each service site** (Chromium, Firefox) |
| New WebRTC line                                | one for all services                                              | one for each top-level page load of a service                |

What B needs, as this spike found:

1. **A fileOS frame page at the top of each service origin.** With no
   injection, our code cannot be in the service's page, so the static host
   and the Service Worker give `frame.html` for every top-level page load,
   and the service's page runs as it is in a full-size frame of the same
   origin. All four services worked in that frame. Links with
   `target="_top"` or `top.location` changes load the frame page again,
   which makes a new line.
2. **A way for the line frame to sign in.** In B the "fileos.app" frame is
   a frame of another site, so (in real Chromium and Firefox, and in Safari)
   its storage is in a partition for that service site, and it does not see
   fileos.app's own keys. Choices for the owner: a short top-level trip to
   fileos.app once for each service site that gives that partition its own
   key (like an OAuth sign-in), or the Storage Access API (needs a click,
   and is not the same in all browsers). This was not built; it is a
   decision.
3. **A new line for each top-level page load.** Locally the line opens in
   3 to 6 ms after the offer (63 ms once in WebKit), so a full load took
   about 100 to 300 ms here. On real lines this is ICE, DTLS and SCTP each
   time, on top of the signaling trip. All four services are single-page
   apps, and page changes inside the frame kept the line (`newLines` = 0).

## Problems found in the design or the plan

- **The written design and B need the change in "What B needs" 1** (a
  fileOS frame page with the service's page in a frame of the same origin).
  The design says "a page of fileos.app (or a hidden iframe) keeps the
  WebRTC line", but does not say where the code that makes the hidden frame
  lives, when it may not be in the service's page.
- **Origin form.** With the app domain in the Public Suffix List as one
  entry, `<app>.<family>.<app domain>` makes all apps of one family one
  site (`<family>.<app domain>` is the registrable name). They still have
  separate origins (separate storage and Service Workers), but they are
  same-site for `SameSite` cookies and for storage partitions. If every app
  must be its own site, as the design says, the Public Suffix List entry
  must be `*.<app domain>` (as for `*.compute.amazonaws.com`). The spike
  used one entry (`localhost`), so its services are one site.
- **The plan's S3 tests** named an inject script (WebSocket hook, cookie
  mirror through `document.cookie`, CSP nonce changes): these were left out
  by the owner's rule, and nothing here needed them except WebSocket.
- **The plan's W2** puts `navigator.serviceWorker` stubbing in an inject
  script. Not needed: the static host refusing other Service Worker scripts
  was enough for Immich and Jellyfin.
- **Static host rules.** Besides refusing other Service Worker scripts, it
  must refuse WebSocket upgrades and give a 4xx for them (the spike gave
  200).

## Speed: where it goes

From `results/throughput-*.log`, 200 MiB, three tries each, load about 2
to 8:

| Path, credit window 1 MiB                        | Chromium         | Firefox    | WebKit     |
| ------------------------------------------------ | ---------------- | ---------- | ---------- |
| Line only (fileos.app page asks the node itself) | 54, 30, 29 MiB/s | 45, 50, 56 | 41, 53, 51 |
| All hops through the Service Worker (B)          | 35, 30, 26       | 34, 49, 47 | 41, 52, 52 |
| Straight from the lab service                    | 3876             | 2381       | 2353       |

- The Service Worker and the MessagePorts cost almost nothing next to the
  line: the line itself (one data channel, str0m, the node's loop with one
  UDP send and receive for each packet) is the limit.
- A bigger window does not help: with 8 MiB, the line carried 30 to 54
  MiB/s, the same. With 256 KiB it fell to 6 to 7 MiB/s, so the credit
  round trip through all the buffers is about 35 ms on one machine. Not
  profiled further.
- 30 MiB/s is enough for 4K video (about 3 to 6 MB/s) and photos, but it is
  far less than a LAN can do. The node's loop (one `send_to` per packet, no
  GSO, one task) is the first thing to measure.

### Video seek

All numbers here are from `harness/seekprobe.mjs`, which makes the same
seek through the line and straight to the service: a `<video>` of its own,
`play()`, a seek to 90 s, and the time to the "seeked" event. "Early" seeks
at once after `play()`, while the first Range answer is still coming;
"steady" seeks after 1.5 s of play. Each call uses a new address (a
`?try=` part), so the browser's cache never answers. Credit window 1 MiB.
The files are in `results/seek/` (lab, from
`node lab.mjs chromium,firefox,webkit B,A videoRange`, two runs with early
first and two with `SEEK_FIRST=steady`) and `results/services/` (step
`seekLikeForLike`: the same video of Immich and Jellyfin, through the line
on the service origin, and straight on `127.0.0.1` with the same sign-in).

| Seek to 90 s, to "seeked" (ms)                                 | Chromium                    | Firefox                | WebKit                       |
| -------------------------------------------------------------- | --------------------------- | ---------------------- | ---------------------------- |
| Lab: first video on a new line, early (A and B, two runs each) | 3197, 4202, 2181, 1160      | 1188, 1139, 1139, 1127 | 1365, 2129, 1116, 1123       |
| Lab: first video on a new line, steady                         | 629, 228, 239, 228          | 161, 159, 162, 172     | 70, 1054, 78, 50             |
| Lab: all other seeks through the line (56 in each engine)      | 212 to 242                  | 138 to 257             | 44 to 124; 3 at 1052 to 1066 |
| Lab: straight (64 in each engine)                              | 161 to 183                  | 78 to 102              | 107 to 122                   |
| Immich and Jellyfin: through the line (32 in each engine)      | 225 to 250; 2 at 1227, 1289 | 133 to 335             | 46 to 116; 3 at 1048 to 1096 |
| Immich and Jellyfin: straight (32 in each engine)              | 142 to 172                  | 53 to 102              | 55 to 108                    |
| The services' own players, steady (table above)                | 239 to 250; 1 at 1254       | 141 to 150             | 296 to 376                   |

What this says:

- **The slow case is the first moment of a new line.** A seek made at once
  after the first video on a new line starts took 1.1 to 4.2 s in every
  engine (12 of 12). Let the same video play for 1.5 s first, and the seek
  mostly takes the normal time. In the service runs, the line had already
  carried the page's scripts and photos before the video, and no early seek
  was slow.
- **In steady use the line adds little.** Chromium about 40 to 90 ms more
  than straight, Firefox about 60 to 80 ms more; WebKit was no slower than
  straight (often faster, for a reason not found).
- **But some seeks still take about 1 s.** 11 of the 287 seeks through the
  line that were not "early on a new line" took 0.6 to 1.3 s. In WebKit
  they are all near 1.05 s, and in Chromium all but one are near 1.25 s,
  which looks more like a timer than like a slow line. The cause was not
  found.
- **The services' own players** were not measured straight (only our own
  `<video>` was), so their numbers have no baseline. WebKit's players took
  296 to 376 ms, where our own `<video>` took 46 to 116 ms through the line.

The cause of the slow first seek is not proven. With the node's credit
window made smaller or bigger (`SPIKE_WINDOW`, lab, topology B, one run
each, `results/seek/*-window-*.json`):

| First seek on a new line, early (ms), then all others | Chromium                 | Firefox                  | WebKit                                    |
| ----------------------------------------------------- | ------------------------ | ------------------------ | ----------------------------------------- |
| 256 KiB                                               | 1335; 197 to 1353        | 94; 99 to 279            | 44; 41 to 43, one 1044                    |
| 1 MiB (above, A and B)                                | 1160 to 4202; 212 to 242 | 1127 to 1188; 138 to 257 | 1116 to 2129; 44 to 124, three about 1060 |
| 8 MiB                                                 | 318; 236 to 2352         | 2572; 177 to 473         | 2463; 52 to 511                           |

In Firefox and WebKit, a small window took the slow first seek away and a
big one made it slower, so data of the first answer that is already on the
way, on the one ordered data channel, is likely in front of the seek's
answer, perhaps because the line's send rate is still low at its start.
Chromium does not fit this simple picture: with 256 KiB most of its seeks
took about 1.3 s, and with 8 MiB its first seek was fast (318 ms, one try).
A data channel (SCTP stream) for each request, unordered frames, or a
smaller window at the start of a line should be tried in the next step,
and measured with this same harness.

## Recommendation

1. Take topology B as the main mode: the service origin at the top with
   fileOS's own frame page, the service's page as it is in a frame of the
   same origin, and the line in a hidden "fileos.app" frame. Write the frame
   page into the design. Do not make "services as frames in fileos.app" (A)
   the main mode: it breaks Home Assistant and Vaultwarden in every browser
   and Immich in Safari, and no change at our end can fix that without
   editing headers.
2. Keep "nothing is rewritten". The spike found no case where a rewrite was
   needed, except WebSocket. `Host` and `X-Forwarded-*` at the back, the
   public address set in each service, the node's cookie jar and the Cookie
   Store API at the front were enough.
3. Decide how the line frame signs in from a storage partition (see "What
   B needs" 2) before building W2.
4. WebSocket decides Home Assistant only. If the WebSocket task finds no way
   with no rewrite, the docs must say that Home Assistant needs the fileOS
   client (or the home network), and that Immich, Jellyfin and Vaultwarden
   work without live updates.
5. Before production, work on the line: speed (profile the node's loop and
   str0m's SCTP), the slow first seek on a new line and the seeks of about
   1 s (try a stream for each request, unordered frames or a smaller window
   at the start; in steady use a seek is only about 0 to 90 ms slower than
   straight).
6. The static host must: give the frame page for every path, give only our
   Service Worker script (404 for any other request with `Service-Worker:
script`), and refuse WebSocket upgrades with a 4xx.

## Checks only the owner can do

- **Phones.** Android Chrome, and iOS Safari both in a tab and as a page on
  the home screen: everything in the lab table, above all (a) the worker
  cold start and finding the line again after the phone stops the worker
  in the background (Playwright's WebKit never stopped it), (b) memory
  during a 500 MiB download, through the line and straight, (c) a long video, (d) the sign-in of the line
  frame from its storage partition in real Safari (Playwright's WebKit did
  not partition it, real Safari does).
- **Real Safari on a Mac** for the partition of the line frame and for the
  Blob problem of topology A (seen only in Playwright's WebKit).
- **Networks in mainland China:** the time to open a new line (in B, on
  every full page load) on phone networks and home lines, with IPv4 and
  IPv6, and how often it fails.
- **NAS hardware** (Synology, Unraid, a Raspberry Pi class box): the line's
  speed with the node on the box. On this M5 Pro the line was the limit
  at 30 to 55 MiB/s; a slower CPU will be lower.
- **The Public Suffix List decision** (one entry or `*.` entry) for the app
  domain.

## License note

No code of Ultraviolet, Scramjet or any other web proxy was read for or
copied into this spike. The str0m use follows str0m's own `http-post`
example (MIT or Apache-2.0). Everything here is AGPL-3.0-only like fileOS.

## Deviations from the plan

- Plain JavaScript (`.js`), not TypeScript, so the spike has no build step.
- One program plays the node, the static host and the lab service.
- No `[workspace] exclude` in the root `Cargo.toml`: Cargo does not take
  globs there, and with git worktrees an exclude in the worktree is not
  enough (Cargo then finds the main folder's workspace). An empty
  `[workspace]` in the spike's own `Cargo.toml` is enough.
- No inject script, no CSP changes, no WebSocket hook (owner's rule).
