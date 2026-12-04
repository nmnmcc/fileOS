# Spike S1: WebRTC through NAT, with str0m and browsers

This is design test 1 of the new design ("Does WebRTC first work?"). It is
a spike: the code is not for `main`. The draft pull request is the evidence.

## Short answer

- **Yes, on this Mac.** Two str0m nodes, and Chromium, Firefox and WebKit,
  connect to a str0m node behind a NAT through a small signaling relay, and
  open a data channel. Before it gives the SDP to WebRTC, each side checks
  an ed25519 signature on the other side's DTLS fingerprint. Between two
  nodes, both keys are known first, so this stops a relay that puts in its
  own fingerprint. **With a browser, only the browser is protected:** it
  pins the node's key (from the URL here), and a relay that changes the
  node's fingerprint is stopped every time (18 of 18, and 18 of 18 with a
  forged signature). The node knows no key for the browser: it checks the
  offer against the key in the same message, which the relay can make. So
  the node authenticates no browser (finding 9). The node needs a device
  key from pairing, or a login on the CONTROL channel, in both modes.
- **WebRTC-direct to an ICE-lite str0m node works in all 3 browser
  engines** (18 of 18 tries; 18 of 18 with 5 % loss), with no signaling and
  no SDP munging. A wrong fingerprint fails in all 3 (18 of 18). So the
  browser can reach the rendezvous this way, with no domain and no
  certificate. WSS on 443 is still needed for networks that stop UDP
  (test 3, spike S5). This is not yet checked on real Safari, on iOS, or on
  real networks (see "Checks only the owner can do").
- **Two nodes behind a symmetric NAT and a restricted (or symmetric) NAT
  never connect** without a relay. This is as expected: TURN is needed
  there (N5, S5).
- The spike found **4 bugs that the plan would have hit** (findings 1 to
  4), and that a browser must log in to the node with a key the node
  already knows (finding 9); see "What we found".

## What was run

Machine: a Mac (Apple silicon, macOS 27.2.1), Rust 1.100.0. str0m at git
commit `481357da` (0.26.0 and later changes), dimpl 0.9.0 with RustCrypto
(no aws-lc, no OpenSSL, no ring), our own crypto provider. Browsers from
Playwright 1.65.3: Chromium 159 (headless shell), Firefox 159, WebKit
(Safari 27.2 user agent string).

Three parts:

1. **Simulation** (`tests/sim.rs`). Two `NodePeer`s, each behind its own
   `Nat`, with loss, delay and jitter, in simulated time. No sockets.
   30 seeds per row. All random values come from the seed, so a seed gives
   the same run every time.
2. **Real sockets** (`run.py`, `--repeat 6`). Every node is a process with
   real UDP sockets. The NAT is in the node's own process, between str0m
   and the sockets (loopback has no routing, so a NAT box between processes
   is not possible without root). The NAT takes a new real UDP port for
   each mapping. A node behind a NAT has an inside address no one can reach
   (`192.0.2.x`). The relay is a WebSocket relay (`rtc-nat relay`); the
   STUN server is ours (`rtc-nat stun`).
3. **Browsers** (`run.py`, Playwright). The page `web/index.html` makes the
   offer, signs its own fingerprint with a WebCrypto Ed25519 key, checks the
   node's signature on the answer, then opens a data channel and sends 20
   pings. In `direct` mode it writes the ICE-lite answer itself.

The browser is never behind a NAT here (the browser owns its sockets). The
node is behind each kind of NAT. Two nodes are both behind NATs.

"Loss" and "delay" are for each direction. Between two nodes, each node
spoils what it sends. With a browser, the node spoils both directions. For
the ICE-lite node, loss is both ways but delay is only on what it sends.

NAT kinds (RFC 4787):

- full: one mapping per inside address; anyone may send to it.
- restricted: one mapping per inside address; only an address and port the
  inside has sent to may send back. Most home routers.
- symmetric: a new mapping for each outside address; only that address may
  send back. Many phone networks (CGNAT) and firms.

Mappings never time out here.

The test "internet" is one address of this Mac (its Wi-Fi address), not
127.0.0.1. Nodes send nothing to other addresses, so no test packet leaves
the Mac. Why: Firefox gathers ICE candidates only on the interface of the
default route when the page does not use the camera or microphone, and then
it never pairs with 127.0.0.1. On this Mac the default route belongs to a
proxy app's TUN interface, where packets to its own address are lost.

To run it again:

```sh
cd spikes/rtc-nat
cargo build --release
cargo test --release                     # 8 proof tests, 5 simulation tests
cargo test --release --test sim matrix -- --ignored --nocapture
uv run --no-project --with playwright==1.65.3 python run.py --repeat 6
```

The raw results are in `results/results.json` (addresses of the machine
taken out). `results/tables.md` and `results/sim-matrix.md` are the tables
below.

## Numbers

"Open" is the time from the start (the browser: page start; a node: when
it sends the offer) until the data channel is open. "RTT" is the median of
the pings after that. Success means an open data channel; on bad lines not
all 20 pings came back before the time limit (15 s for nodes, 20 s for
browsers), so the RTT there is from fewer pings.

### Browser to a node behind a NAT, with signaling (6 tries each)

| node behind                          | line, each way         | Chromium                | Firefox                  | WebKit                   |
| ------------------------------------ | ---------------------- | ----------------------- | ------------------------ | ------------------------ |
| no NAT                               | clean                  | 6/6, 43 ms              | 6/6, 84 ms               | 6/6, 26 ms               |
| full                                 | clean                  | 6/6, 104 ms             | 6/6, 112 ms              | 6/6, 73 ms               |
| restricted                           | clean                  | 6/6, 161 ms             | 6/6, 172 ms              | 6/6, 130 ms              |
| symmetric                            | clean                  | 6/6, 160 ms             | 6/6, 152 ms              | 6/6, 110 ms              |
| restricted                           | 5 %, 50 ms + 0-10 ms   | 6/6, 905 ms (max 2342)  | 6/6, 880 ms (max 941)    | 6/6, 878 ms (max 1189)   |
| restricted                           | 20 %, 100 ms + 0-30 ms | 6/6, 3683 ms (max 5894) | 6/6, 3914 ms (max 17868) | 5/6, 2753 ms (max 10635) |
| restricted, default browser settings | clean                  | 6/6, 108 ms             | 6/6, 93 ms               | 6/6, 75 ms               |

The numbers are the median time to open. "Default browser settings" means
no browser flags or prefs (the other rows turn off mDNS host names and
allow loopback in Chromium and Firefox). All of them connect: the browser's
srflx candidate from our STUN server is enough, and mDNS `.local` host
candidates (which str0m cannot use) do not matter.

With a symmetric NAT in front of the node, the node learns the browser as a
peer-reflexive candidate and it works: one side with no NAT (or a full
cone) is enough.

### The signed fingerprint (6 tries each, all 3 browsers)

| case                                          | result                                                                                                       |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| The relay changes the fingerprint in offers   | 18/18 refused by the node: "bad signature on the DTLS fingerprint" (relay did not sign again; see finding 9) |
| The relay changes the fingerprint in answers  | 18/18 refused by the browser, before `setRemoteDescription`                                                  |
| The answer's signature is changed in the page | 18/18 refused by the browser                                                                                 |
| WebRTC-direct with a wrong fingerprint        | 18/18 fail in DTLS (first try: Chromium 50 ms, Firefox 0 ms, WebKit 46 ms after ICE is up)                   |

WebCrypto Ed25519 signs and checks the same bytes as ed25519-dalek in all 3
browsers.

The first row shows less than it seems to. The relay changed the
fingerprint but did not sign again. A relay that puts in its own
fingerprint AND signs it with a new key of its own gets past the node
every time, because the node takes the browser's key from the offer
itself (`src/node.rs`, `from.starts_with("browser-")`). This case was not
run; it is clear from the code. See finding 9.

### Browser to an ICE-lite node, no signaling (6 tries each)

| line                                   | Chromium               | Firefox               | WebKit                 |
| -------------------------------------- | ---------------------- | --------------------- | ---------------------- |
| clean                                  | 6/6, 64 ms             | 6/6, 55 ms            | 6/6, 106 ms            |
| 5 % loss each way, 50 ms delay one way | 6/6, 303 ms (max 1380) | 6/6, 356 ms (max 441) | 6/6, 340 ms (max 3440) |

### Node to node, real sockets (6 tries each)

| A          | B          | line, each way | open | median  | max      |
| ---------- | ---------- | -------------- | ---- | ------- | -------- |
| none       | none       | clean          | 6/6  | 73 ms   | 88 ms    |
| none       | none       | 5 %, 50 ms     | 6/6  | 732 ms  | 4009 ms  |
| none       | none       | 20 %, 100 ms   | 3/6  | 5694 ms | 11065 ms |
| full       | full       | clean          | 6/6  | 63 ms   | 69 ms    |
| full       | full       | 5 %, 50 ms     | 6/6  | 1159 ms | 3380 ms  |
| full       | full       | 20 %, 100 ms   | 5/6  | 4499 ms | 6727 ms  |
| restricted | restricted | clean          | 6/6  | 66 ms   | 319 ms   |
| restricted | restricted | 5 %, 50 ms     | 6/6  | 2929 ms | 3773 ms  |
| restricted | restricted | 20 %, 100 ms   | 6/6  | 6213 ms | 10504 ms |
| symmetric  | full       | clean          | 6/6  | 67 ms   | 68 ms    |
| symmetric  | full       | 5 %, 50 ms     | 6/6  | 2079 ms | 3792 ms  |
| symmetric  | full       | 20 %, 100 ms   | 5/6  | 8662 ms | 9695 ms  |
| restricted | symmetric  | clean          | 0/6  | -       | -        |
| symmetric  | symmetric  | clean          | 0/6  | -       | -        |

On a clean line, most of the 63 to 73 ms is ICE's pacing (in the str0m
logs the pair is nominated about 50 ms after the first check), not the
network.

IPv6 (by hand, over `::1`, 3 tries each, B behind a restricted NAT or
firewall): A with no NAT 3/3 (114, 118, 142 ms); A restricted 3/3 (66,
128, 358 ms); A symmetric 0/3. The same as IPv4.

### Simulation, 30 seeds each (simulated time)

| A          | B          | loss, delay each way   | open  | ICE+DTLS median | open median | open p90 |
| ---------- | ---------- | ---------------------- | ----- | --------------- | ----------- | -------- |
| none       | none       | 0 %, 20 ms             | 30/30 | 120 ms          | 240 ms      | 240 ms   |
| restricted | restricted | 0 %, 20 ms             | 30/30 | 170 ms          | 290 ms      | 290 ms   |
| restricted | restricted | 5 %, 50 ms + 0-10 ms   | 30/30 | 382 ms          | 726 ms      | 6328 ms  |
| restricted | restricted | 20 %, 100 ms + 0-30 ms | 27/30 | 2098 ms         | 6721 ms     | 13427 ms |
| restricted | restricted | 40 %, 100 ms + 0-30 ms | 11/30 | 5431 ms         | 12372 ms    | 18437 ms |
| symmetric  | none       | 0 %, 20 ms             | 30/30 | 190 ms          | 310 ms      | 310 ms   |
| restricted | symmetric  | any                    | 0/30  | -               | -           | -        |
| symmetric  | symmetric  | any                    | 0/30  | -               | -           | -        |

The full table (every pair of NAT kinds, 4 lines) is in
`results/sim-matrix.md`. The time limit is 30 s.

On a clean line the data channel opens after 6 round trips: ICE 1, DTLS 2,
SCTP 2, the data channel open message (DCEP) 1. On a bad line most of the
time goes after ICE and DTLS are up: with 5 % loss the median is 0.7 s, but
1 try in 10 takes more than 6 s. This is the time-outs of DTLS and SCTP:
when a packet is lost, they wait 1 s or more before they send it again (for
DTLS, the 1 s wait is seen in the logs of finding 3).

A seed gives the same run every time. This was not true in the first
version of this spike: str0m took ICE passwords, tie breakers, STUN ids and
SCTP numbers from the system's random source, and dimpl put random jitter
on its DTLS resend timer. So `restricted_nats_connect_with_loss_and_delay`
(20 seeds with 20 % loss, all must open) was flaky: a reviewer saw it fail
14 times in 80 runs. Now the simulation gives str0m a crypto provider with a
seeded random source (`SimRandom` in `tests/sim.rs`,
`provider::provider_with`), and gives dimpl a seed for each DTLS instance
(`Dtls::seeded`, dimpl's `dangerously_set_rng_seed`). Two tests check this:
the same seed gives the same ICE password, and the same run on a bad line.
With the dimpl seed taken out, the second test failed 10 of 10 runs.
Seeds 1 to 20 all open; of 1 to 30, seeds 26, 27 and 30 do not open in
30 s. The test passed 100 of 100 runs alone, and the whole simulation 30
of 30. The numbers above are from the
seeded simulation.

Note for fileOS (see the plan's critique about `set_fill`): str0m keeps one
random source for the whole process, from the first `Rtc` it builds. A
simulation in `fileos-sim` must give every peer of the process the same
seeded source, kept for each thread if tests run at the same time, and must
seed dimpl too.

## What we found

1. **The DTLS certificate from the research probe fails in Chrome and
   Safari.** x509-cert's `cabf::Root` profile makes a CA certificate. Its
   keyUsage has no digitalSignature, and BoringSSL (Chromium, WebKit) ends
   the handshake with `KEY_USAGE_BIT_INCORRECT`. Firefox (NSS) takes it.
   Fix (in `src/cert.rs`): a self-signed certificate with no extensions,
   like the ones browsers make for WebRTC. str0m-to-str0m tests do not see
   this; only a browser test does.
2. **The str0m answerer sends no ICE checks until it gets a first
   `Input::Timeout`.** After `accept_offer`, `poll_output` gives a timeout
   100 years ahead. A loop that waits for that time never starts the checks
   of the answerer. Then the answerer only answers, and two restricted NATs
   never connect (in the simulation before the fix, restricted against
   restricted did not open in 30 s; after it, 30/30). Fix
   (in `src/peer.rs`): call `handle_input(Input::Timeout(now))` right after
   `accept_offer` and `accept_answer`. This may be worth an issue upstream.
3. **`Rtc::accepts` alone loses the first DTLS packet.** With one socket
   for many peers, the first DTLS packet often comes before the answerer has
   taken in the nomination, so `accepts` is false, the packet is dropped,
   and DTLS waits 1 s to send it again (open time 1.06 to 1.27 s in 4 tries,
   in place of about 66 ms). Fix (in `src/node.rs`): send a datagram first to the session that
   already took datagrams from that address, and use `accepts` only for new
   addresses.
4. **The signed text in I7 leaves out `expires`.** `FingerprintProof` has
   `expires`, but the plan signs only the fingerprint and the ufrag, so
   anyone can make an old proof new again. Here the signed text is
   `"fileos webrtc v1\n" || hex(sha256) || "\n" || ufrag || "\n" || expires`.
   Also: an SDP with two different fingerprints (or two ufrags) must be
   refused, because a browser takes a certificate that matches any of
   them; a relay could add its own.
5. **WebRTC-direct needs no SDP munging.** The browser picks the node's
   ice-ufrag and ice-pwd when it writes the node's answer. The node learns
   them from the first STUN check (`USERNAME = <ours>:<browser's>`); an
   ICE-lite node sends no checks, so it never needs the browser's password.
   libp2p munges the browser's own offer; that is not needed. The node
   cannot know the browser's certificate first, so it runs with
   `set_fingerprint_verification(false)`; the browser checks the node.
   The person (or device) must then prove who they are inside the channel,
   bound to the browser's fingerprint, which the node can read after DTLS
   (`remote_dtls_fingerprint`). Critique 1/fix 3 (a CONTROL channel
   contract) is needed for this. Signaling mode has the same gap (finding
   9).
6. **str0m 0.26.0 from crates.io is not enough.** It has no
   `secure_random` in the crypto provider, so ICE passwords come from
   fastrand. The spike uses a git commit. Production needs the next release.
7. **Firefox takes only the default route's interface** for host
   candidates when the page does not use the camera or microphone. On real
   networks this is fine. With a VPN or proxy app in TUN mode (common in
   mainland China), Firefox's only host candidate is the TUN address, and
   UDP may go through the proxy or nowhere. This needs a check on real
   machines (see below).
8. **Slow opens on bad lines come from DTLS and SCTP time-outs, not ICE.**
   Ideas to test later: negotiated data channels (no DCEP round trip), SNAP
   (`a=sctp-init`, saves the SCTP handshake, str0m has it), and a shorter
   first DTLS time-out.
9. **In signaling mode the node authenticates no browser.** The browser
   makes a new Ed25519 key for each page, and the node checks the offer
   against the key that the offer itself carries (`src/node.rs`; `from` is
   set by the relay, which is not trusted). So this check only shows that
   the offer was not changed after it was signed; it is not
   authentication. A relay that puts in its own fingerprint and signs it
   with its own new key gets past it. The browser IS protected: it pins the
   node's key (here from the URL: `p.key !== P.get("key")` in
   `web/index.html`), so no one can be the node to the browser. For the
   node, the browser (or person) must prove who it is with a key the node
   already knows: a device key from pairing, checked on the offer's
   `proof` (plan I7 has `proof: Option<FingerprintProof>` on offers; the
   key must be a known device key, never the key in the same message), or a
   login on the CONTROL channel bound to the browser's DTLS fingerprint
   (as in finding 5). This is needed in both modes, signaling and
   WebRTC-direct.

## Recommendation

- Go on with WebRTC first on str0m, as the design says.
- For browsers to reach the rendezvous: **WebRTC-direct to an ICE-lite str0m
  listener**, with the rendezvous's address and fingerprint in fileos.app
  (or in a signed record). Keep WSS on 443 only as the fallback for networks
  that stop UDP, after S5 and the checks below.
- Take into the plan (N1, N4, C3): the certificate with no extensions; a
  `Timeout` input after every SDP change; routing by address before
  `accepts`; `expires` in the signed text and one fingerprint per SDP; the
  node checks a browser's proof only against a device key it already knows,
  or the browser logs in on the CONTROL channel (finding 9); a
  str0m release with `secure_random`; a test in CI with a real browser
  (Playwright), because str0m-to-str0m tests missed finding 1.
- TURN is needed for symmetric against restricted or symmetric NATs. How
  often that happens on real phone networks is for the owner to measure.

## Checks only the owner can do

1. **Phones.** iOS Safari (and a home-screen PWA) and Android Chrome, in
   both modes (signaling and WebRTC-direct), on Wi-Fi and on the phone
   network. Playwright's WebKit is not iOS Safari.
2. **Desktop Safari** (the real one, not Playwright's WebKit), and Edge.
3. **Real NATs.** A node at home behind the home router, and a browser on
   a phone hotspot (CGNAT, often symmetric), on another home line, at work.
   Write down the success rate and time to open, and which pairs win (host,
   srflx, prflx).
4. **IPv6.** Phone networks with IPv6, a home line with IPv6, and both
   with IPv4 and IPv6 at the same time.
5. **Mainland China.** China Mobile, China Unicom and China Telecom, home
   lines and 4G/5G. Can the browser reach the rendezvous over UDP? Which
   STUN servers can be reached (not Google's)? How often does hole punching
   work? Also with common proxy apps in TUN mode turned on (finding 7).
6. **NAS hardware.** A str0m node on a small ARM NAS: time for DTLS
   handshakes with many browsers at once, and memory per session.
7. **Long lines.** How long NATs keep a mapping with no traffic (to set the
   keep-alive time), and a phone moving from Wi-Fi to the phone network
   (ICE restart).
8. **Networks that stop UDP** (some firms, schools, hotels): this is spike
   S5 (TURN over TCP or TLS on 443).

## Files

- `src/cert.rs` DTLS certificate from the node seed (P-256, made with HKDF).
- `src/provider.rs`, `src/srtp.rs` the RustCrypto crypto provider.
- `src/proof.rs` the signed fingerprint.
- `src/peer.rs` one str0m peer, sans-IO, SDP API.
- `src/nat.rs` the NAT and the bad line, sans-IO.
- `src/io.rs`, `src/node.rs` a node on real sockets.
- `src/lite.rs` the ICE-lite node for WebRTC-direct.
- `src/stun.rs` STUN Binding, client and server.
- `src/ws.rs` the signaling relay and its client.
- `tests/proof.rs`, `tests/sim.rs` tests and the simulation.
- `web/index.html` the browser side; `run.py` runs everything.
