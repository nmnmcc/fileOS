<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Spike S5: networks that stop UDP, TURN over TCP and TLS, ICE-TCP, and fuzzing

This spike is for design tests 3 and 4 in `dev/selfhost` ("Networks that
stop UDP" and "How strong str0m is"). It is never merged. Its code is in
`spikes/udp-blocked/` (the test node, the test page, coturn, the capture
proxy and the tests) and `spikes/rtc-fuzz/` (cargo-fuzz targets).

All runs were on 2026-12-04, on one Mac. Every number here was measured on
that day; nothing is made up. Where a test could not be done, it says why.

## Short answer

1. **A browser that may only use TCP reaches a str0m node through coturn
   on TCP port 443.** Chrome and Safari's engine (Playwright WebKit) did it
   in every run (3 of 3 each). str0m needs no change: it sees plain UDP from
   the relay. Firefox could not be tested on this Mac (see "What failed").
2. **TURN over TLS works only with a certificate the browser trusts.** With
   a self-signed certificate, Chrome, WebKit and Firefox all fail. Chrome
   with `--ignore-certificate-errors` works (3 of 3), so the certificate is
   the only cause. Chrome's error is `net_error -202`
   (ERR_CERT_AUTHORITY_INVALID): browsers check TURN certificates against
   the Web PKI. A node with no domain name can offer `turn:` over plain TCP
   on 443, but not `turns:`.
3. **A passive ICE-TCP candidate on str0m works** with Chrome and WebKit
   (3 of 3 each), and between two str0m peers (test
   `ice_tcp_passive_candidate_pairs_with_an_active_one`). str0m pairs TCP
   candidates, but the program around it must accept connections, add and
   remove the RFC 4571 length, and send each packet on the right
   connection. That took about 100 lines here.
4. **Two bugs were found, both with tests that show them:**
   - The DTLS certificate made by the earlier probe (`profile::cabf::Root`
     in x509-cert) has a key usage that BoringSSL refuses. **Chrome and
     Safari could not connect at all** (`KEY_USAGE_BIT_INCORRECT` in
     Chrome's log). Firefox did not mind. A certificate with no extensions
     (like the ones browsers make) works with all three. Fixed in
     `src/cert.rs`.
   - **str0m: an empty data channel message stops the channel for good.**
     After `channel.write(_, &[])`, no later message on that channel
     arrives, and the call still says it worked. The cause is in
     sctp-proto 0.11.0: `packetize` makes no DATA chunk for an empty
     message but still adds one to the stream sequence number, so the other
     end waits for a message that never comes. RFC 8831 section 6.6 says to
     send one 0 byte with PPID 56 or 57. Seen with str0m to str0m
     (`tests/empty_message.rs`) and with all three browsers (the node
     echoes an empty text message, and after that nothing arrives).
5. **Fuzzing found no panic.** 1,283,037 runs of the connected-line target
   (six workers for one hour), 2,231,281 runs of the SDP offer target and
   54,201,808 runs of the TCP framing and STUN target. A connected str0m
   peer also takes datagrams up to 65,507 bytes of every kind without a
   panic and keeps working (`tests/oversized.rs`). The litep2p panic on a
   large datagram did not happen with str0m at commit 481357d.
6. **The TURN messages browsers send** are captured as test vectors (with
   raw bytes) for T1 and T2. MESSAGE-INTEGRITY (48 messages) and
   FINGERPRINT (54 messages) in them were checked again in Python and are
   all good. The attribute sets are in the table below.

## What was run

| Part        | Version or detail                                                                                         |
| ----------- | --------------------------------------------------------------------------------------------------------- |
| Machine     | Mac, arm64, 15 cores, macOS 27.2.1. Load average 16 to 50 during runs (other work on the machine)         |
| str0m       | git main, commit `481357da9c53a86b995b9e0a202a2fca47da350e` (0.26.0 and later fixes), no default features |
| DTLS        | dimpl 0.9.0 with RustCrypto, through our own crypto provider (`src/provider.rs`); DTLS 1.2                |
| TURN server | coturn 4.19.2 in Docker (OrbStack, Docker 29.8.2), REST credentials (`use-auth-secret`)                   |
| Browsers    | Playwright 1.65.3: Chromium 159.0.8154.6 (headless shell), Firefox 159.0, WebKit 27.2                     |
| Rust        | 1.100.0 (stable). cargo-fuzz 0.13 on stable with `RUSTC_BOOTSTRAP=1`                                      |

The network for the TURN tests:

```
browser (Mac) --TCP 443 / TLS 8443 / UDP 3478--> coturn (Docker, 192.168.215.2)
coturn --UDP, through OrbStack's NAT--> s5node (Mac, 192.168.139.3:50000)
```

"UDP is stopped" means: the page uses `iceTransportPolicy: "relay"` and
gives only a `turn:...?transport=tcp` (or `turns:`) server. So the browser
has no host or STUN candidates and must send everything to coturn over TCP.
There was no firewall. The node's answer has only its UDP host candidate,
so the browser's relay candidate pairs with it.

Commands (from `spikes/udp-blocked/`):

```sh
CARGO_TARGET_DIR=$PWD/target cargo build --release
CARGO_TARGET_DIR=$PWD/target cargo test --release   # framing, REST, ICE-TCP, oversized
CARGO_TARGET_DIR=$PWD/target cargo test --release --test empty_message -- --ignored  # the str0m bug
CERTS=/some/folder ./run-turn.sh                     # TURN cases and captures -> results/, vectors/
./run-direct.sh                                      # UDP, ICE-TCP and empty-message cases -> results/
python3 -I capture/verify.py --secret s5-spike-secret vectors/turn-*.jsonl
python3 -I capture/summarize.py vectors/turn-*.jsonl
```

Fuzzing (from `spikes/rtc-fuzz/`):

```sh
RUSTC_BOOTSTRAP=1 CARGO_TARGET_DIR=$PWD/target cargo fuzz build --fuzz-dir . -O -s none
target/aarch64-apple-darwin/release/datagram corpus/datagram -max_total_time=3600 -max_len=70000 -jobs=6 -workers=6
```

## Numbers

Each case ran 3 times. "Open" is from `setRemoteDescription` to the data
channel being open. "Total" is from `new RTCPeerConnection` to open, so it
also has ICE gathering (Chromium about 120 ms, WebKit about 210 ms). "RTT"
is the median of 50 text round trips. "Upload" is 8 MiB in 16 KiB messages,
until the node says it has all of it. Everything is on one machine, so the
speeds say only that nothing is badly slow. They say nothing about real
lines.

| Case                                  | Browser  | Worked | Open (ms)  | Total (ms)    | RTT (ms)      | Upload (Mbit/s) | Selected pair (browser's view)        |
| ------------------------------------- | -------- | ------ | ---------- | ------------- | ------------- | --------------- | ------------------------------------- |
| TURN over TCP 443, relay only         | Chromium | 3/3    | 61, 62, 61 | 189, 199, 197 | 0.3, 0.3, 0.3 | 417, 413, 383   | relay (TCP to TURN) to host UDP       |
| TURN over TCP 443, relay only         | WebKit   | 3/3    | 6, 6, 5    | 220, 220, 219 | 0, 0, 0       | 363, 373, 397   | relay to host UDP                     |
| TURN over TCP 443, relay only         | Firefox  | 0/3    | -          | -             | -             | -               | not tested here (see below)           |
| TURN over TLS, self-signed            | Chromium | 0/3    | -          | -             | -             | -               | error 701, ERR_CERT_AUTHORITY_INVALID |
| TURN over TLS, self-signed            | WebKit   | 0/3    | -          | -             | -             | -               | gathering never ends (15 s)           |
| TURN over TLS, self-signed            | Firefox  | 0/3    | -          | -             | -             | -               | error 701                             |
| TURN over TLS, Chrome takes any cert  | Chromium | 3/3    | 64, 57, 60 | 204, 187, 195 | 0.3, 0.3, 0.3 | 223, 321, 313   | relay (TLS to TURN) to host UDP       |
| TURN over UDP 3478, relay only        | Chromium | 3/3    | 6, 5, 7    | 138, 131, 138 | 0.4, 0.3, 0.4 | 205, 208, 207   | relay (UDP) to host UDP               |
| TURN over UDP 3478, relay only        | WebKit   | 3/3    | 62, 10, 57 | 286, 232, 276 | 1, 1, 1       | 279, 231, 117   | relay to host UDP                     |
| TURN over UDP 3478, relay only        | Firefox  | 3/3    | 61, 61, 61 | 132, 109, 101 | 1, 1, 1       | 67, 53, 113     | relay (UDP) to host UDP               |
| No TURN, UDP host candidate           | Chromium | 3/3    | 8, 4, 4    | 215, 135, 136 | 0.2, 0.2, 0.2 | 164, 279, 280   | prflx UDP to host UDP                 |
| No TURN, UDP host candidate           | WebKit   | 3/3    | 63, 56, 6  | 292, 288, 300 | 0, 0, 1       | 422, 365, 173   | prflx UDP to host UDP                 |
| No TURN, UDP host candidate           | Firefox  | 3/3    | 60, 58, 65 | 91, 72, 100   | 0, 0, 0       | 179, 184, 74    | prflx UDP to host UDP                 |
| ICE-TCP, node has only a passive cand | Chromium | 3/3    | 59, 61, 59 | 197, 198, 188 | 0.1, 0.2, 0.1 | 542, 548, 494   | active TCP to passive TCP             |
| ICE-TCP, node has only a passive cand | WebKit   | 3/3    | 56, 5, 5   | 262, 592, 225 | 0, 0, 0       | 574, 344, 466   | active TCP to passive TCP             |
| ICE-TCP, node has only a passive cand | Firefox  | 0/3    | -          | -             | -             | -               | not tested here (see below)           |

WebKit and Firefox give `performance.now()` in whole milliseconds, so their
RTT is 0 or 1. coturn's log has 157 "usage" reports of relayed traffic for
the relay sessions (for example rb=1,306,684 bytes in one report), so the
relay-only policy was real. Raw results: `results/turn.jsonl`, `results/direct.jsonl`,
`results/coturn.log`, `results/node-*.log`.

The two str0m peers over real TCP sockets on loopback (`tests/ice_tcp.rs`):
connected after 7.9 ms, channel open after 10.1 ms, 1 MiB after 45.8 ms.
The passive side dropped 1 packet: its own check to the active side's
port 9, which never takes connections (as RFC 6544 says).

## TURN messages browsers send (for T1 and T2)

The files `vectors/turn-<transport>-<browser>.jsonl` have every STUN/TURN
message in both directions, with the raw bytes as hex and the attributes
decoded. ChannelData frames and Send/Data indications are cut to the first 4
of each kind in each direction. The REST secret is `s5-spike-secret` and the
realm is `fileos.test`, so MESSAGE-INTEGRITY can be checked:
key = MD5(username ":" realm ":" base64(HMAC-SHA1(secret, username))).
`capture/verify.py` does this.

| Capture      | Message                      | Attributes, in order                                                            |
| ------------ | ---------------------------- | ------------------------------------------------------------------------------- |
| tcp-chromium | c2s Allocate request         | REQUESTED-TRANSPORT                                                             |
| tcp-chromium | s2c Allocate error 401       | ERROR-CODE NONCE REALM FINGERPRINT                                              |
| tcp-chromium | c2s Allocate request         | REQUESTED-TRANSPORT USERNAME REALM NONCE MESSAGE-INTEGRITY                      |
| tcp-chromium | s2c Allocate success         | XOR-RELAYED-ADDRESS XOR-MAPPED-ADDRESS LIFETIME MESSAGE-INTEGRITY FINGERPRINT   |
| tcp-chromium | c2s CreatePermission request | XOR-PEER-ADDRESS USERNAME REALM NONCE MESSAGE-INTEGRITY                         |
| tcp-chromium | c2s ChannelBind request      | CHANNEL-NUMBER XOR-PEER-ADDRESS USERNAME REALM NONCE MESSAGE-INTEGRITY          |
| tcp-chromium | c2s Refresh request          | LIFETIME (0, at close) USERNAME REALM NONCE MESSAGE-INTEGRITY                   |
| tcp-webkit   | (all)                        | the same as tcp-chromium (no Refresh seen before the connection closed)         |
| tls-chromium | (all)                        | the same as tcp-chromium (inside TLS)                                           |
| udp-chromium | c2s Binding request          | (none) — sent to the TURN server before the Allocate                            |
| udp-chromium | (the rest)                   | the same as tcp-chromium, and a Refresh success with LIFETIME 0                 |
| udp-webkit   | (all)                        | the same as udp-chromium                                                        |
| udp-firefox  | c2s Allocate request         | REQUESTED-TRANSPORT LIFETIME (3600) FINGERPRINT                                 |
| udp-firefox  | c2s Allocate request (2nd)   | REQUESTED-TRANSPORT LIFETIME USERNAME REALM NONCE MESSAGE-INTEGRITY FINGERPRINT |
| udp-firefox  | c2s CreatePermission request | XOR-PEER-ADDRESS USERNAME REALM NONCE MESSAGE-INTEGRITY FINGERPRINT             |
| udp-firefox  | c2s Refresh request          | LIFETIME (0) USERNAME REALM NONCE MESSAGE-INTEGRITY FINGERPRINT                 |

What T1 and T2 must do, from this:

- Every browser first sends an Allocate with no credentials and expects
  401 with NONCE and REALM. Then it sends the long-term credential form.
- No browser sent REQUESTED-ADDRESS-FAMILY, ADDITIONAL-ADDRESS-FAMILY,
  EVEN-PORT, DONT-FRAGMENT, RESERVATION-TOKEN, SOFTWARE,
  MESSAGE-INTEGRITY-SHA256, PASSWORD-ALGORITHM or USERHASH. (For
  `turns:localhost`, Chrome's log shows one TURN port for each address the
  name has, IPv4 and IPv6, and not REQUESTED-ADDRESS-FAMILY. IPv6 relaying
  was not tested.)
- Chrome and WebKit use ChannelBind (channel 0x4000) and then ChannelData.
  Before the bind is done, they use Send indications, and the server sends
  Data indications. **Firefox never binds a channel**: it uses only Send and
  Data indications. A TURN server must do both well.
- Firefox puts FINGERPRINT on every request; Chrome and WebKit do not.
- At close, browsers send Refresh with LIFETIME 0.
- Over TCP and TLS the stream has STUN messages and ChannelData frames one
  after another. ChannelData is padded to 4 bytes on TCP (RFC 8656 section
  12.5); `capture/turnproxy.py` splits the stream the same way.
- Firefox's first Allocate over TCP, from Firefox's own log (the TCP
  connection could not be made on this Mac):
  `000300182112a4423a259458548a904d5d8c11ea0019000411000000000d000400000e10802800041ec683f3`
  (REQUESTED-TRANSPORT UDP, LIFETIME 3600, FINGERPRINT), the same as its
  UDP one.

The browsers' offers and the node's answers are in `vectors/*.sdp`. Chrome
and WebKit put only an mDNS (`.local`) UDP host candidate in the offer; str0m
takes such an offer, and the line comes up through peer-reflexive
candidates. Chrome and WebKit do not put their active TCP candidate in the
offer at all; it shows up as peer-reflexive when they connect. Firefox does
list it (`tcptype active`, port 9).

## What failed, and why

- **Chrome and Safari could not connect at all (before the fix).** The DTLS
  certificate from the earlier probe uses x509-cert's `cabf::Root` profile:
  key usage keyCertSign and cRLSign, no digitalSignature. BoringSSL stops
  the handshake with `KEY_USAGE_BIT_INCORRECT`. A certificate with no
  extensions works with all three browsers. Whoever writes the real
  certificate code (S1, N1) must test against Chrome, not only str0m to
  str0m.
- **Firefox over TCP (TURN over TCP and ICE-TCP): not tested.** On this Mac
  the default route is a TUN interface of a proxy program (198.18.0.1).
  Firefox's ICE binds its TCP sockets to that address (seen in its `nicer`
  log as `relay(IP4:198.18.0.1:0/TCP|...)`), and the connection times out
  (`NS_ERROR_NET_TIMEOUT`). `media.peerconnection.ice.force_interface=en0`
  and turning off the system proxy did not change this. Firefox also skips
  TURN servers on loopback ("Skipping STUN server because it is on a
  loopback address"). Firefox over UDP TURN works (3 of 3). This is the
  machine, not str0m, but it means Firefox over TCP is still unchecked.
- **TURN over TLS with a self-signed certificate**: refused by every
  browser, as said above. WebKit also never ends ICE gathering when its only
  TURN server fails (15 s, then our timeout): fileos.app must use trickle
  ICE and not wait for gathering to end.
- **One of my own mistakes, now fixed:** the first TLS certificate for
  coturn was made by LibreSSL with explicit curve parameters, and Chrome
  gave `ERR_SSL_PROTOCOL_ERROR`. `run-turn.sh` now makes a named-curve
  certificate. Also, the test page first set `onopen` after
  `setRemoteDescription`, which could miss a very fast open (one false
  failure seen); it is fixed, and all numbers above are from the fixed page.

## Fuzzing

| Target         | What it does                                                                                                                                                                                                                                   | Runs in 1 hour                         | Panics |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- | ------ |
| `datagram`     | Two str0m peers connect (ICE, DTLS, SCTP); then B gets raw datagrams up to 65,535 bytes as UDP and as ICE-TCP, SCTP packets that A sends inside real DTLS, cut, split, joined and changed real packets, big and small messages, and time steps | 1,283,037 (6 workers, about 59/s each) | 0      |
| `sdp_offer`    | An offer into a data-channel-only answerer set up like a fileOS node; our answer must parse again. Seeds: the three browsers' offers                                                                                                           | 2,231,281 (2 workers)                  | 0      |
| `channel_data` | A TCP byte stream: RFC 4571 frames, RFC 7983 first-byte demux, `is::stun` parse (also inside ChannelData), str0m `Receive::new`                                                                                                                | 54,201,808 (1 worker)                  | 0      |

- The `datagram` target is new: str0m's own fuzz targets feed an
  unconnected `Rtc`, where random bytes stop at DTLS. To reach SCTP, our
  crypto provider has an "injector" (`src/provider.rs`): A's DTLS sends the
  fuzzer's bytes as application data, so B decrypts them and gives them to
  its SCTP stack.
- It is slow (about 59 runs a second per worker) because every input makes
  a new DTLS connection. The machine was also busy.
- The long runs were built without a sanitizer (`-s none`), because Rust
  code here is memory-safe and the target is panics. An ASan build was
  checked to work (15 s run).
- The plain random loop (`s5randloop`, the fallback if cargo-fuzz had not
  worked) found the empty-message bug: it counts lines that stay open but
  stop carrying data. libFuzzer did not report it, because it is not a
  panic.
- `tests/oversized.rs`: 1, 13, 20, 1200, 1500, 2000, 2001, 2100, 4096, 9000,
  16384, 65000 and 65507-byte datagrams of 5 kinds (STUN, DTLS application
  data, DTLS handshake, RTP, junk), as UDP and as TCP, into a connected
  peer: no panic, and the line still carries data.
- Early DTLS: str0m's `Rtc::accepts` says no to the browser's first DTLS
  packets when they come before ICE has a working pair, so they are lost
  and sent again. Giving them to the session anyway (`S5_FEED_UNMATCHED=1`)
  made no clear difference (Chromium through TURN over TCP, 8 runs each:
  open 5 to 9 ms without, 5 to 7 ms with). Nothing to do.

Repro for the empty-message bug, to send to str0m (not sent from this
spike):

```rust
// Two connected str0m peers, data channel `cid` open on A.
a.rtc.channel(cid).unwrap().write(true, &[]).unwrap();       // Ok(true)
a.rtc.channel(cid).unwrap().write(true, b"after").unwrap();  // Ok(true)
// B never gets "after". sctp-proto 0.11.0 `Stream::packetize` makes
// 0 chunks for an empty message but still does `sequence_number += 1`.
// RFC 8831 6.6: send one 0 byte with PPID 56 (string) or 57 (binary).
```

`cargo test --release --test empty_message -- --ignored` shows it. The two
tests that show the bug are `#[ignore]`d so that `cargo test` stays green;
with `--ignored` they fail until str0m or sctp-proto is fixed.

## Recommendation

1. **Browsers on networks that stop UDP: TURN over TCP on port 443.** It
   works with Chrome and Safari's engine and needs nothing from str0m. T1's
   TURN server must take TCP (STUN and ChannelData framing on a stream), not
   only UDP, and must do both ChannelData and Send/Data indications
   (Firefox). Give fileos.app `turn:<host>:443?transport=tcp` and
   `turn:<host>:3478` (UDP) in one `iceServers` entry.
2. **TURN over TLS only where there is a real certificate.** Browsers check
   it against the Web PKI. The project relay or a VPS with a domain can
   offer `turns:<domain>:443`; a friend's node with no domain can offer
   only plain `turn:` over TCP 443. Plain TCP on 443 is not TLS, so
   networks that look inside traffic on 443 may stop it. This needs the
   owner's decision (see open questions).
3. **A passive ICE-TCP candidate is a cheap extra path** for a node with a
   TCP port that browsers can reach (for example a public IPv6 address or a
   mapped port). Chrome and WebKit use it with no TURN at all. It is about
   100 lines in fileos-net (accept, RFC 4571 framing, a map from address to
   connection, drop packets to the other side's port 9). It does not help
   when the node is behind NAT with no open port; TURN is still needed.
4. **Use a DTLS certificate with no extensions** (or with digitalSignature
   in key usage), and test the first connection against Chrome.
5. **Never write an empty message to a str0m channel** until str0m or
   sctp-proto is fixed: our framing must always have at least one byte.
   Report the bug upstream with the repro above.
6. **str0m held up well.** No panic in about 57 million fuzz runs and in
   the oversized-datagram test. Still keep `catch_unwind` around every
   str0m call and the cheap size limit at ingress, as the plan says. Add
   the `datagram` target (short runs) to the fileos-rtc tests.
7. **fileos.app must use trickle ICE and its own timeouts.** WebKit can
   wait forever for gathering when a TURN server fails.

## Checks only the owner can do

- Firefox on a normal network (no proxy TUN interface): TURN over TCP 443
  and ICE-TCP to a str0m node.
- Real Safari on macOS and iOS (Playwright WebKit is close, but not the same
  network code), and Chrome on Android, over mobile data, with TURN over
  TCP 443.
- Networks that really stop UDP: hotel, school and company Wi-Fi, and
  networks in mainland China (China Telecom, Unicom and Mobile). Do they
  pass plain TURN over TCP on 443, or only TLS?
- `turns:` with a real Web PKI certificate (project relay or VPS), in and
  out of mainland China.
- TURN and str0m speed on real lines and on NAS hardware (a low-end ARM
  NAS as the TURN server and the node). The numbers here are on one Mac.
- IPv6 TURN and IPv6 relay addresses (not tested here).
