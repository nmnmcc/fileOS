<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# The fileOS fork of str0m

This folder is our own fork of [str0m](https://github.com/algesten/str0m),
the Sans-IO WebRTC library by Martin Algesten and the str0m authors. fileOS
uses only its WebRTC data channels. fileOS owns this fork. We do not send
changes upstream.

- Upstream: <https://github.com/algesten/str0m>
- Started from: upstream commit `481357da9c53a86b995b9e0a202a2fca47da350e`
  (2026-12-03, `main` after 0.26.0). The crate keeps the name `str0m` and the
  version 0.26.0, with `publish = false`.
- License: MIT OR Apache-2.0, as upstream says in its `Cargo.toml`. The
  upstream repository has only the MIT text; `LICENSE-MIT.txt` is that file.
  Upstream source files keep their (absent) headers. New files have an
  `SPDX-License-Identifier: MIT OR Apache-2.0` header. Where we changed code
  in an upstream file, a comment that starts with `fileOS fork:` says so.
- What it uses: `is` 0.12.1 (ICE) and `str0m-proto` 0.8.0 (shared types)
  unchanged from crates.io, our dimpl fork (`vendor/dimpl`) for DTLS and our
  dcsctp fork (`vendor/dcsctp`) for SCTP. Crypto is ring only.

## 1. Data channels only (the cut)

Everything for media is gone: `media`, `rtp`, `packet`, `format`,
`streams`, `bwe`, `pacer`, `stats`, `_internal_test_exports`, the RTP and
RTCP parts of `change/` and `sdp/`, the media ids (`Rid`, `Ssrc`, `SeqNo`,
`TwccSeq`, `TwccClusterId`, `MidRid`) and the `drv` feature. What is left is
ICE, DTLS, SCTP, data channels, the SDP API with `m=application` lines, and
the direct API. `Mid`, `Pt` and `SessionId` stay for the SDP. The SDP
parser and writer still know media lines, so an offer with media is read and
its media lines are refused (port 0).

## 2. Crypto: ring, and our dimpl fork

- `src/crypto/mod.rs` is new. Upstream has a pluggable `CryptoProvider`
  (aws-lc-rs, RustCrypto, OpenSSL, Apple or Windows crypto) and a process
  default. The fork has one back end, ring: HMAC-SHA1 for STUN
  (`str0m_proto::Sha1HmacProvider`), SHA-256 and SHA-1 for fingerprints, and
  the random bytes. `RtcConfig::set_crypto_provider`, `crypto_provider`,
  `crypto::from_feature_flags` and `init_crypto_default` are gone, and so are
  all the crypto features of `Cargo.toml`.
- `crypto::generate_certificate()` makes a new random P-256 certificate with
  dimpl (`dimpl::certificate::generate_self_signed_certificate`). fileOS
  itself gives a stored one with `RtcConfig::set_dtls_cert` (the node key
  signs its fingerprint; see `fileos-rtc`).
- `src/dtls.rs` wraps `dimpl::Dtls` straight, not through a provider trait.
  The new `RtcConfig::dangerously_set_dtls_rng_seed` gives dimpl a seed, for
  simulations only. The DTLS buffer grows when dimpl needs more room, up to
  `MAX_DTLS_BUF` (already in the cut).
- ICE credentials come from ring (`crypto::new_ice_creds`: 16 and 22
  characters of `[A-Za-z0-9]`). Upstream's `IceCreds::new` takes them from
  fastrand.
- `crypto/finger.rs`: `Fingerprint::of_certificate` has no provider argument.

## 3. SCTP on our dcsctp fork

`src/sctp/mod.rs` is new; upstream runs its data channels on sctp-proto. The
API that the rest of the crate uses (`RtcSctp`, `SctpEvent`,
`ChannelConfig`, `Reliability`) is kept, so `channel.rs`, `lib.rs` and
`change/` work as before.

- **The association.** The DTLS client starts it (`connect`); the server
  socket answers the INIT by itself. `AssociationLost` comes when dcsctp
  closes or aborts the association and we did not close it. dcsctp gives up
  on no retransmission (`max_retransmissions: None`), as upstream str0m: a
  dead line is found above (ICE and fileos-rtc).
- **DCEP** (RFC 8832). `src/sctp/dcep.rs` has its own `ChannelType` (it was
  sctp-proto's). The opener sends DATA_CHANNEL_OPEN, ordered and reliable,
  and waits for the ACK. A user message before the ACK opens the channel too
  (RFC 8832, section 6). The other side takes the config and the priority
  from the OPEN, answers with the ACK and opens the channel.
- **Negotiated channels.** Both sides call `open_stream` with the same id.
  Messages that come before the local `open_stream` are kept (at most the
  receive window of bytes, over all such streams) and given after the open.
- **Stream ids.** Even for the DTLS client, odd for the server (in
  `channel.rs`, as upstream).
- **Close, reset and reuse** (RFC 8831 section 6.7, RFC 6525). A close resets
  our outgoing stream; when the peer resets its stream, we reset ours too.
  `StreamResetComplete` comes when both directions are reset, always after
  the `Close`. Only then can the id be used again. A failed reset keeps the
  id held. An `open_stream` on an id with a reset that is not done waits up
  to 10 s, then closes.
- **Max message size** (RFC 8841). The remote `a=max-message-size` is the
  send limit of dcsctp (0 means no limit); a larger write is
  `SctpError::Send(MessageTooLarge)`. A larger message that comes in is
  dropped.
- **Receive window.** The new `RtcConfig::set_sctp_receive_window` (default
  5 MiB, as dcsctp). It is made at least 64 KiB larger than the local max
  message size, so one message at the limit always fits.
- **Buffered amount.** As upstream: bytes count from `write` until the peer
  acknowledges them (dcsctp lifecycle events), on each channel and in total.
  `available()` is the limit (`set_sctp_max_buffered_amount`, 128 KiB) less
  the total. `BufferedAmountLow` comes when a channel goes from above its
  threshold to at or below it. dcsctp's own send queue limits are set out of
  the way.
- **Empty messages** (RFC 8831 section 6.6). An empty message is one 0 byte
  with PPID 56 (text) or 57 (binary); one that comes in is given as empty.
- **Priority** (RFC 8832 section 5.1, RFC 8260). The new
  `ChannelConfig::priority` (default 256) goes in the DCEP OPEN. dcsctp sends
  from its streams with a weighted fair queue. The new policy trait
  `config::ChannelPriority`, set with `RtcConfig::set_channel_priority`, says
  which weight each channel gets; the default `DcepPriority` uses the
  priority of the config (0 is taken as 256). The new field breaks code that
  makes a `ChannelConfig` with all fields and no `..Default::default()`.
- **I-DATA** (RFC 8260) where the peer has it, so a large message does not
  hold back a small one.
- SCTP packets get the datagram size less `io::MAX_DTLS_OVERHEAD`.
- **SNAP is gone** (`a=sctp-init`, draft-hancke-tsvwg-snap): the
  `SctpInitData` type, `DirectApi::start_sctp_with_snap`,
  `RtcConfig::set_snap_enabled`, the SDP attribute and `sctp/snap.rs`.
  `SctpError::Proto` and `InvalidSnap` are gone; `SctpError::Send` and
  `AlreadyInited` are new. `error::ProtoError` is now `error::SendError`.

## 4. Other changes

- `Cargo.toml` is ours: no features but `pii`, workspace dependencies,
  `publish = false`, an allowed cargo lint for not taking the lints of
  fileOS, and `clippy::collapsible_if` allowed (upstream's style of nested
  `if`).
- The code examples that used media, `serde_json` or a crypto feature use
  data channels and `to_sdp_string` / `from_sdp_string`, and run.
- Code that only the media used is gone (`io::DATAGRAM_MAX_PACKET_SIZE`,
  `io::MAX_RTP_OVERHEAD`). `poll::Mutation` has no user now and is kept.
- Not copied: `crates/` (proto, is and netem come from crates.io), `crypto/`
  (the provider crates), `examples/`, `docs/`, `.github/`, `Cargo.lock`,
  `deny.toml`, the fuzz and certificate scripts, and the agent notes.
  `README.md` and `CHANGELOG.md` are upstream's as they are; they still talk
  about media and crypto providers. This file is right where they are
  different.

## Tests

- Unit tests in `src/`: upstream's that are about data channels, ICE, DTLS
  and SDP, and the new `src/sctp/tests.rs` (two `RtcSctp` joined with no
  DTLS: DCEP, implicit ACK, negotiated channels, held messages, reset and
  reuse, waiting opens, buffered amount, max message size, empty messages,
  the priority policy, reliability, a lost association).
- `tests/`: upstream's `data-channel.rs` (all 13), `data-channel-direct.rs`,
  `dtls-fingerprint.rs`, `dtls-security.rs`, `flappy-ice-state.rs`,
  `handshake-direct.rs`, `ice-lite-connectivity.rs`,
  `ice-remote-binding-keepalive.rs`, `ice-restart.rs`, `idle-rtc.rs` and
  `partial-init.rs`, on the helpers of `tests/common.rs` less media, pcap,
  providers and SNAP. Changed:
  - `data_channel_configured_max_message_size` ran with SNAP off and on; it
    runs with SNAP off only.
  - `handshake_direct_api_snap` and `sha1_fingerprint_uses_configured_provider`
    are gone (no SNAP, one provider). `handshake-direct.rs` runs all of its
    DTLS 1.2, 1.3 and auto pairs on ring.
  - `reject-application.rs` is gone: it needs a media line.
  - The tests take `str0m_netem` by its name (upstream renames it `netem`).
- `data_channel_flood` found a dcsctp problem (a sudden 1 s delay made T3-rtx
  expire for nothing, and cwnd took about 100 s to come back). It is fixed in
  our dcsctp fork (its change 6); the test passes with no change to it.

## The gate (2026-12-05, a Mac with Apple silicon)

- `cargo test -p str0m`: all pass, with all 13 tests of `data-channel.rs`.
- Spike S1 on this fork (node with a stored fileos-rtc certificate, DTLS
  1.2), Playwright Chromium, Firefox and WebKit, 6 runs a row, the node as
  DTLS server and as DTLS client: 504 runs, every row as expected. With
  signaling (none, full, restricted and symmetric NAT; 5 % and 20 % loss) and
  WebRTC-direct (clean and 5 % loss) the channel opens every time, and an
  empty text and an empty binary message go to the node and come back empty
  with their type (all runs but the 20 % loss ones cut short by the time
  limit). Refused every time: a relay that changes offers or answers, a
  forged answer signature, a wrong browser fingerprint with a good signature
  (the node: `remote fingerprint no match`), and a wrong node fingerprint in
  WebRTC-direct (the browser sends a fatal alert).
- Spike S2, headless Chrome 158 downloads over one channel (4 MiB buffer),
  30 s, MB/s of two runs, this fork against str0m 0.26 (dimpl with
  RustCrypto, sctp-proto) in the same session:

  | delay (RTT) | loss | this fork  | str0m 0.26 |
  | ----------- | ---- | ---------- | ---------- |
  | none        | 0 %  | 71.9       | 24.4       |
  | 30 ms       | 0 %  | 2.47, 3.20 | 2.06, 1.94 |
  | 100 ms      | 0 %  | 1.26, 0.90 | 0.80, 0.66 |
  | 30 ms       | 1 %  | 0.30, 0.31 | 0.30, 0.30 |
  | 100 ms      | 1 %  | 0.12, 0.12 | 0.12, 0.12 |

  With the delay relay, both are much slower than in the first S2 runs
  (21.6 MB/s at 30 ms for str0m 0.26 then); the machine was busy (load 3 to
  7). The rows compare the two stacks on the same relay and machine only.
