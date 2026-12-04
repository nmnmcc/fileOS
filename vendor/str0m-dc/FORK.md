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
- **No data lost on close.** dcsctp drops the messages of a stream that are
  queued and not yet started when the stream is reset. So after a local close
  the fork sends the reset only when every message sent on the stream is
  acknowledged (or dropped by the partial reliability of the channel), as
  sctp-proto does for upstream (it waits for "no unacked data"), and as
  browsers do. Without this, 100 writes of 1000 bytes and a close gave 11 of
  100 messages to the peer, with no error. When the peer resets first, we
  reset our side at once: the peer has closed the channel and drops what
  comes on it. Messages that came before a peer reset are given out before
  the `Close` (dcsctp can give the reset and the last messages in one
  `handle_input`); before this, they were dropped. From the time the peer
  reset is seen, no write is taken on the stream, and no DCEP ack is sent
  for a DCEP open that came before the reset: dcsctp keeps a message sent
  on a stream it is resetting and sends it after the reset, so it would
  come out on the next channel with the same id. A message for a channel
  we closed, from before the peer reset its side, is dropped and not held
  for a new channel on the same id.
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
- **Congestion control** (dcsctp fork, Change 7). Every association now runs
  `Congestion::fileos()`: Reno, RACK-TLP (RFC 8985) and pacing, not dcsctp's
  upstream default (Reno, the 3-dupack rule, no pacing). The new
  `RtcConfig::set_sctp_congestion` (field `sctp_congestion`) changes it; the
  new public module `config::sctp_congestion` gives the types of dcsctp for
  it (`Congestion`, `CongestionControl`, `Reno`, `Pacing` and others). The
  new `RtcSctp::set_congestion` makes the dcsctp socket again with the
  settings, and only before the association starts (after, it only logs a
  warning).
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
  `if`). `serde_json` is a dev-dependency, for upstream's SDP serde tests.
- `Rtc` is `Send` and `Sync`, as upstream (`rtc_is_send`). For this our
  dcsctp socket is `Sync` too (its change 4).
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

## 5. SCTP retransmission limits

- New `RtcConfig::set_sctp_max_retransmissions` and
  `RtcConfig::set_sctp_max_init_retransmits` (with their getters), right
  after `set_sctp_receive_window`. They set `max_retransmissions` and
  `max_init_retransmits` of dcsctp: how many times SCTP sends a message (or
  a heartbeat, or its INIT) again before it closes the association. Then
  `Event::Closed` comes. The default of both is `None` (no limit), as
  before, so nothing changes for code that does not call them.
- dcsctp takes its options only when the socket is made. The new
  `RtcSctp::set_retransmit_limits` (in `src/sctp/mod.rs`) makes the socket
  again with the limits, before `init`; `Rtc::new_from_config` calls it.
- fileos-rtc sets them from its dead-line policy (10 and 8 by default, the
  defaults of dcsctp). Its test `a_dead_line_gives_closed_within_the_policy_time`
  shows a line with no limits and no fileOS policy that gives no `Closed` in
  600 s.

## 6. STUN by its ICE credentials only

- New `Rtc::accepts_stun` (in `src/lib.rs`, after `accepts`). It says if a
  STUN packet is for this `Rtc` by the ICE agent's `accepts_message` only:
  the user name and integrity of a binding request, or the transaction of a
  response. It does not look at the address.
- Why: `Rtc::accepts` takes every packet from the nominated address first,
  STUN too, before it looks at the user name. When a peer starts again on
  the same port and makes a new connection, the old `Rtc` took the STUN
  checks of the new one, and the new one never connected (it was closed
  after 30 s, when ICE found no way through). fileos-rtc gives STUN to the
  line whose credentials it has, with this call. `accepts` is as upstream.
- Test: fileos-rtc `a_node_that_starts_again_on_the_same_port_connects_at_once`
  and `a_second_line_on_the_same_addresses_takes_the_place_of_the_first`.

## 7. A DTLS cookie for ICE-lite, and the checks that fileos-rtc reads

- New `RtcConfig::set_dtls_server_cookie` (and `dtls_server_cookie`), off
  by default. Upstream always turns dimpl's server cookie off: ICE has
  checked the way back to the other end before DTLS starts. An ICE-lite
  end sends no checks of its own, so nothing checked it. fileos-rtc turns
  the cookie on for its WebRTC-direct sessions (ICE-lite). It costs one
  round trip. `src/dtls.rs` passes it to dimpl, and always sets dimpl's
  new `resend_cookie_by_timer(false)`: the cookie goes once for each
  ClientHello, never again by a timer, so a ClientHello from a false
  address does not make us send there again and again.
- New `DirectApi::dtls_client_hello_read` and
  `DirectApi::dtls_cookie_returned`: what the DTLS server knows of the
  client before the handshake (dimpl's new `Dtls::client_hello_read` and
  `Dtls::cookie_returned`). fileos-rtc keeps a WebRTC-direct session whose
  cookie came back when a flood of sessions comes.
- New `Rtc::ice_checked(remote)` (in `src/lib.rs`, before `handle_input`):
  says if ICE has a pair to the address `remote` where a check of this end
  got its response (the ICE agent's `has_viable_remote_candidate`, which
  `accepts` already used). fileos-rtc moves the address pair of a line to
  a newer line of the same node only when this is true for the newer line.
- Tests: fileos-rtc `a_spoofed_session_gets_no_more_bytes_than_it_sent`,
  `a_browser_gets_in_during_a_flood_of_two_packets_a_session`,
  `a_browser_gets_in_during_a_flood_of_real_client_hellos`,
  `a_line_of_another_node_does_not_take_the_pair_of_a_working_line` and
  `a_line_of_another_node_does_not_take_the_pair_of_a_browser`.

## 8. Zero checksum between nodes (RFC 9653)

- The new `RtcConfig::set_sctp_zero_checksum(bool)` (after
  `set_channel_priority`; off by default) makes SCTP offer RFC 9653 with
  DTLS as the other way to find damaged packets (method 1), through the new
  `RtcSctp::set_zero_checksum` (`src/sctp/mod.rs`, called in
  `Rtc::new_from_config`). dcsctp takes its options when its socket is
  made, so this makes a new socket; only before `init`.
- dcsctp leaves the CRC32C out of the packets it sends only when the peer
  offers the same method in its INIT or INIT ACK. With any other peer every
  packet has its checksum, as before. A packet with a right checksum is
  always taken. DTLS checks every record, so nothing is lost.
- Browsers do not offer it: in the S1 runs the INITs of Chromium, Firefox
  and WebKit (all dcsctp) had no Zero Checksum Acceptable parameter.
  fileOS turns it on only for lines between nodes, so a browser line does
  not use it even if a browser offers it one day.
- Tests (`src/sctp/tests.rs`): `zero_checksum_is_used_only_when_both_ends_offer_it`
  (all four on/off pairs: dcsctp's metrics, and the checksum field of every
  packet after the handshake, both ways), `a_browser_offer_never_gets_zero_checksum`
  (a node that offers it to a peer that does not, as DTLS client and as
  server, and a node that does not offer it to a peer that does) and
  `rtc_config_gives_zero_checksum_to_sctp`.
- What it saves, with our batched UDP socket and the `crc32c` crate in
  dcsctp (its change 8), CPU s/GB, send / receive, 1 GiB over loopback
  between two processes (`crates/fileos-net/benches/line.rs`); the machine
  was not quiet:

  | machine (load)                                                                  | checksum    | zero checksum | change (median) |
  | ------------------------------------------------------------------------------- | ----------- | ------------- | --------------- |
  | Linux 7.2 (OrbStack VM, M5 Pro), lo MTU 1500, offloads off (host 24-41), 3 runs | 1.70 / 1.88 | 1.63 / 1.81   | -4 %, -4 %      |
  | the same, host load 95-174, 5 runs                                              | 2.72 / 3.11 | 2.61 / 2.99   | -4 %, -4 %      |
  | Linux, offloads on (UDP GSO and GRO end to end), 3 runs                         | 2.10 / 2.38 | 1.89 / 2.15   | -10 %, -10 %    |
  | macOS 27.2, M5 Pro (load 6-10), 3 runs                                          | 6.37 / 5.79 | 6.55 / 5.98   | none seen       |

  With the CRC instruction the checksum costs little, so zero checksum
  gives a few percent. On macOS the system calls are most of the CPU, and
  the runs are too noisy to see it.

## Tests

Upstream `481357da` has unit tests in `src/` and test files in `tests/`.
Below is what the fork has of them, and why the rest is left out. In short:
a test is left out only when it needs media (RTP, RTCP, SRTP, codecs, BWE,
simulcast), SNAP or the crypto provider API, which the fork does not have.
Where a test is changed to run on the fork, a `fileOS fork:` comment in it
says how. All the tests of a file that are kept run with no change to what
they check, unless such a comment says otherwise.

### Unit tests in `src/`

| File                  | Upstream | Fork | Left out, and why                                                                                                                                                                                                                                                                                        |
| --------------------- | -------- | ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `channel.rs`          | 12       | 12   |                                                                                                                                                                                                                                                                                                          |
| `dtls.rs`             | 2        | 2    |                                                                                                                                                                                                                                                                                                          |
| `crypto/finger.rs`    | 1        | 1    |                                                                                                                                                                                                                                                                                                          |
| `lib.rs`              | 4        | 4    | (`rtc_is_send` made us make the dcsctp socket `Sync`.)                                                                                                                                                                                                                                                   |
| `config.rs`           | 8        | 7    | `enable_comfort_noise_updates_codec_config`: codecs.                                                                                                                                                                                                                                                     |
| `change/sdp.rs`       | 17       | 8    | Media: `as_new_medias_contiguous_indices_with_non_media_changes`, `reoffer_preserves_media_extensions`, `conflicting_remote_payloads_do_not_panic`, `add_media_keeps_tilde_in_msid`, `twcc_negotiation_uses_first_media_section_for_each_pt`, `test_rtp_payload_priority` and the three simulcast tests. |
| `sdp/data.rs`         | 74       | 16   | 57 in the codec modules (`format_params`, `sdp_parsing` of `a=rtpmap`, Opus, H.265, H.266, `no_confusion*`, `multi_codec*`) and `remote_twcc_feedback_is_explicit_and_per_payload_type`: codecs and RTCP.                                                                                                |
| `sdp/parser.rs`       | 39       | 30   | `a=fmtp` and `a=rtpmap` parsing (five tests), static audio payload types, H.265 `sprop`, and two `a=simulcast` tests that check upstream's own rewrite of the line: the fork does not read `a=simulcast` and writes the line as it came.                                                                 |
| `sdp/mod.rs`          | 2        | 2    |                                                                                                                                                                                                                                                                                                          |
| `poll.rs`             | 5        | 1    | Four readiness tests of BWE and RTCP feedback.                                                                                                                                                                                                                                                           |
| `session.rs`          | 8        | 0    | All are about RTP, RTCP, SRTP and RED. (`session_mtu_matches_config`: the fork's `Session` has no MTU; `config.rs` tests the MTU.)                                                                                                                                                                       |
| `util/mod.rs`         | 9        | 0    | RTT from RTCP sender reports.                                                                                                                                                                                                                                                                            |
| `util/time_tricks.rs` | 6        | 3    | NTP time: RTCP only.                                                                                                                                                                                                                                                                                     |
| `sctp/mod.rs`         | 14       | 0    | See `sctp/tests.rs` below.                                                                                                                                                                                                                                                                               |
| `crypto/`             | -        | 13   | `crypto/compliance.rs`: the SHA-1, SHA-256 and HMAC-SHA1 vectors of upstream's `tests/crypto-compliance.rs`, on the ring functions of the fork.                                                                                                                                                          |
| media modules         | many     | 0    | `bwe`, `format`, `media`, `pacer`, `packet`, `rtp`, `streams`, `_internal_test_exports`: the code is gone.                                                                                                                                                                                               |

`sctp/tests.rs` is new. Upstream's `sctp/mod.rs` tests are about the
sctp-proto glue. On the dcsctp glue it has: the three readiness tests,
`malformed_dcep_open_closes_before_idle`,
`unexpected_dcep_on_open_stream_closes_before_idle`,
`malformed_dcep_ack_closes_before_idle`,
`negotiated_reuse_does_not_report_open_for_old_closed_stream`,
`close_is_reported_before_reset_complete_when_events_are_batched`,
`dcep_receiver_applies_reliability_params` and
`max_payload_size_matches_mtu_minus_overhead`, written again on two joined
`RtcSctp` with no DTLS. Left out: the two SNAP tests,
`open_stream_out_of_band_after_remote_reset` and
`err_stream_already_exist_in_band_returns_close` (they put sctp-proto into
states that dcsctp does not have; `reopen_waits_for_the_reset_then_gives_up`
tests the same time limit). The file also has new tests: DCEP, implicit
ACK, negotiated channels, held messages, reset and reuse, waiting opens,
buffered amount, max message size, empty messages, the priority policy,
reliability, a lost association, and no data lost on close
(`close_after_writes_delivers_everything`,
`messages_before_a_peer_reset_are_given_out`,
`no_write_after_a_peer_reset_negotiated`,
`no_write_after_a_peer_reset_in_band`,
`no_write_or_ack_when_the_channel_comes_after_the_peer_reset`,
`peer_close_with_our_writes_queued_frees_the_id`,
`waiting_reset_goes_out_when_partial_reliability_drops_data`).

### Test files in `tests/`

Kept with all their tests: `data-channel.rs` (all 13, and the new
`data_channel_write_then_close_delivers_everything`), `data-channel-direct.rs`,
`dtls-error-readiness.rs`, `dtls-fingerprint.rs`, `dtls-retransmit.rs` (the
test of str0m PR #943, the timing of dimpl's `handle_timeout`),
`dtls-security.rs`, `flappy-ice-state.rs`, `handshake-direct.rs`,
`ice-candidates.rs` (all 9), `ice-lite-connectivity.rs`,
`ice-remote-binding-keepalive.rs`, `ice-restart.rs`, `idle-rtc.rs`,
`mtu-compliance.rs` (all 3) and `partial-init.rs`, on the helpers of
`tests/common.rs` less media, pcap, providers and SNAP. The tests take
`str0m_netem` by its name (upstream renames it `netem`). Changes:

- `data_channel_configured_max_message_size` ran with SNAP off and on; it
  runs with SNAP off only.
- `handshake_direct_api_snap` and `sha1_fingerprint_uses_configured_provider`
  are gone (no SNAP, one provider). `handshake-direct.rs` runs all of its
  DTLS 1.2, 1.3 and auto pairs on ring.
- `mtu-compliance.rs`: the audio m-line and its writes are gone; the data
  channel traffic is the same.
- `ice-candidates.rs`: the two tests with rejected m-lines get the offer with
  an audio m-line as text (the fork can not add media), and the fork refuses
  that line. `ice_custom_credentials` reads the credentials through the
  direct API, not `_internal_test_exports`.

Kept in part:

- `api-errors.rs`: 3 of 6. Left out: two tests of media directions and
  `api_operations_after_disconnect` (it writes RTP).
- `config-validation.rs`: 2 of 11. `config_fingerprint_verification_disabled`
  without `set_rtp_mode`; `config_clone_multiple_instances` with data
  channel settings in place of the media reordering settings. The other 9
  test media settings (reordering, raw packets, stats, RTCP intervals, send
  buffers).
- `dtls-close.rs`: 2 of 3. `close_sends_rtcp_bye_for_local_senders` is RTCP.
- `sdp-negotiation.rs`: 2 of 30. `snap_sdp_neither_enabled` as it is.
  `snap_sdp_offerer_only_enabled` puts an `a=sctp-init` (good, and broken as
  in `snap_sdp_malformed_base64_ignored`) into the offer as text; it checks
  that the fork answers with no `a=sctp-init` and that the normal handshake
  works (upstream checks for the opposite, as it has SNAP). Left out: 19
  media tests and 9 SNAP tests that need SNAP on the answerer or a
  renegotiation with media.
- `reject-application.rs`: the offer gets its video m-line as text, with no
  SNAP. The fork refuses the video line too, so the answer's BUNDLE group is
  empty (upstream's has the video mid), and `r.rtc.media(..)` is not checked.
- `sdp-unique-mids.rs`: 1 of 5. `offer_with_duplicate_mids_is_rejected`
  gets its audio m-line as text. The other 4 need an offer or an answer
  that the fork makes with media.
- `pii.rs` (run with `--features pii`; `check` does not): the data channel
  takes the place of RTP, and addresses are found by hand, not with `regex`.

Left out:

- `crypto-compliance.rs`: on the provider API; its SHA-1, SHA-256 and
  HMAC-SHA1 parts are in `src/crypto/compliance.rs`, the SRTP parts have no
  code to test.
- `random-provider.rs`, `sctp-random.rs`, `sctp-random-direct.rs`,
  `sctp-random-first-provider.rs`, `sctp-random-sdp.rs`,
  `sctp-random-snap.rs`: they put a random source into the crypto provider.
  The fork's random bytes come from ring only.
- `sdp-m-recycle.rs`, `malformed-packet-injection.rs`
  (SRTP, SRTCP, REMB, TWCC), `network-conditions.rs`, `poll-scaling.rs`,
  `stale-network-time-after-pause.rs`, `writer-borrow.rs`, and every other
  file that adds media or sends RTP or RTCP (`abs-capture-time.rs` to
  `vla.rs`, `bwe/`, `drv_input.rs`).

`data_channel_flood` found a dcsctp problem (a sudden 1 s delay made T3-rtx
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
