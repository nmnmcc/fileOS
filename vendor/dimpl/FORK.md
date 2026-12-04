# The fileOS fork of dimpl

This folder is our own fork of [dimpl](https://github.com/algesten/dimpl), the
Sans-IO DTLS 1.2 and 1.3 library by Martin Algesten and the dimpl authors. It
is the DTLS of the WebRTC data channels of fileOS.

- **Upstream:** `main` at commit `f3e92dccd760b07aff47db50c9f7a8584e337454`
  (2026-11-29, "Update curve25519-dalek to 5.1.0 (#220)"). That is 0.9.0 and 7
  commits after it. The version in `Cargo.toml` stays `0.9.0`.
- **License:** MIT OR Apache-2.0, the same as upstream. The license files
  `LICENSE-MIT.txt` and `LICENSE-APACHE.txt` are upstream's, and our changes
  are under the same license. The files of the fork keep upstream's headers;
  they do not get the AGPL header of fileOS.
- **We do not send changes upstream.** Fixes stay in this fork.
- The first commit that added this folder has upstream's files as they are,
  so `git log -p vendor/dimpl` shows every change after it.

## What we changed

### No crypto features: ring is the only back end

- The features `aws-lc-rs` (the default), `rust-crypto`, `rcgen` and
  `_crypto-common` are gone, and so are their dependencies: aws-lc-rs, the
  RustCrypto crates (p256, p384, aes-gcm, chacha20poly1305, x25519-dalek,
  sha2, hmac, hkdf, ecdsa, ccm), der, pkcs8, sec1, spki, x509-cert, rcgen and
  `time`. The crate has no features now.
- `src/crypto/aws_lc_rs/` became `src/crypto/ring/`: a port of the aws-lc-rs
  provider to ring, with the same file layout. It is the provider that
  `Config` uses when none is set, so `Config::default()` always works.
  (`git log --follow` shows the port as changes to the aws-lc-rs files.)
  - ring has no plain AES block call. The DTLS 1.3 record number mask of
    the AES suites uses ring's QUIC header protection, which is the same
    AES-ECB of the same sample but gives only the first 5 bytes (the record
    number needs at most 2). The ChaCha20 mask did this already upstream.
    So the record number check data in `src/crypto/validation/` checks the
    first 5 bytes of the two AES masks, not all 16.
  - There is no `PSK_AES128_CCM_8`: ring has no AES-CCM, and WebRTC does not
    use PSK. `ECDHE_PSK_CHACHA20_POLY1305_SHA256` stays.
  - Keys are PKCS#8 DER only (P-256 or P-384). ring reads no SEC1 or PEM keys.
- `src/crypto/rust_crypto/` and `src/crypto/ccm_cipher.rs` are gone, and so
  are the `aes_gcm::aead::Buffer` impls in `src/buffer.rs`.
- The provider check data in `src/crypto/validation/` is the same, but for
  the 5 bytes of the AES masks (above); its tests run on the ring provider.
- The dependencies are in the root `Cargo.toml` of fileOS, like every other
  dependency there, with `default-features = false`.

### The certificate key without x509-cert

- New `src/crypto/cert_der.rs`: a small DER reader that walks an X.509
  certificate to its subject public key. It gives the curve
  (`cert_named_group`, the same name and result as upstream's x509-cert
  version) and the EC point (`ec_public_key`, for the ring provider).

### The DTLS 1.3 scheme-curve check is always on

- Upstream checks that the curve of a CertificateVerify scheme is the curve
  of the certificate key (RFC 8446 section 4.4.3) only with
  `_crypto-common`. With no features, a P-384 certificate that signs as
  `ecdsa_secp256r1_sha256` got through (upstream issue #208; PR #209 is not
  merged). The `#[cfg(feature = "_crypto-common")]` on `verify_scheme_curve`
  and its two calls (`src/dtls13/client.rs`, `src/dtls13/server.rs`) are
  gone, and the check uses `cert_der`. Test: `tests/curve.rs`.

### A packet before the first `handle_timeout` is an error, not a panic

- `send_client_hello` in `src/dtls12/client.rs` and `src/dtls13/client.rs`
  did `client.random.unwrap()`. A client that got a packet before its first
  `handle_timeout` panicked there. It now returns
  `Error::InvalidState(InvalidStateError::NoClientRandom)`. Test:
  `tests/early_packet.rs`.

### Certificates are made with ring

- `src/certificate.rs` makes the self-signed certificate with ring and a
  small DER writer, in place of rcgen and aws-lc-rs, so the `certificate`
  module is always there. The key is a random ECDSA P-256 key (PKCS#8), and
  the serial is 16 random bytes, as before.
- Changed in the certificate: it is valid from 2026-01-01 to 2100-01-01, in
  place of one year from now (WebRTC trusts a certificate by its fingerprint
  and does not look at the dates; with this, a kept certificate does not run
  out). The names are `O=DTLS, CN=DTLS Peer` as before.

### Tests

- Every `#[cfg(feature = ...)]` in the tests is gone: the tests that needed
  `rcgen` or `aws-lc-rs` now run on ring.
- Gone, because OpenSSL and wolfSSL are not allowed in fileOS (`openssl-sys`
  is banned, and the wolfssl crate builds C code with autotools and bindgen): `tests/ossl/`,
  `tests/wolfssl/`, `tests/dtls12/ossl.rs` (5 tests),
  `tests/dtls13/wolfssl.rs` (28 tests),
  `dtls12_fragmentation_increases_packet_count` (it counted packets against
  an OpenSSL server), `dtls12_psk_dimpl_client_vs_ossl_server`,
  `dtls12_psk_ossl_client_vs_dimpl_server` and
  `dtls13_wolfssl_cookie_only_retry_preserves_key_share`. Real peers are
  checked by the fileOS browser tests (Chromium, Firefox and WebKit).
- Changed to work with no OpenSSL:
  - `dtls12_all_cipher_suites` runs every certificate suite of the provider
    between two dimpl ends (it ran each against OpenSSL in both roles).
  - `dtls12_handshake_p384_certificate` uses a fixed P-384 certificate and
    key in `tests/data/` (made once with the `openssl` command), not OpenSSL
    at test time. `tests/curve.rs` uses them too.
  - The tests in `tests/dtls12/reorder.rs` and `tests/dtls13_cookie.rs` that
    took certificates from OpenSSL take them from `generate_self_signed_certificate`.
  - `dtls13_handshake_chacha20_poly1305_rust_crypto` and
    `dtls13_handshake_x25519_rust_crypto` run on the ring provider, as
    `..._ring`.
  - The unit tests of `cert_named_group` in `src/crypto/provider.rs` take
    their certificates from the fork's generator and the validation data,
    not rcgen.
- `PSK_AES128_CCM_8` (no AES-CCM in ring):
  - Ignored, with the reason in the code: `psk_client_with_empty_kx_groups_builds`,
    `psk_with_cert_dtls12_and_empty_kx_groups_rejected` and
    `ecdhe_psk_falls_back_to_plain_psk_without_common_group`. They need a
    plain PSK suite, and CCM_8 is the only one.
  - `PSK_SUITES` in `tests/dtls12/psk.rs` has only the ECDHE_PSK suite.
  - `derive_keys_without_server_random_is_invalid_state` and
    `test_auto_psk_only_dtls12_uses_dtls12_path` use the ECDHE_PSK suite.
- New: `tests/curve.rs`, `tests/early_packet.rs`, the tests in
  `src/crypto/cert_der.rs`, and `the_ring_certificate_is_good_x509` in
  `src/certificate.rs` (x509-parser reads the certificate, and ring checks
  its signature).
- Counts: upstream has 391 unit tests and 348 integration tests; the fork has
  388 and 318, and the 3 new ones in `tests/cookie_returned.rs`.

### The ring provider is checked once in a process

- `ConfigBuilder::build` checks the crypto provider every time
  (`CryptoProvider::validate`, which does key exchanges with every group).
  That took about 2 ms of the 2.4 ms that a new str0m `Rtc` took (release
  build, a Mac with Apple silicon). When the provider is the built-in ring
  provider (none given, none installed as the default), the fork checks it
  once in the process and keeps the result (`src/config.rs`). A provider
  that is given or installed is checked every time, as upstream.
- Why: a WebRTC-direct session of fileos-rtc is made from one STUN packet,
  which can come from a lie of an address. With the check every time, a
  new session cost 3.5 ms, so a few hundred such packets a second kept one
  core busy. Now it costs 30 µs (measured: 2000 sessions in a row on one
  `Conns`).

### What a server knows of the client before the handshake

- New `Dtls::client_hello_read` and `Dtls::cookie_returned` (in
  `src/lib.rs`, with a field of each in the DTLS 1.2 and DTLS 1.3 servers).
  The first is true when the server read a ClientHello; the second when the
  client sent back the server's cookie (HelloVerifyRequest in DTLS 1.2, the
  HelloRetryRequest with a cookie in DTLS 1.3). Both are false for a client.
- New `ConfigBuilder::resend_cookie_by_timer` (and `Config::...`), true by
  default as upstream. When false, the server sends its cookie once for
  each ClientHello that comes, and never again by its flight timer
  (`Engine::flight_stop_timer` in `src/dtls12/engine.rs`; the DTLS 1.3
  server stops its flight timer after the HelloRetryRequest). A ClientHello
  that comes again still gets the cookie again, from the saved flight, as
  before. The client sends its ClientHello again when the cookie is lost
  (RFC 6347, section 4.2.1), so the handshake still works.
- Why: a WebRTC-direct session of fileos-rtc is ICE-lite, which sends no
  checks of its own, so nothing has checked the address of the browser
  before DTLS. Its STUN check and its ClientHello may come from a false
  address. With the cookie, the session shows that it gets the packets sent
  to its address (`cookie_returned`), so fileos-rtc keeps it when a flood
  of such sessions comes. And the large first flight of the server (its
  certificate) goes only to a client whose cookie came back. Measured in
  `fileos-rtc` (`a_spoofed_session_gets_no_more_bytes_than_it_sent`): for a
  STUN check and a ClientHello of 230 bytes from a false address, the node
  sent 2616 bytes there with no cookie, 304 with the cookie sent again by
  the timer, and 124 now.
- Test: `tests/cookie_returned.rs`, for DTLS 1.2, DTLS 1.3 and auto.

### Other

- `Cargo.toml` is ours: no features, workspace dependencies,
  `publish = false`, and an allowed cargo lint for not taking the lints of
  fileOS.
  `Cargo.lock`, `deny.toml`, `cargo_deny.sh`, `fuzz/`, `.github/`,
  `.vscode/`, `.cargo/`, `.taplo.toml` and the agent notes (`CLAUDE.md`,
  `AGENTS.md`) are not copied.
- `README.md` and `CHANGELOG.md` are upstream's as they are; they still talk
  about the aws-lc-rs and rust-crypto features. This file is right where they
  are different.
- The code docs that showed `aws_lc_rs::default_provider()` show
  `ring::default_provider()`, and their `#[cfg(feature = ...)]` lines are
  gone.
- `src/dtls12/message/config.rs` (empty upstream) got a newline from
  rustfmt.

## Not changed yet

- DTLS 1.3 issues #212 (a lost last datagram of a split flight) and #213 (an
  ACK busy loop) are open upstream. fileOS uses DTLS 1.2 by default until we
  fix them here.
