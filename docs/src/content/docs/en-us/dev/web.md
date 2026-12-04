---
title: "fileos.app: how it is built"
description: The tools of fileos.app, the WebAssembly module fileos-web with its plain extern "C" interface and CBOR, the TypeScript twin of fileos-wire, and builds that give the same hashes every time.
---

:::note[Status: the start]
This page says what is built today: the tools, the crate `fileos-web` with
its first ops, and the TypeScript twin of `fileos-wire`. There is no page
for people yet. What fileos.app is for is in
[Self-hosting](../selfhost/#what-fileosapp-is).
:::

## The parts

fileos.app is a static web page. It has two parts:

| Part       | Where                | What it is                                                                                                                                         |
| ---------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| The page   | `web/`               | TypeScript, bundled with esbuild. It holds the WebRTC line, the pages and (later) the Service Worker                                               |
| The module | `crates/fileos-web/` | Rust, built for `wasm32-unknown-unknown`. The work that must be the same as on a node: the bytes on the line, and the checks of proofs and records |

The module uses the portable crates `fileos-core`, `fileos-wire` and
`fileos-id`, and nothing else. It has no wasm-bindgen, js-sys or web-sys,
and no procedural macro of its own. Two come in through `fileos-core` and
`fileos-id`, as in every native build: `serde_derive`, and `rustversion` for
the build script of `constant_time_eq`. They run on the machine that builds,
and are not in the module. It is not in
`default-members`, so it is not in the budget of the native build.

## Commands

| Command       | What it does                                                                                        |
| ------------- | --------------------------------------------------------------------------------------------------- |
| `web`         | Builds the module and the bundle into `target/web/`, and prints the sha256 of every file            |
| `web --twice` | Also builds two more times, each in a new, empty target folder, and fails if a hash is not the same |
| `check`       | Runs `npm ci` in `web/`, `web --twice`, `tsc --noEmit` and vitest, with the other checks            |

The tools are TypeScript, esbuild and vitest, at exact versions in
`web/package.json`. `npm ci` gets them, and what they need, from
`web/package-lock.json`. Node.js comes from devenv. The tests of
`web/test/wasm.test.ts` load the module from `target/web/`, so run `web`
before vitest.

## The interface of the module

The module has no imports. It exports its `memory` and three functions:

| Function                                             | What it does                                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `fos_alloc(len: u32) -> *mut u8`                     | Room for `len` bytes, set to 0. 0 (null) when there is no room                       |
| `fos_free(ptr: *mut u8, len: u32)`                   | Gives back room from `fos_alloc`, or an answer of `fos_call`, with its length        |
| `fos_call(op: u32, ptr: *const u8, len: u32) -> u64` | Runs an op with the CBOR input at `ptr`. Gives `ptr << 32 \| len` of the CBOR answer |

The page puts the input in room from `fos_alloc`, calls `fos_call`, reads
the answer, and frees both. JavaScript sees the `u64` as a signed `BigInt`.
The memory may grow in a call, so the page takes a new view of
`memory.buffer` after it. `web/src/wasm.ts` does all of this.

The answer is a map with one key: `{ "ok": value }`, or `{ "err": text }`.
Bad input gives `err`, never a panic. The module has no clock and no
randomness: a time comes in the input, as `now` in milliseconds since 1970.

The CBOR is a small part of RFC 8949, the same in Rust
(`fileos_web::cbor`) and in TypeScript (`web/src/cbor.ts`): whole numbers,
byte strings, text, arrays, maps with text keys, `true`, `false` and
`null`. Every length is given, every number is in its shortest form, and a
map has no key two times. Tags, floats and other simple values are refused.
So every value has one form only.

### The ops

The numbers only grow: an op is never taken away or given a new meaning.
Fields not in the table are refused, so a field with a wrong name is not
lost. A field with the value `null` is the same as no field.

| Op  | Name             | Input                                                                                | `ok`                                                                                                |
| --- | ---------------- | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| 1   | `WIRE_ENCODE`    | a frame                                                                              | its bytes                                                                                           |
| 2   | `WIRE_DECODE`    | the bytes of a frame                                                                 | the frame                                                                                           |
| 3   | `CONTROL_ENCODE` | a message of channel 0                                                               | its bytes                                                                                           |
| 4   | `CONTROL_DECODE` | the bytes of a message of channel 0                                                  | the message                                                                                         |
| 5   | `HELLO_BYTES`    | `kind` (1 node, 2 device, 3 session), `local`, `remote`, `challenge` (32 bytes each) | `to_sign`, `to_check`                                                                               |
| 6   | `PROOF_CHECK`    | `payload` (a signal payload) or `proof` (a fingerprint proof), `now`, `node`, `sdp`  | with `payload`: `node` (or null), `kind`, `sdp`; with `proof`: `node`, `sha256`, `ufrag`, `expires` |
| 7   | `RECORD_OPEN`    | `record` (its bytes), `did`, `period`, `now`                                         | `did`, `node`, `seq`, `expires`, `addrs`, `cert`, `address`, `ops`                                  |

- **Frames and messages** (ops 1 to 4) have the forms of
  `crates/fileos-wire/vectors.json`, with byte strings in place of hex: for
  example `{ "Head": { "method", "target", "service", "headers" } }`,
  `"End"`, `{ "Hello": null }` and `"Welcome"`. The rules of `fileos-wire`
  hold both ways, and the error texts are those of `WireError`.
- **The hello** (op 5): `Line::to_sign` and `Line::to_check` of
  `fileos-wire`. The page signs `to_sign` with its own WebCrypto device key,
  a key the node already knows, and sends the hello on channel 0. The proof
  is bound to the DTLS fingerprints of this line.
- **Proofs** (op 6): with `payload`, the bytes of a `SignalPayload`, it runs
  `SignalPayload::check(now)`. An answer must have a proof bound to its ICE
  user name, and the SDP must have that fingerprint. With `node`, the node
  proved must be that one. With `proof`, the bytes of a `FingerprintProof`,
  it runs `FingerprintProof::check(node, now)`, and `check_sdp` when `sdp`
  is given. The page runs this before it gives the SDP of the other end to
  `setRemoteDescription`.
- **Records** (op 7): `Record::open` of `fileos_id::rendezvous`. `cert`,
  `address` and `ops` are the bytes of what the record holds. The
  certificate is not checked with the DID log yet: that is the work of the
  look, which comes later.

## The TypeScript twin of fileos-wire

`web/src/wire.ts` is `fileos-wire` in TypeScript: the channel ids, frames
and control messages with the same bytes and the same error texts, the
hello bytes (`Line`), credit (`Window`), and messages in pieces (`Split`,
`Join`). The page uses it on the line, so it does not have to call the
module for every frame.

The tests keep the two the same:

- `web/test/wire.test.ts` checks every vector in `vectors.json`, the bad
  ones too, and checks the hello signatures in it with WebCrypto.
- `web/test/wasm.test.ts` gives the same bytes (every vector, and 4000
  changed and random ones from a fixed seed) to the twin and to the module,
  and wants the same frame, or the same refusal with the same text.

## Builds that give the same bytes

A person who opens fileos.app has to trust the code the project gives. So a
build must give the same bytes every time, and the hashes can be made
public and checked (see [Self-hosting](../selfhost/#not-decided-yet)).

- The `web` profile in the root `Cargo.toml`: release, with `lto`,
  `codegen-units = 1`, `panic = "abort"` and `opt-level = "z"`.
- `web` takes the paths of the machine out with `--remap-path-prefix`: the
  cargo home becomes `/cargo`, the source of the standard library
  `/rustc/<commit>`, the repository `/fileos` and the target folder
  `/target`. It puts every part of the build in the target folder, also
  when the cargo config has a `build-dir` somewhere else.
- esbuild has no time or path in its output. The bundle is ES2022 modules,
  made small, with no source maps.
- `web --twice` builds two more times in new, empty folders with other
  paths, and compares the sha256 of the module and the bundle. `check`
  runs it.

The hashes depend on the Rust toolchain (`rust-toolchain.toml`),
`Cargo.lock` and `web/package-lock.json`. That a build on Linux gives the
same hashes as one on macOS is not checked yet.

Sizes measured with Rust 1.100.0 (the module, in bytes):

| `opt-level`          | Raw     | gzip -9 |
| -------------------- | ------- | ------- |
| `"z"` (the one used) | 284,062 | 104,949 |
| `"s"`                | 290,915 | 105,596 |
| `2`                  | 313,354 | 117,777 |
| `3`                  | 318,849 | 118,961 |

## What comes later

- **Connecting:** the top page finds the authority (the op `LOOK_STEP`
  for the look through the rendezvous), reaches the rendezvous by
  WebRTC-direct, sends an offer, checks the proof of the answer with
  `PROOF_CHECK`, opens the fixed channels, and says who it is with a hello
  signed by its device key.
- **The Service Worker router:** each service origin has its own Service
  Worker that sends requests over the line, as frames of an exchange.
  Nothing in the pages of a service is changed.
- **Service origins:** `<app>--<family>.<app domain>`, on a domain that is
  not fileos.app. The top page of a service origin is a small fileOS page
  that holds its own WebRTC line; the page of the service is in a frame of
  the same origin, and the Service Worker uses the line through a
  `MessagePort`. See
  [One origin for every app](../selfhost/#one-origin-for-every-app).
- **Files:** the client of the data layer (`fileos-tree`) in the module,
  with new ops, and the queue of changes made offline.
