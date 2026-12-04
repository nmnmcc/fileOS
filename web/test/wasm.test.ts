// SPDX-License-Identifier: AGPL-3.0-only

// The fileos-web module, as `web` builds it into target/web/, called from
// TypeScript. Run `web` first; `check` does.

import { beforeAll, describe, expect, test } from "vitest";

import vectors from "../../crates/fileos-wire/vectors.json";
import { type CborValue, encode } from "../src/cbor";
import { FileosWeb, OP, OpError } from "../src/wasm";
import {
  decodeControl,
  decodeFrame,
  encodeFrame,
  KIND,
  Line,
} from "../src/wire";

// Only what these tests use of Node.js, so the project needs no @types/node.
declare const process: {
  env: Record<string, string | undefined>;
  getBuiltinModule(name: "node:fs"): {
    readFileSync(path: URL): Uint8Array<ArrayBuffer>;
  };
};

/** Where `web` put the module: in CARGO_TARGET_DIR, which is relative to the repository. */
function wasmPath(): URL {
  const target = (process.env["CARGO_TARGET_DIR"] || "target").replace(
    /\/*$/,
    "/",
  );
  return new URL(
    `${target}web/fileos_web.wasm`,
    new URL("../../", import.meta.url),
  );
}

function unhex(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(text.match(/../g) ?? [], (b) => parseInt(b, 16));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The answer of the TypeScript twin or of the module, as one value. */
function answer(run: () => unknown): { ok: unknown } | { err: string } {
  try {
    return { ok: run() };
  } catch (error) {
    return { err: (error as Error).message };
  }
}

let web: FileosWeb;

beforeAll(async () => {
  const bytes = process.getBuiltinModule("node:fs").readFileSync(wasmPath());
  web = await FileosWeb.load(bytes);
});

const encoder = new TextEncoder();

/** The signed text of a fingerprint proof, as fileos-id makes it. */
function proofMessage(
  node: Uint8Array,
  sha256: Uint8Array,
  ufrag: string | null,
  expires: number,
): Uint8Array<ArrayBuffer> {
  return encoder.encode(
    `fileos webrtc v1\n${hex(node)}\n${hex(sha256)}\n${ufrag ?? ""}\n${expires}`,
  );
}

function sdpLine(sha256: Uint8Array): string {
  return `sha-256 ${Array.from(sha256, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":")}`;
}

function sdp(sha256: Uint8Array, ufrag: string): string {
  return [
    "v=0",
    "o=- 1 2 IN IP4 127.0.0.1",
    "s=-",
    "t=0 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    `a=ice-ufrag:${ufrag}`,
    "a=ice-pwd:abcdefghijklmnopqrstuvwx",
    `a=fingerprint:${sdpLine(sha256)}`,
    "a=setup:passive",
    "",
  ].join("\r\n");
}

describe("the fileos-web module", () => {
  test("wasm_checks_a_good_fingerprint_proof_and_refuses_a_bad_one", async () => {
    // A node key in WebCrypto, which signs as fileos-id does.
    const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const node = new Uint8Array(
      await crypto.subtle.exportKey("raw", keys.publicKey),
    );
    const other = new Uint8Array(32).fill(9);
    const sha256 = crypto.getRandomValues(new Uint8Array(32));
    const now = 1_800_000_000_000;
    const expires = now + 60_000;
    const ufrag = "abcd";
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        "Ed25519",
        keys.privateKey,
        proofMessage(node, sha256, ufrag, expires),
      ),
    );
    // The serde forms of FingerprintProof and SignalPayload::Answer.
    const proof = { node, sha256, ufrag, expires, sig };
    const answerOf = (proof: CborValue, text: string) =>
      encode({ Answer: { sdp: text, proof } });
    const good = answerOf(proof, sdp(sha256, ufrag));

    const checked = web.checkPayload(good, now);
    expect(checked).toEqual({ node, kind: "Answer", sdp: sdp(sha256, ufrag) });
    expect(web.checkPayload(good, now, node).node).toEqual(node);
    expect(
      web.checkProof(encode(proof), node, now, sdp(sha256, ufrag)),
    ).toEqual({
      node,
      sha256,
      ufrag,
      expires,
    });

    const badSig = sig.slice();
    badSig[0]! ^= 1;
    const refusals: [string, () => unknown][] = [
      [
        "a bad signature",
        () =>
          web.checkPayload(
            answerOf({ ...proof, sig: badSig }, sdp(sha256, ufrag)),
            now,
          ),
      ],
      [
        "another fingerprint",
        () =>
          web.checkPayload(
            answerOf({ ...proof, sha256: other }, sdp(sha256, ufrag)),
            now,
          ),
      ],
      [
        "an SDP with another fingerprint",
        () => web.checkPayload(answerOf(proof, sdp(other, ufrag)), now),
      ],
      [
        "an SDP with another user name",
        () => web.checkPayload(answerOf(proof, sdp(sha256, "wxyz")), now),
      ],
      ["a proof that ended", () => web.checkPayload(good, expires)],
      ["another node asked for", () => web.checkPayload(good, now, other)],
      [
        "a proof by itself for another node",
        () => web.checkProof(encode(proof), other, now),
      ],
      [
        "an answer with a proof for every session",
        () =>
          web.checkPayload(
            answerOf({ ...proof, ufrag: null }, sdp(sha256, ufrag)),
            now,
          ),
      ],
      [
        "bytes that are no payload",
        () => web.checkPayload(Uint8Array.of(1, 2, 3), now),
      ],
    ];
    for (const [name, run] of refusals) {
      expect(run, name).toThrow(OpError);
    }
    // An offer of a browser proves nothing, and is not an error.
    const offer = encode({ Offer: { sdp: sdp(sha256, ufrag), proof: null } });
    expect(web.checkPayload(offer, now).node).toBeNull();
  });

  test("ts_and_wasm_agree_on_every_vector_and_on_random_bytes", () => {
    const samples: Uint8Array[] = [];
    for (const vector of vectors.frames) {
      const bytes = unhex(vector.hex);
      samples.push(bytes);
      const frame = decodeFrame(bytes);
      expect(web.decodeFrame(bytes), vector.name).toEqual(frame);
      expect(hex(web.encodeFrame(frame)), vector.name).toBe(vector.hex);
      expect(hex(encodeFrame(web.decodeFrame(bytes)))).toBe(vector.hex);
    }
    for (const vector of vectors.control) {
      const bytes = unhex(vector.hex);
      samples.push(bytes);
      const message = decodeControl(bytes);
      expect(web.decodeControl(bytes), vector.name).toEqual(message);
      expect(hex(web.encodeControl(message)), vector.name).toBe(vector.hex);
    }
    // The bad vectors give the same refusal, with the same text.
    for (const vector of vectors.bad) {
      const bytes = unhex(vector.hex);
      if (vector.channel === "piece") continue;
      const [ts, op] =
        vector.channel === "control"
          ? [() => decodeControl(bytes), OP.CONTROL_DECODE]
          : [() => decodeFrame(bytes), OP.WIRE_DECODE];
      const mine = answer(ts);
      expect("err" in mine, vector.name).toBe(true);
      expect(
        answer(() => web.call(op, bytes)),
        vector.name,
      ).toEqual(mine);
    }
    // Changed and random bytes, from a fixed seed.
    let state = 0x9e3779b9;
    const next = () => {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      return (state >>>= 0);
    };
    for (let round = 0; round < 4000; round++) {
      let bytes: Uint8Array;
      if (round % 2 === 0) {
        bytes = samples[next() % samples.length]!.slice();
        if (bytes.length > 0) bytes[next() % bytes.length] = next() & 0xff;
        if (next() % 4 === 0)
          bytes = bytes.subarray(0, next() % (bytes.length + 1));
      } else {
        bytes = Uint8Array.from({ length: next() % 120 }, () => next() & 0xff);
      }
      expect(
        answer(() => web.call(OP.WIRE_DECODE, bytes)),
        hex(bytes),
      ).toEqual(answer(() => decodeFrame(bytes)));
      expect(
        answer(() => web.call(OP.CONTROL_DECODE, bytes)),
        hex(bytes),
      ).toEqual(answer(() => decodeControl(bytes)));
    }
  });

  test("hello bytes are the same in TypeScript and Rust", () => {
    const { hello } = vectors;
    const line = new Line(unhex(hello.local), unhex(hello.remote));
    const challenge = unhex(hello.challenge);
    for (const kind of Object.values(KIND)) {
      const both = web.helloBytes(kind, line.local, line.remote, challenge);
      expect(both.to_sign).toEqual(line.toSign(kind, challenge));
      expect(both.to_check).toEqual(line.toCheck(kind, challenge));
    }
  });

  test("a bad op and bad input are errors, and the module goes on", () => {
    expect(() => web.call(0, null)).toThrow("no op has the number 0");
    expect(() => web.call(8, null)).toThrow("no op has the number 8");
    expect(() => web.call(OP.WIRE_ENCODE, { Nothing: 1 })).toThrow(OpError);
    expect(() =>
      web.openRecord(Uint8Array.of(0xa0), "did:fileos:x", 1, 1),
    ).toThrow(OpError);
    expect(web.decodeFrame(Uint8Array.of(4))).toBe("End");
  });
});
