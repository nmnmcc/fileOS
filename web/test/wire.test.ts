// SPDX-License-Identifier: AGPL-3.0-only

// The TypeScript twin of fileos-wire against crates/fileos-wire/vectors.json.

import { describe, expect, test } from "vitest";

import vectors from "../../crates/fileos-wire/vectors.json";
import { decode, encode } from "../src/cbor";
import {
  CONTENT,
  CONTROL,
  type Control,
  decodeControl,
  decodeFrame,
  encodeControl,
  encodeFrame,
  EXCHANGE,
  type Frame,
  Join,
  KIND,
  LAST_CHANNEL,
  Line,
  MAX_CHUNK,
  MAX_FRAME,
  MAX_MESSAGE,
  roleOf,
  SIGNAL,
  Split,
  TREE,
  Window,
  WireError,
} from "../src/wire";

function unhex(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(text.match(/../g) ?? [], (b) => parseInt(b, 16));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** The form of vectors.json, with hex as bytes: the form of the twin. */
function frameOf(json: Json): Frame {
  if (json === "End") return "End";
  const j = json as { [key: string]: { [key: string]: Json } };
  const headers = (list: Json) =>
    (list as [string, string][]).map(([n, v]) => [n, unhex(v)]);
  if (j["Head"])
    return {
      Head: { ...j["Head"], headers: headers(j["Head"]["headers"]!) },
    } as Frame;
  if (j["Status"])
    return {
      Status: { ...j["Status"], headers: headers(j["Status"]["headers"]!) },
    } as Frame;
  if ("Body" in j) return { Body: unhex(j["Body"] as unknown as string) };
  return json as Frame;
}

function controlOf(json: Json): Control {
  if (json === "Welcome") return "Welcome";
  const j = json as { [key: string]: Json };
  if ("Challenge" in j) return { Challenge: unhex(j["Challenge"] as string) };
  if ("Hello" in j) {
    const proof = j["Hello"] as {
      [key: string]: { [key: string]: string };
    } | null;
    if (proof === null) return { Hello: null };
    const [kind, fields] = Object.entries(proof)[0]!;
    if (kind === "Session") {
      return {
        Hello: { Session: { ...fields, sig: unhex(fields["sig"]!) } },
      } as Control;
    }
    return {
      Hello: {
        [kind]: { key: unhex(fields["key"]!), sig: unhex(fields["sig"]!) },
      },
    } as Control;
  }
  return json as Control;
}

function refused(run: () => unknown): WireError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(WireError);
    return error as WireError;
  }
  throw new Error("it was taken");
}

describe("the TypeScript twin of fileos-wire", () => {
  test("ts_frames_match_vectors_json", () => {
    expect({ CONTROL, TREE, CONTENT, SIGNAL, EXCHANGE, LAST_CHANNEL }).toEqual(
      vectors.channels,
    );
    expect({ MAX_FRAME, MAX_CHUNK, MAX_MESSAGE }).toEqual(vectors.limits);
    expect(vectors.frames.length).toBeGreaterThan(0);
    for (const vector of vectors.frames) {
      const frame = frameOf(vector.frame as Json);
      expect(hex(encodeFrame(frame)), vector.name).toBe(vector.hex);
      expect(decodeFrame(unhex(vector.hex)), vector.name).toEqual(frame);
    }
    for (const vector of vectors.pieces) {
      const message = unhex(vector.message);
      const pieces = [...new Split(message)];
      expect(pieces.map(hex), vector.name).toEqual(vector.pieces);
      const join = new Join();
      const out = pieces.map((piece) => join.push(piece));
      expect(out.slice(0, -1).every((m) => m === null)).toBe(true);
      expect(hex(out.at(-1)!)).toBe(vector.message);
      expect(join.held).toBe(0);
    }
    const bad = vectors.bad.filter((v) => v.channel !== "control");
    expect(bad.length).toBeGreaterThan(0);
    for (const vector of bad) {
      const bytes = unhex(vector.hex);
      if (vector.channel === "exchange") refused(() => decodeFrame(bytes));
      else if (vector.channel === "piece")
        refused(() => new Join().push(bytes));
      else throw new Error(`no channel ${vector.channel}`);
    }
  });

  test("ts_control_messages_match_vectors_json", async () => {
    for (const vector of vectors.control) {
      const message = controlOf(vector.message as Json);
      expect(hex(encodeControl(message)), vector.name).toBe(vector.hex);
      expect(decodeControl(unhex(vector.hex)), vector.name).toEqual(message);
    }
    for (const vector of vectors.bad.filter((v) => v.channel === "control")) {
      refused(() => decodeControl(unhex(vector.hex)));
    }

    // The hello bytes, and the signatures in the hello vectors, which
    // WebCrypto checks with the public key: the page signs the same way.
    const { hello } = vectors;
    const line = new Line(unhex(hello.local), unhex(hello.remote));
    const challenge = unhex(hello.challenge);
    for (const [name, kind] of Object.entries(KIND)) {
      const want = hello.to_sign[name as keyof typeof hello.to_sign];
      expect(hex(line.toSign(kind, challenge)), name).toBe(want);
      // The other end checks the same bytes.
      const other = new Line(line.remote, line.local);
      expect(hex(other.toCheck(kind, challenge)), name).toBe(want);
    }
    const key = await crypto.subtle.importKey(
      "raw",
      unhex(hello.public),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    for (const vector of vectors.control) {
      const message = controlOf(vector.message as Json);
      if (
        typeof message !== "object" ||
        !("Hello" in message) ||
        message.Hello === null
      )
        continue;
      if ("Session" in message.Hello) continue;
      const [kind, proof] =
        "Node" in message.Hello
          ? [KIND.Node, message.Hello.Node]
          : [KIND.Device, message.Hello.Device];
      expect(hex(proof.key)).toBe(hello.public);
      const signed = line.toSign(kind, challenge);
      expect(
        await crypto.subtle.verify(
          "Ed25519",
          key,
          new Uint8Array(proof.sig),
          new Uint8Array(signed),
        ),
        vector.name,
      ).toBe(true);
    }
  });

  test("frames that break a rule are refused when they are written", () => {
    const body = refused(() =>
      encodeFrame({ Body: new Uint8Array(MAX_CHUNK + 1) }),
    );
    expect(body.message).toBe(
      "a body frame has 16385 bytes, but at most 16384 may be sent",
    );
    expect(encodeFrame({ Body: new Uint8Array(MAX_CHUNK) }).length).toBe(
      MAX_CHUNK + 1,
    );
    const head = (headers: [string, Uint8Array][], target = "/") =>
      encodeFrame({ Head: { method: "GET", target, service: null, headers } });
    expect(
      refused(() => head([["X", new TextEncoder().encode("1\r\nEvil: 2")]]))
        .message,
    ).toBe("a header value is not good");
    expect(refused(() => head([], "/a b")).message).toBe(
      "the target is not good",
    );
    expect(refused(() => head([["Bad Name", new Uint8Array()]])).message).toBe(
      "a header name is not good",
    );
    const cookie = new Uint8Array(40_000).fill(0x61);
    expect(
      refused(() =>
        head([
          ["Cookie", cookie],
          ["Cookie", cookie],
        ]),
      ).message,
    ).toMatch(/^a frame has \d+ bytes, but at most 65536 may be sent$/);
    expect(
      refused(() =>
        encodeFrame({ Status: { code: 99, reason: "Low", headers: [] } }),
      ).message,
    ).toBe("the status code is not good");
    // A lone surrogate has no UTF-8 form, so it cannot go on the line.
    refused(() =>
      encodeFrame({ Status: { code: 200, reason: "\ud800", headers: [] } }),
    );
    expect(refused(() => decodeControl(Uint8Array.of(3, 0))).kind).toBe(
      "Extra",
    );
    expect(refused(() => decodeControl(Uint8Array.of(0x7f))).message).toBe(
      "no kind of message has the number 127",
    );
  });

  test("text with a byte order mark keeps it, as in Rust", () => {
    const frame: Frame = { Status: { code: 200, reason: "﻿OK", headers: [] } };
    expect(decodeFrame(encodeFrame(frame))).toEqual(frame);
  });

  test("the window stops at zero credit and goes on after credit", () => {
    const window = new Window(10);
    expect(window.canSend(10)).toBe(true);
    window.sent(6);
    expect(window.canSend(5)).toBe(false);
    window.sent(4);
    expect(window.left).toBe(0);
    expect(refused(() => window.sent(1)).kind).toBe("NoCredit");
    expect(window.left).toBe(0);
    window.credit(3);
    expect(window.canSend(3)).toBe(true);
    expect(new Window().left).toBe(1024 * 1024);
  });

  test("a join refuses too much and holds nothing after an error", () => {
    const join = new Join(10);
    expect(join.push(Uint8Array.of(1, 1, 2, 3, 4, 5, 6))).toBeNull();
    expect(
      refused(() => join.push(Uint8Array.of(0, 7, 8, 9, 10, 11))).kind,
    ).toBe("TooLarge");
    expect(join.held).toBe(0);
    expect(join.push(Uint8Array.of(0, 1))).toEqual(Uint8Array.of(1));
    expect(refused(() => new Join().push(new Uint8Array())).kind).toBe("Cut");
    expect(() => new Split(new Uint8Array(MAX_MESSAGE + 1))).toThrow(WireError);
  });

  test("exchange ids are by DTLS role", () => {
    expect([4, 5, 1023, 1024, LAST_CHANNEL].map(roleOf)).toEqual([
      "client",
      "server",
      "server",
      "client",
      "client",
    ]);
    expect([CONTROL, TREE, CONTENT, SIGNAL, 65535].map(roleOf)).toEqual([
      null,
      null,
      null,
      null,
      null,
    ]);
  });
});

describe("the CBOR codec", () => {
  test("values round trip in their shortest form", () => {
    const samples: [Parameters<typeof encode>[0], string][] = [
      [0, "00"],
      [23, "17"],
      [24, "1818"],
      [256, "190100"],
      [65_536, "1a00010000"],
      [2n ** 64n - 1n, "1bffffffffffffffff"],
      [-1, "20"],
      [-100, "3863"],
      [Uint8Array.of(1, 2), "420102"],
      ["é", "62c3a9"],
      [[null, true], "82f6f5"],
      [{ ok: false }, "a1626f6bf4"],
    ];
    for (const [value, want] of samples) {
      expect(hex(encode(value))).toBe(want);
      expect(decode(unhex(want))).toEqual(value);
    }
    expect(decode(unhex("1b0020000000000000"))).toBe(2n ** 53n);
  });

  test("other forms are refused", () => {
    for (const bad of [
      "",
      "1801",
      "1900ff",
      "5fff",
      "c100",
      "f90000",
      "f7",
      "a10102",
      "a2616101616102",
      "62fffe",
      "0000",
      "9bffffffffffffffff",
      "5affffffff",
    ]) {
      expect(() => decode(unhex(bad)), bad).toThrow();
    }
    expect(() => encode(1.5)).toThrow();
    expect(() => encode(2n ** 64n)).toThrow();
    const proto = decode(unhex("a1695f5f70726f746f5f5ff5")) as Record<
      string,
      unknown
    >;
    expect(Object.getPrototypeOf(proto)).toBe(Object.prototype);
    expect(Object.keys(proto)).toEqual(["__proto__"]);
  });
});
