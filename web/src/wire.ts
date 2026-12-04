// SPDX-License-Identifier: AGPL-3.0-only

// What goes on the WebRTC data channels of a line: the TypeScript twin of
// the Rust crate fileos-wire. The rules, the bytes and the error texts are
// the same; `crates/fileos-wire/vectors.json` has the bytes of every kind of
// message, and the tests check this file against it and against the Rust
// code built for WebAssembly.
//
// The forms of frames and messages are the forms of vectors.json, with
// Uint8Array in place of hex: `{ Head: { ... } }`, `"End"` and so on. The
// interface of fileos-web uses the same forms.

/** The channel of the hello and the close. */
export const CONTROL = 0;
/** The channel of the messages of the data layer. */
export const TREE = 1;
/** The channel of content chunks. */
export const CONTENT = 2;
/** The channel of signaling over a line that is open. */
export const SIGNAL = 3;
/** The label of a channel, opened in band, that carries one exchange. */
export const EXCHANGE = "exchange";
/** The highest id a data channel may have (RFC 8831). */
export const LAST_CHANNEL = 65534;

/** The most bytes of one frame, which is one data-channel message. */
export const MAX_FRAME = 64 * 1024;
/** The most bytes of data in one Body frame and in one piece. */
export const MAX_CHUNK = 16 * 1024;
/** The most bytes of one message put together by Join. */
export const MAX_MESSAGE = 64 * 1024 * 1024;
/** The bytes of body an end may send on an exchange before it gets credit. */
export const DEFAULT_WINDOW = 1024 * 1024;

/** The DTLS role of an end, which says which end opened a channel in band. */
export type Role = "client" | "server";

/** The end that opened the channel `id` in band, or null for the fixed channels and 65535. */
export function roleOf(id: number): Role | null {
  if (!Number.isInteger(id) || id <= SIGNAL || id > LAST_CHANNEL) return null;
  return id % 2 === 0 ? "client" : "server";
}

export type WireErrorKind =
  | "Cut"
  | "Extra"
  | "UnknownKind"
  | "TooLarge"
  | "Bad"
  | "NoCredit"
  | "BadProof";

/** Why a message could not be read or written. The texts are those of Rust. */
export class WireError extends Error {
  override name = "WireError";
  constructor(
    readonly kind: WireErrorKind,
    message: string,
  ) {
    super(message);
  }
}

const cut = () => new WireError("Cut", "the message is cut short");
const extra = () =>
  new WireError("Extra", "there are bytes after the end of the message");
const unknownKind = (kind: number) =>
  new WireError("UnknownKind", `no kind of message has the number ${kind}`);
const tooLarge = (what: string, len: number, max: number) =>
  new WireError(
    "TooLarge",
    `${what} has ${len} bytes, but at most ${max} may be sent`,
  );
const bad = (what: string) => new WireError("Bad", `${what} is not good`);
const noCredit = () =>
  new WireError(
    "NoCredit",
    "the other end sent more body than it had credit for",
  );

export type Headers = [string, Uint8Array][];

/** One frame of an exchange. */
export type Frame =
  | {
      Head: {
        method: string;
        target: string;
        /** The fileOS app or outside service, by name; null is the kernel. */
        service: string | null;
        headers: Headers;
      };
    }
  | { Status: { code: number; reason: string; headers: Headers } }
  | { Body: Uint8Array }
  | "End"
  | { Abort: { code: number } }
  | { Credit: number };

/** The codes of an Abort frame. */
export const abort = {
  CANCELLED: 1,
  PROTOCOL: 2,
  UPSTREAM: 3,
  GOING_AWAY: 4,
} as const;

/** The proof in a hello. */
export type Proof =
  | { Node: { key: Uint8Array; sig: Uint8Array } }
  | { Device: { key: Uint8Array; sig: Uint8Array } }
  | { Session: { token: string; jwk: string; sig: Uint8Array } };

/** A message on channel 0. */
export type Control =
  | { Challenge: Uint8Array }
  | { Hello: Proof | null }
  | "Welcome"
  | { Close: { code: number; reason: string } };

/** The codes of a Close message. */
export const close = {
  DONE: 0,
  PROTOCOL: 1,
  BAD_PROOF: 2,
  DENIED: 3,
  TOO_SLOW: 4,
  GOING_AWAY: 5,
  BUSY: 6,
} as const;

/** What a hello says an end is: the number of its kind. */
export const KIND = { Node: 1, Device: 2, Session: 3 } as const;
export type Kind = (typeof KIND)[keyof typeof KIND];

export const MAX_TOKEN = 4096;
export const MAX_JWK = 1024;
export const MAX_SIG = 256;
export const MAX_REASON = 1024;

const HEAD = 1;
const STATUS = 2;
const BODY = 3;
const END = 4;
const ABORT = 5;
const CREDIT = 6;

const CHALLENGE = 1;
const HELLO = 2;
const WELCOME = 3;
const CLOSE = 4;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class Writer {
  parts: Uint8Array[] = [];
  len = 0;

  raw(bytes: Uint8Array): void {
    this.parts.push(bytes);
    this.len += bytes.length;
  }

  u8(value: number): void {
    this.raw(Uint8Array.of(value));
  }

  u16(value: number): void {
    this.raw(Uint8Array.of(value >> 8, value & 0xff));
  }

  u32(value: number): void {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, value);
    this.raw(out);
  }

  /** A length as a u16, then the bytes. */
  bytes(what: string, bytes: Uint8Array): void {
    if (bytes.length > 0xffff) throw tooLarge(what, bytes.length, 0xffff);
    this.u16(bytes.length);
    this.raw(bytes);
  }

  done(): Uint8Array {
    const out = new Uint8Array(this.len);
    let at = 0;
    for (const part of this.parts) {
      out.set(part, at);
      at += part.length;
    }
    return out;
  }
}

class Reader {
  at = 0;
  constructor(readonly data: Uint8Array) {}

  take(len: number): Uint8Array {
    if (this.data.length - this.at < len) throw cut();
    const start = this.at;
    this.at += len;
    return this.data.subarray(start, this.at);
  }

  u8(): number {
    return this.take(1)[0]!;
  }

  u16(): number {
    const b = this.take(2);
    return (b[0]! << 8) | b[1]!;
  }

  u32(): number {
    const b = this.take(4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0);
  }

  bytes(): Uint8Array {
    return this.take(this.u16());
  }

  text(what: string): string {
    const bytes = this.bytes();
    try {
      return decoder.decode(bytes);
    } catch {
      throw bad(what);
    }
  }

  rest(): Uint8Array {
    const rest = this.data.subarray(this.at);
    this.at = this.data.length;
    return rest;
  }

  end(): void {
    if (this.at !== this.data.length) throw extra();
  }
}

/** The UTF-8 bytes of a text. JavaScript text with a lone surrogate has none. */
function utf8(what: string, text: string): Uint8Array {
  if (!text.isWellFormed()) throw bad(what);
  return encoder.encode(text);
}

function frameSize(len: number): void {
  if (len > MAX_FRAME) throw tooLarge("a frame", len, MAX_FRAME);
}

function isU16(n: number): boolean {
  return Number.isInteger(n) && n >= 0 && n <= 0xffff;
}

/** A token of RFC 9110: what methods and header names are made of. */
function isToken(text: string): boolean {
  if (text.length === 0) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const alnum =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a);
    if (!alnum && !"!#$%&'*+-.^_`|~".includes(text[i]!)) return false;
  }
  return true;
}

/** Visible ASCII with no spaces, as a request target is on the line. */
function isVisible(text: string): boolean {
  if (text.length === 0) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

function checkHeaders(headers: Headers): void {
  for (const [name, value] of headers) {
    if (!isToken(name)) throw bad("a header name");
    if (value.some((b) => b === 0x0d || b === 0x0a || b === 0))
      throw bad("a header value");
  }
}

/** The rules for the values in a frame, the same for both ends. */
function checkFrame(frame: Frame): void {
  if (frame === "End") return;
  if ("Head" in frame) {
    const { method, target, service, headers } = frame.Head;
    if (!isToken(method)) throw bad("the method");
    if (!isVisible(target)) throw bad("the target");
    if (service !== null && !isVisible(service)) throw bad("the service");
    checkHeaders(headers);
  } else if ("Status" in frame) {
    const { code, reason, headers } = frame.Status;
    if (!Number.isInteger(code) || code < 100 || code > 999)
      throw bad("the status code");
    for (let i = 0; i < reason.length; i++) {
      const c = reason.charCodeAt(i);
      if ((c < 0x20 && c !== 0x09) || c === 0x7f) throw bad("the reason");
    }
    checkHeaders(headers);
  } else if ("Body" in frame) {
    if (frame.Body.length > MAX_CHUNK)
      throw tooLarge("a body frame", frame.Body.length, MAX_CHUNK);
  }
}

function writeHeaders(w: Writer, headers: Headers): void {
  if (headers.length > 0xffff)
    throw tooLarge("the list of headers", headers.length, 0xffff);
  w.u16(headers.length);
  for (const [name, value] of headers) {
    w.bytes("a header name", utf8("a header name", name));
    w.bytes("a header value", value);
  }
}

function readHeaders(r: Reader): Headers {
  const count = r.u16();
  const headers: Headers = [];
  for (let i = 0; i < count; i++) {
    const name = r.text("a header name");
    headers.push([name, r.bytes().slice()]);
  }
  return headers;
}

/** The bytes of a frame. Throws a WireError when the frame breaks a rule. */
export function encodeFrame(frame: Frame): Uint8Array {
  checkFrame(frame);
  const w = new Writer();
  if (frame === "End") {
    w.u8(END);
  } else if ("Head" in frame) {
    const { method, target, service, headers } = frame.Head;
    w.u8(HEAD);
    w.bytes("the method", utf8("the method", method));
    w.bytes("the target", utf8("the target", target));
    if (service === null) {
      w.u8(0);
    } else {
      w.u8(1);
      w.bytes("the service", utf8("the service", service));
    }
    writeHeaders(w, headers);
  } else if ("Status" in frame) {
    const { code, reason, headers } = frame.Status;
    w.u8(STATUS);
    w.u16(code);
    w.bytes("the reason", utf8("the reason", reason));
    writeHeaders(w, headers);
  } else if ("Body" in frame) {
    w.u8(BODY);
    w.raw(frame.Body);
  } else if ("Abort" in frame) {
    if (!isU16(frame.Abort.code)) throw bad("the abort code");
    w.u8(ABORT);
    w.u16(frame.Abort.code);
  } else {
    const credit = frame.Credit;
    if (!Number.isInteger(credit) || credit < 0 || credit > 0xffff_ffff)
      throw bad("the credit");
    w.u8(CREDIT);
    w.u32(credit);
  }
  frameSize(w.len);
  return w.done();
}

/** Reads one frame: all of `bytes`. Throws a WireError when they are not one good frame. */
export function decodeFrame(bytes: Uint8Array): Frame {
  frameSize(bytes.length);
  const r = new Reader(bytes);
  let frame: Frame;
  const kind = r.u8();
  switch (kind) {
    case HEAD: {
      const method = r.text("the method");
      const target = r.text("the target");
      let service: string | null;
      const flag = r.u8();
      if (flag === 0) service = null;
      else if (flag === 1) service = r.text("the service");
      else throw bad("the service");
      frame = { Head: { method, target, service, headers: readHeaders(r) } };
      break;
    }
    case STATUS: {
      const code = r.u16();
      const reason = r.text("the reason");
      frame = { Status: { code, reason, headers: readHeaders(r) } };
      break;
    }
    case BODY:
      frame = { Body: r.rest().slice() };
      break;
    case END:
      frame = "End";
      break;
    case ABORT:
      frame = { Abort: { code: r.u16() } };
      break;
    case CREDIT:
      frame = { Credit: r.u32() };
      break;
    default:
      throw unknownKind(kind);
  }
  r.end();
  checkFrame(frame);
  return frame;
}

function checkControl(message: Control): void {
  if (message === "Welcome") return;
  if (
    "Hello" in message &&
    message.Hello !== null &&
    "Session" in message.Hello
  ) {
    const { token, jwk, sig } = message.Hello.Session;
    const tokenLen = utf8("a session token", token).length;
    const jwkLen = utf8("a JWK", jwk).length;
    for (const [what, len, max] of [
      ["a session token", tokenLen, MAX_TOKEN],
      ["a JWK", jwkLen, MAX_JWK],
      ["a session signature", sig.length, MAX_SIG],
    ] as const) {
      if (len > max) throw tooLarge(what, len, max);
    }
    if (tokenLen === 0 || jwkLen === 0 || sig.length === 0)
      throw bad("a session proof");
  } else if ("Close" in message) {
    const len = utf8("the reason", message.Close.reason).length;
    if (len > MAX_REASON) throw tooLarge("the reason", len, MAX_REASON);
  }
}

function fixed(what: string, bytes: Uint8Array, len: number): Uint8Array {
  if (bytes.length !== len) throw bad(what);
  return bytes;
}

/** The bytes of a message of channel 0. Throws a WireError when it breaks a rule. */
export function encodeControl(message: Control): Uint8Array {
  checkControl(message);
  const w = new Writer();
  if (message === "Welcome") {
    w.u8(WELCOME);
  } else if ("Challenge" in message) {
    w.u8(CHALLENGE);
    w.raw(fixed("the challenge", message.Challenge, 32));
  } else if ("Hello" in message) {
    w.u8(HELLO);
    const proof = message.Hello;
    if (proof === null) {
      w.u8(0);
    } else if ("Session" in proof) {
      const { token, jwk, sig } = proof.Session;
      w.u8(KIND.Session);
      w.bytes("a session token", utf8("a session token", token));
      w.bytes("a JWK", utf8("a JWK", jwk));
      w.bytes("a session signature", sig);
    } else {
      const [kind, { key, sig }] =
        "Node" in proof ? [KIND.Node, proof.Node] : [KIND.Device, proof.Device];
      w.u8(kind);
      w.raw(fixed("the key", key, 32));
      w.raw(fixed("the signature", sig, 64));
    }
  } else {
    if (!isU16(message.Close.code)) throw bad("the close code");
    w.u8(CLOSE);
    w.u16(message.Close.code);
    w.bytes("the reason", utf8("the reason", message.Close.reason));
  }
  frameSize(w.len);
  return w.done();
}

/** Reads one message of channel 0: all of `bytes`. */
export function decodeControl(bytes: Uint8Array): Control {
  frameSize(bytes.length);
  const r = new Reader(bytes);
  let message: Control;
  const kind = r.u8();
  switch (kind) {
    case CHALLENGE:
      message = { Challenge: r.take(32).slice() };
      break;
    case HELLO: {
      const proof = r.u8();
      if (proof === 0) {
        message = { Hello: null };
      } else if (proof === KIND.Node || proof === KIND.Device) {
        const key = r.take(32).slice();
        const sig = r.take(64).slice();
        message = {
          Hello:
            proof === KIND.Node
              ? { Node: { key, sig } }
              : { Device: { key, sig } },
        };
      } else if (proof === KIND.Session) {
        const token = r.text("a session token");
        const jwk = r.text("a JWK");
        const sig = r.bytes().slice();
        message = { Hello: { Session: { token, jwk, sig } } };
      } else {
        throw bad("the kind of proof");
      }
      break;
    }
    case WELCOME:
      message = "Welcome";
      break;
    case CLOSE: {
      const code = r.u16();
      message = { Close: { code, reason: r.text("the reason") } };
      break;
    }
    default:
      throw unknownKind(kind);
  }
  r.end();
  checkControl(message);
  return message;
}

const CONTEXT = encoder.encode("fileOS 2026 line hello\0");

/**
 * The two ends of a line, by the SHA-256 fingerprints of their DTLS
 * certificates.
 */
export class Line {
  constructor(
    /** The fingerprint of this end. */
    readonly local: Uint8Array,
    /** The fingerprint of the other end, which the DTLS handshake checked. */
    readonly remote: Uint8Array,
  ) {
    fixed("the local fingerprint", local, 32);
    fixed("the remote fingerprint", remote, 32);
  }

  /** The bytes this end signs for a hello of `kind`, with the newest challenge of the other end. */
  toSign(kind: Kind, challenge: Uint8Array): Uint8Array {
    return helloBytes(kind, this.local, this.remote, challenge);
  }

  /** The bytes the other end signed for a hello of `kind`, with the newest challenge of this end. */
  toCheck(kind: Kind, challenge: Uint8Array): Uint8Array {
    return helloBytes(kind, this.remote, this.local, challenge);
  }
}

/** `CONTEXT || kind || from || to || challenge`. */
function helloBytes(
  kind: Kind,
  from: Uint8Array,
  to: Uint8Array,
  challenge: Uint8Array,
): Uint8Array {
  fixed("the challenge", challenge, 32);
  const out = new Uint8Array(CONTEXT.length + 1 + 96);
  out.set(CONTEXT);
  out[CONTEXT.length] = kind;
  out.set(from, CONTEXT.length + 1);
  out.set(to, CONTEXT.length + 33);
  out.set(challenge, CONTEXT.length + 65);
  return out;
}

/**
 * How many more body bytes one end may send on an exchange. Credit stops at
 * Number.MAX_SAFE_INTEGER (in Rust, at 2^64 - 1); no line comes near either.
 */
export class Window {
  #left: number;

  constructor(bytes: number = DEFAULT_WINDOW) {
    this.#left = bytes;
  }

  /** The bytes that may be sent now. */
  get left(): number {
    return this.#left;
  }

  /** Says if `bytes` more may be sent now. */
  canSend(bytes: number): boolean {
    return bytes <= this.#left;
  }

  /** Takes `bytes` from the credit. Throws NoCredit, and changes nothing, when there is not that much. */
  sent(bytes: number): void {
    if (bytes > this.#left) throw noCredit();
    this.#left -= bytes;
  }

  /** Adds credit, from a Credit frame. */
  credit(bytes: number): void {
    this.#left = Math.min(this.#left + bytes, Number.MAX_SAFE_INTEGER);
  }
}

const LAST = 0;
const MORE = 1;

/** The pieces of one message, in order, each one frame. An empty message is one piece. */
export class Split implements Iterable<Uint8Array> {
  constructor(readonly message: Uint8Array) {
    if (message.length > MAX_MESSAGE)
      throw tooLarge("a message", message.length, MAX_MESSAGE);
  }

  *[Symbol.iterator](): Iterator<Uint8Array> {
    let at = 0;
    for (;;) {
      const rest = this.message.length - at;
      const more = rest > MAX_CHUNK;
      const len = more ? MAX_CHUNK : rest;
      const piece = new Uint8Array(1 + len);
      piece[0] = more ? MORE : LAST;
      piece.set(this.message.subarray(at, at + len), 1);
      at += len;
      yield piece;
      if (!more) return;
    }
  }
}

/**
 * Puts the pieces of messages together again, on one channel. After an
 * error it holds nothing, and the caller closes the line.
 */
export class Join {
  #parts: Uint8Array[] = [];
  #held = 0;

  constructor(readonly max: number = MAX_MESSAGE) {}

  /** The bytes of a message that is not whole yet. */
  get held(): number {
    return this.#held;
  }

  /** Takes the next piece. Gives the message when the piece is its last, else null. */
  push(piece: Uint8Array): Uint8Array | null {
    try {
      return this.#take(piece);
    } catch (error) {
      this.#parts = [];
      this.#held = 0;
      throw error;
    }
  }

  #take(piece: Uint8Array): Uint8Array | null {
    if (piece.length === 0) throw cut();
    const flag = piece[0]!;
    const data = piece.subarray(1);
    if (data.length > MAX_CHUNK)
      throw tooLarge("a piece", data.length, MAX_CHUNK);
    const len = this.#held + data.length;
    if (len > this.max) throw tooLarge("a message", len, this.max);
    if (flag === LAST) {
      const out = new Uint8Array(len);
      let at = 0;
      for (const part of this.#parts) {
        out.set(part, at);
        at += part.length;
      }
      out.set(data, at);
      this.#parts = [];
      this.#held = 0;
      return out;
    }
    if (flag === MORE && data.length === 0) throw bad("an empty piece");
    if (flag === MORE) {
      this.#parts.push(data.slice());
      this.#held = len;
      return null;
    }
    throw bad("the flag of a piece");
  }
}
