// SPDX-License-Identifier: AGPL-3.0-only

// The small part of CBOR (RFC 8949) that the interface of fileos-web uses.
// It is the twin of `fileos_web::cbor` in Rust, with the same rules:
//
// - whole numbers from -2^64 to 2^64 - 1, byte strings, text, arrays, maps
//   with text keys, true, false and null;
// - every length is given, every number is in its shortest form, and a map
//   has no key two times, so each value has one form only;
// - tags, floats, undefined and other simple values are refused.
//
// Numbers come back as a number when they are safe integers in JavaScript,
// and as a bigint when they are not. Byte strings are Uint8Array. Maps are
// plain objects; a key with the value undefined is left out.

export type CborValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | CborValue[]
  | { [key: string]: CborValue | undefined };

/** How deep arrays and maps may be in each other. */
export const MAX_DEPTH = 32;

export class CborError extends Error {
  override name = "CborError";
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class Writer {
  bytes = new Uint8Array(64);
  len = 0;

  room(more: number): void {
    if (this.len + more <= this.bytes.length) return;
    let size = this.bytes.length * 2;
    while (size < this.len + more) size *= 2;
    const bigger = new Uint8Array(size);
    bigger.set(this.bytes.subarray(0, this.len));
    this.bytes = bigger;
  }

  raw(data: Uint8Array): void {
    this.room(data.length);
    this.bytes.set(data, this.len);
    this.len += data.length;
  }

  head(major: number, n: number | bigint): void {
    const top = major << 5;
    const big = BigInt(n);
    if (big < 24n) {
      this.raw(Uint8Array.of(top | Number(big)));
    } else if (big <= 0xffn) {
      this.raw(Uint8Array.of(top | 24, Number(big)));
    } else if (big <= 0xffffn) {
      const out = new Uint8Array(3);
      out[0] = top | 25;
      new DataView(out.buffer).setUint16(1, Number(big));
      this.raw(out);
    } else if (big <= 0xffff_ffffn) {
      const out = new Uint8Array(5);
      out[0] = top | 26;
      new DataView(out.buffer).setUint32(1, Number(big));
      this.raw(out);
    } else {
      const out = new Uint8Array(9);
      out[0] = top | 27;
      new DataView(out.buffer).setBigUint64(1, big);
      this.raw(out);
    }
  }

  text(text: string): void {
    if (!text.isWellFormed()) {
      throw new CborError("text with a lone surrogate has no UTF-8 form");
    }
    const bytes = encoder.encode(text);
    this.head(3, bytes.length);
    this.raw(bytes);
  }

  value(value: CborValue, depth: number): void {
    if (depth > MAX_DEPTH) {
      throw new CborError(`arrays and maps are deeper than ${MAX_DEPTH}`);
    }
    if (value === null) {
      this.raw(Uint8Array.of(0xf6));
    } else if (value === false) {
      this.raw(Uint8Array.of(0xf4));
    } else if (value === true) {
      this.raw(Uint8Array.of(0xf5));
    } else if (typeof value === "number" || typeof value === "bigint") {
      if (typeof value === "number" && !Number.isSafeInteger(value)) {
        throw new CborError(`${value} is not a whole number that is safe`);
      }
      const n = BigInt(value);
      if (n >= 0n) {
        if (n > 0xffff_ffff_ffff_ffffn) {
          throw new CborError(`${n} is too big for CBOR`);
        }
        this.head(0, n);
      } else {
        if (-1n - n > 0xffff_ffff_ffff_ffffn) {
          throw new CborError(`${n} is too small for CBOR`);
        }
        this.head(1, -1n - n);
      }
    } else if (typeof value === "string") {
      this.text(value);
    } else if (value instanceof Uint8Array) {
      this.head(2, value.length);
      this.raw(value);
    } else if (Array.isArray(value)) {
      this.head(4, value.length);
      for (const item of value) this.value(item, depth + 1);
    } else if (
      typeof value === "object" &&
      Object.getPrototypeOf(value) === Object.prototype
    ) {
      const pairs = Object.entries(value).filter(
        (pair): pair is [string, CborValue] => pair[1] !== undefined,
      );
      this.head(5, pairs.length);
      for (const [key, item] of pairs) {
        this.text(key);
        this.value(item, depth + 1);
      }
    } else {
      throw new CborError(`a ${typeof value} has no CBOR form here`);
    }
  }
}

/** The CBOR bytes of `value`. */
export function encode(value: CborValue): Uint8Array {
  const w = new Writer();
  w.value(value, 0);
  return w.bytes.slice(0, w.len);
}

class Reader {
  at = 0;
  constructor(readonly bytes: Uint8Array) {}

  take(len: bigint): Uint8Array {
    if (len > BigInt(this.bytes.length - this.at)) {
      throw new CborError(`the value is cut short at ${this.at}`);
    }
    const start = this.at;
    this.at += Number(len);
    return this.bytes.subarray(start, this.at);
  }

  byte(): number {
    return this.take(1n)[0]!;
  }

  number(info: number): bigint {
    const at = this.at;
    let n: bigint;
    let least: bigint;
    if (info < 24) return BigInt(info);
    const view = (len: number) => {
      const bytes = this.take(BigInt(len));
      return new DataView(bytes.buffer, bytes.byteOffset, len);
    };
    if (info === 24) {
      [n, least] = [BigInt(this.byte()), 24n];
    } else if (info === 25) {
      [n, least] = [BigInt(view(2).getUint16(0)), 0x100n];
    } else if (info === 26) {
      [n, least] = [BigInt(view(4).getUint32(0)), 0x1_0000n];
    } else if (info === 27) {
      [n, least] = [view(8).getBigUint64(0), 0x1_0000_0000n];
    } else {
      throw new CborError(`indefinite lengths are not used, at ${at}`);
    }
    if (n < least) {
      throw new CborError(`a number is not in its shortest form, at ${at}`);
    }
    return n;
  }

  count(n: bigint, size: bigint): number {
    if (n * size > BigInt(this.bytes.length - this.at)) {
      throw new CborError(`the value is cut short at ${this.at}`);
    }
    return Number(n);
  }

  value(depth: number): CborValue {
    if (depth > MAX_DEPTH) {
      throw new CborError(`arrays and maps are deeper than ${MAX_DEPTH}`);
    }
    const at = this.at;
    const first = this.byte();
    const major = first >> 5;
    const info = first & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new CborError(
        `floats and other simple values are not used, at ${at}`,
      );
    }
    if (major === 6) throw new CborError(`tags are not used, at ${at}`);
    const n = this.number(info);
    switch (major) {
      case 0:
        return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
      case 1: {
        const value = -1n - n;
        return value >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(value) : value;
      }
      case 2:
        return this.take(n).slice();
      case 3:
        return text(this.take(n), at);
      case 4: {
        const items: CborValue[] = [];
        for (let i = this.count(n, 1n); i > 0; i--)
          items.push(this.value(depth + 1));
        return items;
      }
      default: {
        const pairs: [string, CborValue][] = [];
        const keys = new Set<string>();
        for (let i = this.count(n, 2n); i > 0; i--) {
          const keyAt = this.at;
          const key = this.value(depth + 1);
          if (typeof key !== "string") {
            throw new CborError(`a map key that is not text, at ${keyAt}`);
          }
          if (keys.has(key)) {
            throw new CborError(
              `a map has the key ${JSON.stringify(key)} two times`,
            );
          }
          keys.add(key);
          pairs.push([key, this.value(depth + 1)]);
        }
        // Object.fromEntries makes own keys, so a key such as "__proto__"
        // is only a key.
        return Object.fromEntries(pairs);
      }
    }
  }
}

function text(bytes: Uint8Array, at: number): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw new CborError(`text that is not UTF-8, at ${at}`);
  }
}

/** Reads one value: all of `bytes`. Byte strings in it are copies. */
export function decode(bytes: Uint8Array): CborValue {
  const r = new Reader(bytes);
  const value = r.value(0);
  if (r.at !== bytes.length) {
    throw new CborError(`there are bytes after the value, at ${r.at}`);
  }
  return value;
}
