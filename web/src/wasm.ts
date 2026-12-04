// SPDX-License-Identifier: AGPL-3.0-only

// Loads fileos_web.wasm (the Rust crate fileos-web) and calls its ops.
//
// The module has a plain extern "C" interface with CBOR in and out, and no
// imports: `fos_alloc`, `fos_free` and `fos_call(op, ptr, len)`, which gives
// `ptr << 32 | len` of the answer `{ ok: value }` or `{ err: text }`. The ops
// and their forms are in the docs page dev/web.

import { type CborValue, decode, encode } from "./cbor";
import type { Control, Frame, Kind } from "./wire";

/** The numbers of the ops. They only grow. */
export const OP = {
  WIRE_ENCODE: 1,
  WIRE_DECODE: 2,
  CONTROL_ENCODE: 3,
  CONTROL_DECODE: 4,
  HELLO_BYTES: 5,
  PROOF_CHECK: 6,
  RECORD_OPEN: 7,
} as const;

/** An op answered with an error. */
export class OpError extends Error {
  override name = "OpError";
}

interface Exports {
  memory: WebAssembly.Memory;
  fos_alloc(len: number): number;
  fos_free(ptr: number, len: number): void;
  fos_call(op: number, ptr: number, len: number): bigint;
}

function exportsOf(instance: WebAssembly.Instance): Exports {
  const e = instance.exports;
  if (
    !(e["memory"] instanceof WebAssembly.Memory) ||
    typeof e["fos_alloc"] !== "function" ||
    typeof e["fos_free"] !== "function" ||
    typeof e["fos_call"] !== "function"
  ) {
    throw new Error("this is not the fileos-web module");
  }
  return e as unknown as Exports;
}

/** What PROOF_CHECK gives for a signal payload. */
export interface PayloadChecked {
  /** The node the payload proves, or null when it proves none. */
  node: Uint8Array | null;
  kind: "Offer" | "Answer" | "Candidate" | "Ice";
  sdp: string | null;
}

/** What PROOF_CHECK gives for a fingerprint proof by itself. */
export interface ProofChecked {
  node: Uint8Array;
  sha256: Uint8Array;
  ufrag: string | null;
  expires: number;
}

/** What RECORD_OPEN gives. The certificate is not checked with the DID log yet. */
export interface RecordOpened {
  did: string;
  node: Uint8Array;
  seq: number | bigint;
  expires: number;
  addrs: string[];
  cert: Uint8Array;
  address: Uint8Array;
  ops: Uint8Array[];
}

/** The fileos-web module, ready to call. */
export class FileosWeb {
  readonly #e: Exports;

  private constructor(exports: Exports) {
    this.#e = exports;
  }

  /** Loads the module from its bytes, or from a fetch of it. */
  static async load(
    source: BufferSource | Response | PromiseLike<Response>,
  ): Promise<FileosWeb> {
    if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) {
      const { instance } = await WebAssembly.instantiate(source, {});
      return new FileosWeb(exportsOf(instance));
    }
    const response = await source;
    const { instance } = await WebAssembly.instantiateStreaming(response, {});
    return new FileosWeb(exportsOf(instance));
  }

  /** Loads fileos_web.wasm from next to this script. */
  static fromUrl(
    url: URL = new URL("./fileos_web.wasm", import.meta.url),
  ): Promise<FileosWeb> {
    return FileosWeb.load(fetch(url));
  }

  /** Runs `op` with `input`. Gives the `ok` value, or throws an OpError with the `err` text. */
  call(op: number, input: CborValue): CborValue {
    const e = this.#e;
    const bytes = encode(input);
    const ptr = e.fos_alloc(bytes.length);
    if (ptr === 0)
      throw new Error(`fileos-web has no room for ${bytes.length} bytes`);
    let packed: bigint;
    try {
      new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
      packed = e.fos_call(op, ptr, bytes.length);
    } finally {
      e.fos_free(ptr, bytes.length);
    }
    // fos_call gives an i64, which JavaScript sees as a signed bigint.
    const answerPtr = Number(BigInt.asUintN(64, packed) >> 32n);
    const answerLen = Number(packed & 0xffff_ffffn);
    let answer: CborValue;
    try {
      // The memory may have grown in the call, so take a new view of it.
      answer = decode(new Uint8Array(e.memory.buffer, answerPtr, answerLen));
    } finally {
      e.fos_free(answerPtr, answerLen);
    }
    if (
      answer !== null &&
      typeof answer === "object" &&
      !Array.isArray(answer) &&
      !(answer instanceof Uint8Array)
    ) {
      if ("ok" in answer && answer["ok"] !== undefined) return answer["ok"];
      if (typeof answer["err"] === "string") throw new OpError(answer["err"]);
    }
    throw new Error("fileos-web gave an answer that is not { ok } or { err }");
  }

  encodeFrame(frame: Frame): Uint8Array {
    return this.call(OP.WIRE_ENCODE, frame) as Uint8Array;
  }

  decodeFrame(bytes: Uint8Array): Frame {
    return this.call(OP.WIRE_DECODE, bytes) as Frame;
  }

  encodeControl(message: Control): Uint8Array {
    return this.call(OP.CONTROL_ENCODE, message) as Uint8Array;
  }

  decodeControl(bytes: Uint8Array): Control {
    return this.call(OP.CONTROL_DECODE, bytes) as Control;
  }

  /** The bytes this end signs for a hello, and the bytes it checks in the hello of the other end. */
  helloBytes(
    kind: Kind,
    local: Uint8Array,
    remote: Uint8Array,
    challenge: Uint8Array,
  ): { to_sign: Uint8Array; to_check: Uint8Array } {
    return this.call(OP.HELLO_BYTES, { kind, local, remote, challenge }) as {
      to_sign: Uint8Array;
      to_check: Uint8Array;
    };
  }

  /** Checks the proof in the bytes of a signal payload, at the time `now` (ms since 1970). */
  checkPayload(
    payload: Uint8Array,
    now: number,
    node?: Uint8Array,
  ): PayloadChecked {
    return this.call(OP.PROOF_CHECK, {
      payload,
      now,
      node,
    }) as unknown as PayloadChecked;
  }

  /** Checks a fingerprint proof of `node` by itself, and with `sdp` when it is given. */
  checkProof(
    proof: Uint8Array,
    node: Uint8Array,
    now: number,
    sdp?: string,
  ): ProofChecked {
    return this.call(OP.PROOF_CHECK, {
      proof,
      node,
      now,
      sdp,
    }) as unknown as ProofChecked;
  }

  /** Opens a rendezvous record with the DID, for the period `period`. */
  openRecord(
    record: Uint8Array,
    did: string,
    period: number,
    now: number,
  ): RecordOpened {
    return this.call(OP.RECORD_OPEN, {
      record,
      did,
      period,
      now,
    }) as unknown as RecordOpened;
  }
}
