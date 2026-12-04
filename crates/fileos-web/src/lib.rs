// SPDX-License-Identifier: AGPL-3.0-only

//! fileOS in the browser: the WebAssembly module of fileos.app.
//!
//! fileos.app is a static web page in TypeScript (`web/` in the
//! repository). The work that must be the same as on a node (the bytes on
//! the line, the checks of proofs and records) is done by the portable
//! crates, built into this one module for `wasm32-unknown-unknown`.
//!
//! # The interface
//!
//! The module has a plain `extern "C"` interface, with CBOR in and out. There
//! is no wasm-bindgen and no procedural macro of this crate's own, so it
//! builds fast and the page needs no glue code. It exports its `memory` and
//! three functions (see `abi.rs`, which is built only for WebAssembly):
//!
//! - `fos_alloc(len: u32) -> *mut u8`: room for `len` bytes. 0 (null) when
//!   there is no room.
//! - `fos_free(ptr: *mut u8, len: u32)`: gives back room from `fos_alloc`,
//!   or the answer of `fos_call`.
//! - `fos_call(op: u32, ptr: *const u8, len: u32) -> u64`: runs the op with
//!   the CBOR input at `ptr`. The answer is `ptr << 32 | len` of a CBOR map
//!   with one key: `{ "ok": value }` or `{ "err": text }`. The caller frees
//!   the input and the answer.
//!
//! [`call`] is the same as `fos_call`, for Rust: the tests use it.
//!
//! Bad input gives `err`, never a panic. The module has no clock and no
//! randomness: a time comes in the input, as `now` in milliseconds since
//! 1970.
//!
//! # Ops
//!
//! The numbers only grow: an op is never taken away or given a new meaning.
//! The forms of frames and control messages are the forms of
//! `crates/fileos-wire/vectors.json`, with byte strings in place of hex.
//!
//! | Op | Name               | Input                                      | `ok`                              |
//! | -- | ------------------ | ------------------------------------------ | --------------------------------- |
//! | 1  | [`WIRE_ENCODE`]    | a frame                                    | its bytes                         |
//! | 2  | [`WIRE_DECODE`]    | bytes                                      | the frame                         |
//! | 3  | [`CONTROL_ENCODE`] | a control message                          | its bytes                         |
//! | 4  | [`CONTROL_DECODE`] | bytes                                      | the control message               |
//! | 5  | [`HELLO_BYTES`]    | `kind`, `local`, `remote`, `challenge`     | `to_sign`, `to_check`             |
//! | 6  | [`PROOF_CHECK`]    | `payload` or `proof`, `now`, `node`, `sdp` | the node that is proved, and more |
//! | 7  | [`RECORD_OPEN`]    | `record`, `did`, `period`, `now`           | what the rendezvous record holds  |
//!
//! The docs page `dev/web` says more of each op.

#[cfg(target_arch = "wasm32")]
#[allow(
    unsafe_code,
    reason = "the extern \"C\" interface works with raw pointers into the memory of the module"
)]
mod abi;
mod ops;

pub use ops::{
    CONTROL_DECODE, CONTROL_ENCODE, HELLO_BYTES, PROOF_CHECK, RECORD_OPEN, WIRE_DECODE,
    WIRE_ENCODE, call,
};

/// The small part of CBOR (RFC 8949) that the interface uses.
///
/// Numbers (whole, from -2^64 to 2^64 - 1), byte strings, text, arrays,
/// maps with text keys, `true`, `false` and `null`. Every length is given
/// (no indefinite lengths), every number is in its shortest form, and a map
/// has no key two times, so each value has one form only. Tags, floats and
/// other simple values are refused. `web/src/cbor.ts` is the same codec in
/// TypeScript.
pub mod cbor {
    use std::collections::BTreeSet;
    use std::fmt;

    /// How deep arrays and maps may be in each other.
    pub const MAX_DEPTH: usize = 32;

    /// A CBOR value.
    #[derive(Clone, PartialEq, Eq)]
    pub enum Value {
        /// A number from 0 up.
        Uint(u64),
        /// The number `-1 - n`.
        Neg(u64),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<Value>),
        /// Text keys, in their order. No key is there two times.
        Map(Vec<(String, Value)>),
        Bool(bool),
        Null,
    }

    impl fmt::Debug for Value {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Uint(n) => write!(f, "{n}"),
                Self::Neg(n) => write!(f, "-1-{n}"),
                Self::Bytes(bytes) => {
                    f.write_str("h'")?;
                    for b in bytes {
                        write!(f, "{b:02x}")?;
                    }
                    f.write_str("'")
                }
                Self::Text(text) => write!(f, "{text:?}"),
                Self::Array(items) => f.debug_list().entries(items).finish(),
                Self::Map(pairs) => f
                    .debug_map()
                    .entries(pairs.iter().map(|(k, v)| (k, v)))
                    .finish(),
                Self::Bool(b) => write!(f, "{b}"),
                Self::Null => f.write_str("null"),
            }
        }
    }

    impl Value {
        /// A map with these keys, in this order.
        pub fn map<const N: usize>(pairs: [(&str, Value); N]) -> Self {
            Self::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        }

        /// The value under `key`, when this is a map that has it.
        pub fn get(&self, key: &str) -> Option<&Value> {
            match self {
                Self::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }

        /// The CBOR bytes of the value.
        pub fn encode(&self) -> Vec<u8> {
            let mut out = Vec::new();
            self.write(&mut out);
            out
        }

        fn write(&self, out: &mut Vec<u8>) {
            match self {
                Self::Uint(n) => head(out, 0, *n),
                Self::Neg(n) => head(out, 1, *n),
                Self::Bytes(bytes) => {
                    head(out, 2, bytes.len() as u64);
                    out.extend_from_slice(bytes);
                }
                Self::Text(text) => {
                    head(out, 3, text.len() as u64);
                    out.extend_from_slice(text.as_bytes());
                }
                Self::Array(items) => {
                    head(out, 4, items.len() as u64);
                    for item in items {
                        item.write(out);
                    }
                }
                Self::Map(pairs) => {
                    head(out, 5, pairs.len() as u64);
                    for (key, value) in pairs {
                        head(out, 3, key.len() as u64);
                        out.extend_from_slice(key.as_bytes());
                        value.write(out);
                    }
                }
                Self::Bool(false) => out.push(0xf4),
                Self::Bool(true) => out.push(0xf5),
                Self::Null => out.push(0xf6),
            }
        }

        /// Reads one value: all of `bytes`.
        ///
        /// # Errors
        ///
        /// When the bytes are not one value of the part of CBOR above.
        pub fn decode(bytes: &[u8]) -> Result<Self, String> {
            let mut r = Reader { bytes, at: 0 };
            let value = r.value(0)?;
            if r.at != bytes.len() {
                return Err(format!("there are bytes after the value, at {}", r.at));
            }
            Ok(value)
        }
    }

    /// The first byte or bytes of an item: its major type and a number.
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let major = major << 5;
        if n < 24 {
            out.push(major | n as u8);
        } else if n <= 0xff {
            out.extend_from_slice(&[major | 24, n as u8]);
        } else if n <= 0xffff {
            out.push(major | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else if n <= 0xffff_ffff {
            out.push(major | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        } else {
            out.push(major | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }

    struct Reader<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl<'a> Reader<'a> {
        fn take(&mut self, len: u64) -> Result<&'a [u8], String> {
            let rest = &self.bytes[self.at..];
            let len = usize::try_from(len)
                .ok()
                .filter(|len| *len <= rest.len())
                .ok_or_else(|| format!("the value is cut short at {}", self.at))?;
            self.at += len;
            Ok(&rest[..len])
        }

        fn byte(&mut self) -> Result<u8, String> {
            Ok(self.take(1)?[0])
        }

        /// The number after the first byte, in its shortest form.
        fn number(&mut self, info: u8) -> Result<u64, String> {
            let at = self.at;
            let (n, least) = match info {
                0..=23 => return Ok(u64::from(info)),
                24 => (u64::from(self.byte()?), 24),
                25 => {
                    let b = self.take(2)?;
                    (u64::from(u16::from_be_bytes([b[0], b[1]])), 0x100)
                }
                26 => {
                    let b = self.take(4)?;
                    (
                        u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
                        0x1_0000,
                    )
                }
                27 => {
                    let mut b = [0; 8];
                    b.copy_from_slice(self.take(8)?);
                    (u64::from_be_bytes(b), 0x1_0000_0000)
                }
                _ => return Err(format!("indefinite lengths are not used, at {at}")),
            };
            if n < least {
                return Err(format!("a number is not in its shortest form, at {at}"));
            }
            Ok(n)
        }

        /// A count of items, each of which takes at least `size` bytes.
        fn count(&self, n: u64, size: u64) -> Result<usize, String> {
            let left = (self.bytes.len() - self.at) as u64;
            if n.saturating_mul(size) > left {
                return Err(format!("the value is cut short at {}", self.at));
            }
            usize::try_from(n).map_err(|_too_many| format!("too many items at {}", self.at))
        }

        fn value(&mut self, depth: usize) -> Result<Value, String> {
            if depth > MAX_DEPTH {
                return Err(format!("arrays and maps are deeper than {MAX_DEPTH}"));
            }
            let at = self.at;
            let first = self.byte()?;
            let (major, info) = (first >> 5, first & 0x1f);
            if major == 7 {
                return match info {
                    20 => Ok(Value::Bool(false)),
                    21 => Ok(Value::Bool(true)),
                    22 => Ok(Value::Null),
                    _ => Err(format!(
                        "floats and other simple values are not used, at {at}"
                    )),
                };
            }
            if major == 6 {
                return Err(format!("tags are not used, at {at}"));
            }
            let n = self.number(info)?;
            Ok(match major {
                0 => Value::Uint(n),
                1 => Value::Neg(n),
                2 => Value::Bytes(self.take(n)?.to_vec()),
                3 => Value::Text(text(self.take(n)?, at)?),
                4 => {
                    let count = self.count(n, 1)?;
                    let mut items = Vec::with_capacity(count);
                    for _ in 0..count {
                        items.push(self.value(depth + 1)?);
                    }
                    Value::Array(items)
                }
                _ => {
                    let count = self.count(n, 2)?;
                    let mut pairs = Vec::with_capacity(count);
                    let mut keys = BTreeSet::new();
                    for _ in 0..count {
                        let key_at = self.at;
                        let Value::Text(key) = self.value(depth + 1)? else {
                            return Err(format!("a map key that is not text, at {key_at}"));
                        };
                        if !keys.insert(key.clone()) {
                            return Err(format!("a map has the key {key:?} two times"));
                        }
                        pairs.push((key, self.value(depth + 1)?));
                    }
                    Value::Map(pairs)
                }
            })
        }
    }

    fn text(bytes: &[u8], at: usize) -> Result<String, String> {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_not_utf8| format!("text that is not UTF-8, at {at}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn values_round_trip_in_their_shortest_form() {
            let samples = [
                (Value::Uint(0), "00"),
                (Value::Uint(23), "17"),
                (Value::Uint(24), "1818"),
                (Value::Uint(256), "190100"),
                (Value::Uint(65_536), "1a00010000"),
                (Value::Uint(u64::MAX), "1bffffffffffffffff"),
                (Value::Neg(0), "20"),
                (Value::Neg(99), "3863"),
                (Value::Bytes(vec![1, 2]), "420102"),
                (Value::Text("é".into()), "62c3a9"),
                (Value::Array(vec![Value::Null, Value::Bool(true)]), "82f6f5"),
                (Value::map([("ok", Value::Bool(false))]), "a1626f6bf4"),
            ];
            for (value, hex) in samples {
                let bytes = value.encode();
                let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(text, hex, "{value:?}");
                assert_eq!(Value::decode(&bytes).unwrap(), value);
            }
        }

        #[test]
        fn other_forms_are_refused() {
            for bad in [
                &[][..],
                &[0x18, 0x01],       // 1, not in its shortest form
                &[0x19, 0x00, 0xff], // 255, not in its shortest form
                &[0x5f, 0xff],       // an indefinite byte string
                &[0xc1, 0x00],       // a tag
                &[0xf9, 0x00, 0x00], // a float
                &[0xf7],             // undefined
                &[0xa1, 0x01, 0x02], // a number as a map key
                &[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02], // a key two times
                &[0x62, 0xff, 0xfe], // text that is not UTF-8
                &[0x00, 0x00],       // bytes after the value
                &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // a huge count
                &[0x5a, 0xff, 0xff, 0xff, 0xff], // a byte string longer than the input
            ] {
                Value::decode(bad).expect_err(&format!("{bad:02x?}"));
            }
            let deep = vec![0x81; MAX_DEPTH + 1];
            let mut deep = deep;
            deep.push(0x00);
            Value::decode(&deep).unwrap_err();
            let mut ok = vec![0x81; MAX_DEPTH];
            ok.push(0x00);
            Value::decode(&ok).unwrap();
        }
    }
}
