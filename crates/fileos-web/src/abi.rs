// SPDX-License-Identifier: AGPL-3.0-only

//! The `extern "C"` interface of the module, for the page.
//!
//! This is the only place with `unsafe` code. It is built only for
//! WebAssembly, where a pointer and a length are each 32 bits, so the two
//! fit in the `u64` that `fos_call` gives back.
//!
//! The rules for the caller:
//!
//! - Room from `fos_alloc(len)` is given back with `fos_free(ptr, len)`,
//!   with the same `len`, one time.
//! - The input of `fos_call` is room from `fos_alloc`, and its length is not
//!   more than that room. `fos_call` does not free it.
//! - The answer of `fos_call` is new room of its own length, which the
//!   caller gives back with `fos_free`.

use crate::ops;

/// Room for `len` bytes, set to 0. Null when there is no room.
#[unsafe(no_mangle)]
pub extern "C" fn fos_alloc(len: u32) -> *mut u8 {
    let len = len as usize;
    let mut room = Vec::new();
    if room.try_reserve_exact(len).is_err() {
        return std::ptr::null_mut();
    }
    room.resize(len, 0u8);
    Box::into_raw(room.into_boxed_slice()).cast::<u8>()
}

/// Gives back room from [`fos_alloc`], or an answer of [`fos_call`].
///
/// # Safety
///
/// `ptr` and `len` are a pointer and a length that `fos_alloc` or
/// `fos_call` gave, and the room was not given back before. A null `ptr`
/// does nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fos_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() {
        return;
    }
    let room = std::ptr::slice_from_raw_parts_mut(ptr, len as usize);
    // SAFETY: by the rules of the caller, `room` is a boxed slice of
    // exactly `len` bytes that `Box::into_raw` gave in `fos_alloc` or
    // `answer`, and it is not used again after this.
    drop(unsafe { Box::from_raw(room) });
}

/// Runs the op `op` with the CBOR input at `ptr`. Gives `ptr << 32 | len`
/// of the CBOR answer: `{ "ok": value }` or `{ "err": text }`.
///
/// # Safety
///
/// `ptr` points to `len` bytes that the module gave with `fos_alloc`, and
/// the page does not change them while the call runs. With `len` 0, `ptr`
/// is not read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fos_call(op: u32, ptr: *const u8, len: u32) -> u64 {
    let input: &[u8] = if len == 0 || ptr.is_null() {
        &[]
    } else {
        // SAFETY: by the rules of the caller, `ptr` is the start of `len`
        // bytes from `fos_alloc`, set to 0 and then written by the page, so
        // they are all set and stay where they are while the call runs.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    answer(ops::call(op, input))
}

/// Puts the answer in room of its own and packs its pointer and length.
fn answer(bytes: Vec<u8>) -> u64 {
    let len = bytes.len() as u64;
    let ptr = Box::into_raw(bytes.into_boxed_slice()).cast::<u8>() as usize as u64;
    (ptr << 32) | len
}
