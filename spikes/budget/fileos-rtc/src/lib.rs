// SPDX-License-Identifier: AGPL-3.0-only

//! A stub of fileos-rtc for spike S4. It is not the real crate.
//!
//! It has enough code that every planned dependency is compiled for real:
//! a str0m crypto provider on one of two back ends, a DTLS certificate, a
//! STUN Binding request (with the `is` codec) and the TURN long-term key
//! (with md-5). See `../RESULTS.md`.

#[cfg(not(any(feature = "rust-crypto", feature = "ring")))]
compile_error!("turn on the feature \"rust-crypto\" or \"ring\"");

mod dtls;
#[cfg(feature = "ring")]
pub mod ring;
#[cfg(feature = "rust-crypto")]
pub mod rust_crypto;
pub mod stun;

pub use str0m;
