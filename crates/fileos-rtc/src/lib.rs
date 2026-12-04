// SPDX-License-Identifier: AGPL-3.0-only

//! WebRTC for fileOS.
//!
//! The data channels of the node run on our forks of str0m, dcsctp and
//! dimpl (in `vendor/`). TLS is rustls with ring; DTLS is our dimpl fork
//! with the fileOS ring provider, and no aws-lc, OpenSSL or `RustCrypto`
//! back end.
//!
//! For now this crate has the DTLS part only: [`dtls::DtlsIdentity`], the
//! DTLS key and certificate of a node, made once at random and kept in the
//! data directory, and [`dtls::DtlsVersion`], the DTLS version a node uses
//! (1.2 by default). The rest of WebRTC comes later.
//!
//! This crate is not a default member of the workspace yet: a plain
//! `cargo build` does not build it, so it does not count in the compile-time
//! budget until the node uses it.

pub mod dtls;
