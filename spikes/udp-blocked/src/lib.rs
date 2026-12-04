// SPDX-License-Identifier: AGPL-3.0-only

//! Spike S5. Shared parts of the test node, the ICE-TCP test and the fuzz
//! targets: a RustCrypto-only str0m provider, a DTLS certificate, RFC 4571
//! framing, TURN REST credentials and a small sans-IO peer.

pub mod cert;
pub mod framing;
pub mod fuzzing;
pub mod pair;
pub mod peer;
pub mod provider;
pub mod rest;
mod srtp;
