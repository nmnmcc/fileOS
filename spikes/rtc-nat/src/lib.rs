// SPDX-License-Identifier: AGPL-3.0-only

//! Spike S1: WebRTC through NAT with str0m, between nodes and with browsers.
//! See RESULTS.md.

pub mod cert;
pub mod io;
pub mod lite;
pub mod nat;
pub mod node;
pub mod peer;
pub mod proof;
pub mod provider;
mod srtp;
pub mod stun;
pub mod ws;

use sha2::{Digest, Sha256};

/// In the spike, a node's ed25519 seed comes from its name, so every process
/// knows every node key (in fileOS: from rendezvous records and invites).
pub fn seed_for(name: &str) -> [u8; 32] {
    Sha256::digest(format!("fileos spike seed\n{name}")).into()
}
