// SPDX-License-Identifier: AGPL-3.0-only

//! Our own STUN binding server and TURN server, for fileOS nodes.
//!
//! Most browsers and nodes reach each other directly (ICE with STUN). When
//! that fails, or when a network stops UDP, a relay is needed: TURN (RFC
//! 8656). A fileOS node with a public address can be that relay. Browsers
//! on networks that stop UDP use TURN over TCP on port 443; `turns:`
//! (TLS) only where the node has a Web PKI certificate, because browsers
//! check it. TLS is done at the IO edge, not in this crate.
//!
//! The crate is sans-IO: no sockets, no threads, no clock. Time is given
//! by the caller (Unix milliseconds), and so are random bytes (as
//! `&mut dyn FnMut(&mut [u8])`). The same inputs give the same outputs.
//!
//! - [`codec`]: STUN and TURN messages and `ChannelData` (a part of RFC 8489
//!   and RFC 8656), with MESSAGE-INTEGRITY (HMAC-SHA1) and FINGERPRINT.
//! - [`demux`]: the first-byte demux of RFC 7983.
//! - [`tcp`]: STUN and `ChannelData` on a TCP stream.
//! - [`creds`]: REST credentials and stateless nonces.
//! - [`binding`]: STUN Binding answers, with a limit for each source.
//! - [`policy`] and [`quota`]: what the relay allows, with defaults.
//! - [`server`]: the TURN server.
//!
//! What we left out of RFC 8656: TCP relays (RFC 6062), EVEN-PORT and
//! RESERVATION-TOKEN, DONT-FRAGMENT, MESSAGE-INTEGRITY-SHA256, USERHASH,
//! PASSWORD-ALGORITHM, ALTERNATE-SERVER and ICMP. No browser sent any of
//! them in the S5 captures.

pub mod binding;
pub mod codec;
pub mod creds;
pub mod demux;
pub mod policy;
pub mod quota;
pub mod server;
pub mod tcp;

pub use codec::Family;
pub use policy::RelayPolicy;
pub use server::{FiveTuple, SocketId, Transport, TurnOut, TurnServer};
