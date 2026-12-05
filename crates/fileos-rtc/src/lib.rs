// SPDX-License-Identifier: AGPL-3.0-only

//! WebRTC lines for fileOS.
//!
//! A line is one WebRTC connection with data channels only: between two
//! nodes, or between a browser (a page of fileos.app) and a node. It runs on
//! our forks in `vendor/`: str0m (data channels only) for ICE and the glue,
//! dimpl with the fileOS ring provider for DTLS, and dcsctp for SCTP. There
//! is no aws-lc, OpenSSL or `RustCrypto` back end, and no sctp-proto.
//!
//! Everything here is sans-IO: [`Conns`] has no sockets, no threads and no
//! clock. The caller gives it datagrams and the time (an `Instant`, and the
//! wall clock in milliseconds since 1970), and takes packets to send and
//! events. One `Conns` serves many lines on the same sockets. A STUN packet
//! goes to the line whose ICE credentials it has. Another datagram goes to
//! the line that took datagrams from its address pair before, else to the
//! line whose ICE takes it. One address pair is for one line: when a new
//! line of the same node checked the address with ICE, the pair moves to it,
//! and the old line closes ([`Why::Replaced`]).
//!
//! - [`dtls`]: the DTLS key and certificate of the node, made once at random
//!   and kept in the data directory. The node key signs its fingerprint
//!   (a `FingerprintProof`), bound to the ICE user name of each offer and
//!   answer.
//! - Signaling ([`Conns::connect`], [`Conns::on_signal`]): the proof in an
//!   offer or answer is checked before str0m sees the SDP.
//! - WebRTC-direct ([`direct`]): a browser that knows the address and the
//!   fingerprint of a node connects with no signaling, to an ICE-lite end.
//! - The hello ([`hello`]): every line opens the four fixed channels of
//!   `fileos-wire`. On CONTROL each end proves who it is, bound to the two
//!   DTLS fingerprints. Nothing on another channel goes up before the upper
//!   layer lets the line in ([`Conns::admit`]).
//! - The policy ([`policy`]): when a line is dead (ICE in str0m never
//!   fails, and SCTP never gave up), the limit of every queue, and the
//!   priority of the channels.
//!
//! This crate is not a default member of the workspace yet: a plain
//! `cargo build` does not build it, so it does not count in the
//! compile-time budget until the node uses it.

mod conns;
pub mod direct;
pub mod dtls;
pub mod hello;
mod peer;
pub mod policy;

pub use conns::{Conns, Link, MAX_DATAGRAM, Out, Stats, Why};
pub use policy::ConnPolicy;
