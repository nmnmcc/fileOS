// SPDX-License-Identifier: AGPL-3.0-only

//! What goes on the WebRTC data channels of a line between two fileOS ends.
//!
//! A line is one WebRTC connection: between two nodes, or between a page of
//! fileos.app and a node. It has many data channels. This crate says which
//! channel carries what, and gives the bytes of every message on them. The
//! node, the web page (through `fileos-web`) and the TypeScript twin all use
//! it. `vectors.json` has the bytes of every kind of message, so the twin
//! can test against them.
//!
//! This crate is portable and sans-IO: it builds for
//! `wasm32-unknown-unknown`, and has no threads, files, sockets or clocks.
//! Randomness comes from the caller.
//!
//! # Channels
//!
//! Every channel is reliable and ordered. One data-channel message is one
//! frame of at most [`MAX_FRAME`] bytes.
//!
//! | Id       | Name        | What goes on it                                                    |
//! | -------- | ----------- | ------------------------------------------------------------------ |
//! | 0        | [`CONTROL`] | The hello and the close: [`Control`]                               |
//! | 1        | [`TREE`]    | Messages of the data layer (`fileos-tree`), in pieces by [`Split`] |
//! | 2        | [`CONTENT`] | Content chunks, in pieces by [`Split`]                             |
//! | 3        | [`SIGNAL`]  | Signaling over a line that is open, for example to restart ICE     |
//! | 4 and up | exchanges   | One HTTP exchange each: [`Frame`]                                  |
//!
//! Channels 0 to 3 are the fixed channels. Both ends make them with these
//! ids, negotiated out of band (`negotiated: true` in a page, `negotiated:
//! Some(id)` in str0m), when they make the connection, before they open
//! any other channel. The WebRTC stack then does not give these ids to
//! another channel. No more fixed ids will be added: a new kind of channel
//! later is opened in band, with a new label (see below).
//!
//! Content chunks have their own channel so that a big file does not hold
//! up the messages of the tree: the order on one channel is fixed, but the
//! channels do not wait for each other. A tree message or a chunk can be
//! larger than one frame (a chunk can be 256 KiB), so both go in pieces:
//! [`Split`] cuts a message into frames, and [`Join`] puts them together
//! again, up to [`MAX_MESSAGE`].
//!
//! # Exchanges
//!
//! Either end opens an exchange on a new channel, opened in band (DCEP,
//! RFC 8832) with the label [`EXCHANGE`]: `createDataChannel("exchange")`
//! in a page, with no `id` and no `negotiated`, or a `ChannelConfig` with
//! `negotiated: None` in str0m. The other end learns of it from the open
//! message (`ondatachannel` in a page).
//!
//! fileOS code never picks the id of an exchange: the WebRTC stack does.
//! A page cannot pick it (`RTCDataChannelInit.id` is used only for a
//! negotiated channel), and str0m picks it too. Every stack keeps the rule
//! of RFC 8832: the DTLS client takes even ids and the DTLS server odd ids,
//! so the ids of the two ends never meet. libwebrtc (Chrome, Safari) and
//! str0m take the lowest free id of their side, so with them the first
//! exchanges get ids 4 and 5, but no end may count on which id it gets.
//! [`Role::of`] says which end opened a channel.
//! The highest id is [`LAST_CHANNEL`]; how many channels a line may have
//! is up to the stacks at the two ends. The channel is closed when the
//! exchange ends, and the stack may then give its id again.
//!
//! An end closes a channel opened in band with a label it does not know.
//! New kinds of channel get new labels, so old ends do not take them for
//! exchanges.
//!
//! The end that opens it sends [`Frame::Head`], then any number of
//! [`Frame::Body`], then [`Frame::End`]. The other end answers with
//! [`Frame::Status`], [`Frame::Body`] frames and [`Frame::End`]. Either end
//! may send [`Frame::Abort`] in place of the rest. Body bytes take credit:
//! each end may send [`DEFAULT_WINDOW`] bytes of body at first, and more
//! only after [`Frame::Credit`] from the other end ([`Window`]).
//!
//! There are no WebSocket frames yet: how pages of outside services use
//! WebSocket is not decided. They will be new kinds of frame.
//!
//! Nothing in a request or an answer is rewritten here. Header names and
//! values go as they are, in their order, and a header that comes more than
//! one time (such as `Set-Cookie`) stays as more than one pair.
//!
//! # The hello on channel 0
//!
//! The DTLS handshake proves which DTLS key is at the other end of the
//! line. The hello proves who is behind it: a node key, a device key, or a
//! sign-in session. The proof is bound to the DTLS fingerprints of this line
//! ([`Line`]) and to a fresh challenge from the other end, so it cannot be
//! used on any other line, or two times.
//!
//! 1. When channel 0 opens, each end sends [`Control::Challenge`] with 32
//!    new random bytes.
//! 2. An end that wants to say who it is sends [`Control::Hello`], with a
//!    [`Proof`] over the newest challenge of the other end. A hello with no
//!    proof says "nobody yet": a page that has not signed in sends it.
//! 3. The other end checks it. If it takes it, it sends
//!    [`Control::Welcome`], then a new [`Control::Challenge`], so that the
//!    end can say more later on the same line (for example after a sign-in).
//!    A challenge is good for one hello. If it does not take it, it sends
//!    [`Control::Close`] and closes the line.
//! 4. Channels are not in order with each other, so an end waits for
//!    `Welcome` before it opens exchanges that need who it is. Before its
//!    first hello is taken, an end is nobody.
//!
//! What the proofs map to: [`Proof::Node`] is a server node of the
//! authority; [`Proof::Device`] is a device key that an account has
//! (`Principal::Key`, and the device of the gateway session); and
//! [`Proof::Session`] is an access token of a sign-in in a browser, with the
//! key it is bound to, which gives the account of the session. Key proofs
//! are checked here ([`Proof::check_key`]). The authority checks a session
//! proof itself, with `fileos-auth`, over the bytes of
//! [`Line::to_check`].
//!
//! [`Control::Close`] ends the line, with a code from [`close`] and a reason
//! for people.

mod codec;
mod control;
mod frame;
mod split;
mod window;

pub use codec::WireError;
pub use control::{Control, Kind, Line, MAX_JWK, MAX_REASON, MAX_SIG, MAX_TOKEN, Proof, close};
pub use frame::{Frame, abort};
pub use split::{Join, Split};
pub use window::Window;

/// The channel of the hello and the close.
pub const CONTROL: u16 = 0;
/// The channel of the messages of the data layer.
pub const TREE: u16 = 1;
/// The channel of content chunks.
pub const CONTENT: u16 = 2;
/// The channel of signaling over a line that is open.
pub const SIGNAL: u16 = 3;
/// The label of a channel that carries one exchange. Channels opened in band
/// with other labels are not exchanges.
pub const EXCHANGE: &str = "exchange";
/// The highest id a data channel may have (RFC 8831). 65535 is not an id.
pub const LAST_CHANNEL: u16 = 65534;

/// The most bytes of one frame, which is one data-channel message. Every
/// browser takes messages of this size.
pub const MAX_FRAME: usize = 64 * 1024;
/// The most bytes of data in one [`Frame::Body`] and in one piece of a split
/// message. Small frames keep a big body from holding up the other channels
/// of the line for long.
pub const MAX_CHUNK: usize = 16 * 1024;
/// The most bytes of one message put together by [`Join`].
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// The bytes of body that an end may send on an exchange before it gets
/// credit.
pub const DEFAULT_WINDOW: u64 = 1024 * 1024;

/// The DTLS role of an end of the line, which says which end opened a
/// channel in band (RFC 8832).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The DTLS client (`a=setup:active`): even ids.
    Client,
    /// The DTLS server (`a=setup:passive`): odd ids.
    Server,
}

impl Role {
    /// The end that opened the channel with this id in band, or `None` for
    /// the fixed channels 0 to 3 and for 65535, which is not an id. The
    /// WebRTC stack keeps this rule, so an end does not need to check it;
    /// it may, to find a broken stack.
    pub fn of(channel: u16) -> Option<Self> {
        if channel <= SIGNAL || channel > LAST_CHANNEL {
            return None;
        }
        Some(if channel.is_multiple_of(2) {
            Self::Client
        } else {
            Self::Server
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_ids_are_by_dtls_role() {
        // The first ids that libwebrtc and str0m give to channels opened
        // in band, when the fixed channels 0 to 3 are taken.
        assert_eq!(Role::of(4), Some(Role::Client));
        assert_eq!(Role::of(5), Some(Role::Server));
        assert_eq!(Role::of(6), Some(Role::Client));
        assert_eq!(Role::of(15), Some(Role::Server));
        assert_eq!(Role::of(16), Some(Role::Client));
        assert_eq!(Role::of(1023), Some(Role::Server));
        assert_eq!(Role::of(1024), Some(Role::Client));
        assert_eq!(Role::of(LAST_CHANNEL), Some(Role::Client));
        assert_eq!(Role::of(LAST_CHANNEL - 1), Some(Role::Server));
    }

    #[test]
    fn fixed_channels_belong_to_no_side() {
        for id in [CONTROL, TREE, CONTENT, SIGNAL, u16::MAX] {
            assert_eq!(Role::of(id), None);
        }
    }
}
