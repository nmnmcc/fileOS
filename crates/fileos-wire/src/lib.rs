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
//! | Id                     | Name        | What goes on it                                                    |
//! | ---------------------- | ----------- | ------------------------------------------------------------------ |
//! | 0                      | [`CONTROL`] | The hello and the close: [`Control`]                               |
//! | 1                      | [`TREE`]    | Messages of the data layer (`fileos-tree`), in pieces by [`Split`] |
//! | 2                      | [`CONTENT`] | Content chunks, in pieces by [`Split`]                             |
//! | 3                      | [`SIGNAL`]  | Signaling over a line that is open, for example to restart ICE     |
//! | 16 to [`LAST_CHANNEL`] | exchanges   | One HTTP exchange each: [`Frame`]                                  |
//!
//! Channels 0 to 3 are opened by both ends with these fixed ids when the
//! line comes up. Ids 4 to 15 are kept for later.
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
//! Either end opens an exchange on a channel of its own, as in RFC 8832: the
//! DTLS client takes even ids and the DTLS server odd ids ([`Role`],
//! [`Ids`]), so the ids of the two ends never meet. Ids stop at
//! [`LAST_CHANNEL`], because browsers have at most 1024 streams on a line.
//! The channel is closed when the exchange ends, and its id may then be
//! used again.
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
/// The first channel of an exchange. The ids below it are fixed.
pub const FIRST_EXCHANGE: u16 = 16;
/// The last channel id. Browsers have 1024 streams on a line (0 to 1023).
pub const LAST_CHANNEL: u16 = 1023;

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

/// The DTLS role of an end of the line, which says which exchange ids it
/// takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The DTLS client (`a=setup:active`): even ids.
    Client,
    /// The DTLS server (`a=setup:passive`): odd ids.
    Server,
}

impl Role {
    /// The end that may open the exchange on `channel`, or `None` for the
    /// fixed channels and for ids past [`LAST_CHANNEL`].
    pub fn of(channel: u16) -> Option<Self> {
        if !(FIRST_EXCHANGE..=LAST_CHANNEL).contains(&channel) {
            return None;
        }
        Some(if channel.is_multiple_of(2) {
            Self::Client
        } else {
            Self::Server
        })
    }
}

/// The exchange ids that one end has open. It gives the lowest free id of
/// its role, and takes ids back when their channels are closed.
#[derive(Clone, Debug)]
pub struct Ids {
    role: Role,
    open: Vec<bool>,
}

impl Ids {
    /// The ids of the end with `role`. Each role has 504 of them.
    pub fn new(role: Role) -> Self {
        let count = usize::from(LAST_CHANNEL - FIRST_EXCHANGE) / 2 + 1;
        Self {
            role,
            open: vec![false; count],
        }
    }

    /// A free id for a new exchange, or `None` when all of them are open.
    pub fn take(&mut self) -> Option<u16> {
        let index = self.open.iter().position(|open| !open)?;
        self.open[index] = true;
        Some(self.id(index))
    }

    /// Gives `channel` back when its channel is closed, so it may be used
    /// again. Ids that are not open ids of this end are not changed.
    pub fn give_back(&mut self, channel: u16) {
        if Role::of(channel) == Some(self.role) {
            let index = usize::from(channel - FIRST_EXCHANGE) / 2;
            self.open[index] = false;
        }
    }

    /// How many ids are open now.
    pub fn open(&self) -> usize {
        self.open.iter().filter(|open| **open).count()
    }

    fn id(&self, index: usize) -> u16 {
        let first = match self.role {
            Role::Client => FIRST_EXCHANGE,
            Role::Server => FIRST_EXCHANGE + 1,
        };
        first + 2 * index as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_ids_of_the_two_sides_never_meet() {
        let mut client = Ids::new(Role::Client);
        let mut server = Ids::new(Role::Server);
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = client.take() {
            assert_eq!(Role::of(id), Some(Role::Client));
            assert!(seen.insert(id));
        }
        while let Some(id) = server.take() {
            assert_eq!(Role::of(id), Some(Role::Server));
            assert!(seen.insert(id), "{id} was taken by both sides");
        }
        assert_eq!(seen.len(), usize::from(LAST_CHANNEL - FIRST_EXCHANGE) + 1);
        assert!(
            seen.iter()
                .all(|id| (FIRST_EXCHANGE..=LAST_CHANNEL).contains(id))
        );
        assert_eq!(client.open(), 504);
        assert_eq!(server.open(), 504);

        // An id given back is used again; ids of the other side are not taken.
        client.give_back(40);
        client.give_back(41);
        client.give_back(CONTROL);
        assert_eq!(client.open(), 503);
        assert_eq!(client.take(), Some(40));
        assert_eq!(client.take(), None);
    }

    #[test]
    fn fixed_channels_belong_to_no_side() {
        for id in [
            CONTROL,
            TREE,
            CONTENT,
            SIGNAL,
            4,
            15,
            LAST_CHANNEL + 1,
            u16::MAX,
        ] {
            assert_eq!(Role::of(id), None);
        }
        assert_eq!(Ids::new(Role::Client).take(), Some(16));
        assert_eq!(Ids::new(Role::Server).take(), Some(17));
    }
}
