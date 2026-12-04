// SPDX-License-Identifier: AGPL-3.0-only

//! STUN and `ChannelData` on a TCP byte stream (RFC 8656 section 12.5).
//!
//! On TCP (and on TLS) STUN messages and `ChannelData` messages come one
//! after another, with nothing between them. A STUN message is its header
//! and the length in it. A `ChannelData` message is its 4-byte header and
//! the length in it, padded to a multiple of 4. [`Framer`] takes the bytes
//! of the stream in any pieces and gives whole messages. It keeps at most
//! [`Framer::cap`] bytes. When the stream is not good (a first byte that
//! is not STUN or `ChannelData`, or too many bytes), the caller closes the
//! connection.

use crate::codec::{CHANNEL_HEADER, HEADER, MAX_MESSAGE};
use crate::demux::{Kind, demux};

/// The default cap on bytes a framer keeps: two of the largest messages.
pub const DEFAULT_CAP: usize = 2 * MAX_MESSAGE;

/// Why a TCP stream must be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The next message is not STUN or `ChannelData`.
    NotTurn,
    /// More bytes than the cap.
    TooMuch,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::NotTurn => {
                f.write_str("the stream has a message that is not STUN or ChannelData")
            }
            FrameError::TooMuch => f.write_str("the stream has more bytes than the cap"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Cuts a TCP byte stream into STUN and `ChannelData` messages.
#[derive(Debug)]
pub struct Framer {
    buf: Vec<u8>,
    start: usize,
    cap: usize,
    broken: Option<FrameError>,
}

impl Default for Framer {
    fn default() -> Framer {
        Framer::new(DEFAULT_CAP)
    }
}

impl Framer {
    /// A framer that keeps at most `cap` bytes. The cap is at least the
    /// largest message.
    pub fn new(cap: usize) -> Framer {
        Framer {
            buf: Vec::new(),
            start: 0,
            cap: cap.max(MAX_MESSAGE),
            broken: None,
        }
    }

    /// The cap on kept bytes.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// How many more bytes [`Framer::push`] takes now.
    pub fn room(&self) -> usize {
        self.cap - (self.buf.len() - self.start)
    }

    /// Adds bytes from the stream. Take the messages out with
    /// [`Framer::next_message`] before the next push.
    ///
    /// # Errors
    ///
    /// When the framer would keep more than its cap. The stream is then
    /// broken for good.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(e) = self.broken {
            return Err(e);
        }
        if bytes.len() > self.room() {
            self.broken = Some(FrameError::TooMuch);
            return Err(FrameError::TooMuch);
        }
        if self.start > 0 && self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > self.cap / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The next whole message, if there is one. A `ChannelData` message
    /// comes without its padding.
    pub fn next_message(&mut self) -> Option<Result<Vec<u8>, FrameError>> {
        if let Some(e) = self.broken {
            return Some(Err(e));
        }
        let rest = &self.buf[self.start..];
        let first = *rest.first()?;
        let (take, skip) = match demux(first) {
            Kind::Stun => {
                if rest.len() < 4 {
                    return None;
                }
                let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                if len % 4 != 0 {
                    self.broken = Some(FrameError::NotTurn);
                    return Some(Err(FrameError::NotTurn));
                }
                (HEADER + len, HEADER + len)
            }
            Kind::ChannelData => {
                if rest.len() < 4 {
                    return None;
                }
                let n = CHANNEL_HEADER + usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                (n, n.div_ceil(4) * 4)
            }
            Kind::Dtls | Kind::Other => {
                self.broken = Some(FrameError::NotTurn);
                return Some(Err(FrameError::NotTurn));
            }
        };
        if rest.len() < skip {
            return None;
        }
        let frame = rest[..take].to_vec();
        self.start += skip;
        Some(Ok(frame))
    }
}
