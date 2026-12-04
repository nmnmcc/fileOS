// SPDX-License-Identifier: AGPL-3.0-only

//! Messages larger than one frame, on [`crate::TREE`] and [`crate::CONTENT`].
//!
//! A piece is one byte, then at most [`MAX_CHUNK`] bytes of the message.
//! The byte is 1 when more pieces of the same message come after it, and 0
//! on the last piece. The channel is ordered, and an end sends all pieces of
//! one message before the next message, so pieces need no numbers.

use crate::codec::WireError;
use crate::{MAX_CHUNK, MAX_MESSAGE};

const LAST: u8 = 0;
const MORE: u8 = 1;

/// The pieces of one message, in order, each one frame.
#[derive(Clone, Debug)]
pub struct Split<'a> {
    rest: Option<&'a [u8]>,
}

impl<'a> Split<'a> {
    /// The pieces of `message`. An empty message is one piece.
    ///
    /// # Errors
    ///
    /// When the message is over [`MAX_MESSAGE`], which the other end would
    /// not take.
    pub fn new(message: &'a [u8]) -> Result<Self, WireError> {
        if message.len() > MAX_MESSAGE {
            return Err(WireError::TooLarge {
                what: "a message",
                len: message.len(),
                max: MAX_MESSAGE,
            });
        }
        Ok(Self {
            rest: Some(message),
        })
    }
}

impl Iterator for Split<'_> {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        let rest = self.rest?;
        let (data, flag) = if rest.len() > MAX_CHUNK {
            let (data, after) = rest.split_at(MAX_CHUNK);
            self.rest = Some(after);
            (data, MORE)
        } else {
            self.rest = None;
            (rest, LAST)
        };
        let mut piece = Vec::with_capacity(1 + data.len());
        piece.push(flag);
        piece.extend_from_slice(data);
        Some(piece)
    }
}

/// Puts the pieces of messages together again, on one channel.
///
/// It holds at most `max` bytes ([`MAX_MESSAGE`] by default), and only
/// while a message is not whole. After an error it holds nothing, and the
/// caller closes the line: the channel is out of step.
#[derive(Clone, Debug)]
pub struct Join {
    max: usize,
    buffer: Vec<u8>,
}

impl Default for Join {
    fn default() -> Self {
        Self::new(MAX_MESSAGE)
    }
}

impl Join {
    /// A join that takes messages of at most `max` bytes.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            buffer: Vec::new(),
        }
    }

    /// The bytes of a message that is not whole yet.
    pub fn held(&self) -> usize {
        self.buffer.len()
    }

    /// Takes the next piece. Gives the message when the piece is its last.
    ///
    /// # Errors
    ///
    /// When the piece is not good, or the message gets over the most bytes.
    pub fn push(&mut self, piece: &[u8]) -> Result<Option<Vec<u8>>, WireError> {
        let result = self.take(piece);
        if result.is_err() {
            self.buffer = Vec::new();
        }
        result
    }

    fn take(&mut self, piece: &[u8]) -> Result<Option<Vec<u8>>, WireError> {
        let (&flag, data) = piece.split_first().ok_or(WireError::Cut)?;
        if data.len() > MAX_CHUNK {
            return Err(WireError::TooLarge {
                what: "a piece",
                len: data.len(),
                max: MAX_CHUNK,
            });
        }
        let len = self.buffer.len() + data.len();
        if len > self.max {
            return Err(WireError::TooLarge {
                what: "a message",
                len,
                max: self.max,
            });
        }
        match flag {
            LAST => {
                self.buffer.extend_from_slice(data);
                Ok(Some(std::mem::take(&mut self.buffer)))
            }
            MORE if data.is_empty() => Err(WireError::Bad("an empty piece")),
            MORE => {
                self.buffer.extend_from_slice(data);
                Ok(None)
            }
            _ => Err(WireError::Bad("the flag of a piece")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join_all(join: &mut Join, pieces: impl Iterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for piece in pieces {
            assert!(piece.len() <= 1 + MAX_CHUNK);
            if let Some(message) = join.push(&piece).unwrap() {
                out.push(message);
            }
        }
        out
    }

    #[test]
    fn messages_of_every_size_come_back_whole() {
        let mut join = Join::default();
        for len in [
            0,
            1,
            MAX_CHUNK - 1,
            MAX_CHUNK,
            MAX_CHUNK + 1,
            3 * MAX_CHUNK + 5,
        ] {
            let message: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let pieces = Split::new(&message).unwrap();
            assert_eq!(pieces.clone().count(), len.div_ceil(MAX_CHUNK).max(1));
            assert_eq!(join_all(&mut join, pieces), [message]);
            assert_eq!(join.held(), 0);
        }
    }

    #[test]
    fn a_split_message_over_64_mib_is_refused() {
        let big = vec![0; MAX_MESSAGE + 1];
        assert!(matches!(Split::new(&big), Err(WireError::TooLarge { .. })));

        // The other end refuses it too, before it holds more than the most.
        let mut join = Join::default();
        let mut pieces = 0;
        let error = loop {
            let mut piece = vec![MORE];
            piece.extend(vec![0; MAX_CHUNK]);
            match join.push(&piece) {
                Ok(None) => pieces += 1,
                Ok(Some(_)) => panic!("not the last piece"),
                Err(error) => break error,
            }
        };
        assert_eq!(pieces, MAX_MESSAGE / MAX_CHUNK);
        assert!(matches!(error, WireError::TooLarge { .. }), "{error}");
        assert_eq!(join.held(), 0, "nothing is held after an error");

        // A smaller most, as a policy.
        let mut join = Join::new(10);
        assert!(join.push(&[MORE, 1, 2, 3, 4, 5, 6]).unwrap().is_none());
        join.push(&[LAST, 7, 8, 9, 10, 11]).unwrap_err();
        assert_eq!(join.push(&[LAST, 1]).unwrap(), Some(vec![1]));
    }

    #[test]
    fn bad_pieces_are_errors() {
        let mut join = Join::default();
        assert_eq!(join.push(&[]), Err(WireError::Cut));
        assert_eq!(
            join.push(&[2, 1]),
            Err(WireError::Bad("the flag of a piece"))
        );
        assert_eq!(join.push(&[MORE]), Err(WireError::Bad("an empty piece")));
        let mut piece = vec![LAST];
        piece.extend(vec![0; MAX_CHUNK + 1]);
        assert!(matches!(join.push(&piece), Err(WireError::TooLarge { .. })));
        assert_eq!(join.push(&[LAST]).unwrap(), Some(vec![]));
    }
}
