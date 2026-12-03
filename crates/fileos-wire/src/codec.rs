// SPDX-License-Identifier: AGPL-3.0-only

//! The small pieces that every message is made of, and the error.
//!
//! Numbers are big-endian. A text or a byte string is its length as a `u16`,
//! then its bytes. The last field of a frame may be "the rest of the
//! frame", because a data-channel message keeps its own length.

use std::fmt;

/// Why a message could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// The message ends before all of its fields.
    Cut,
    /// There are bytes after the last field.
    Extra,
    /// The first byte names no kind of message that this version knows.
    UnknownKind(u8),
    /// A part is larger than it may be.
    TooLarge {
        what: &'static str,
        len: usize,
        max: usize,
    },
    /// A field has a value that it may not have.
    Bad(&'static str),
    /// The other end sent more body than it had credit for.
    NoCredit,
    /// A hello proof is not good.
    BadProof(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cut => f.write_str("the message is cut short"),
            Self::Extra => f.write_str("there are bytes after the end of the message"),
            Self::UnknownKind(kind) => write!(f, "no kind of message has the number {kind}"),
            Self::TooLarge { what, len, max } => {
                write!(f, "{what} has {len} bytes, but at most {max} may be sent")
            }
            Self::Bad(what) => write!(f, "{what} is not good"),
            Self::NoCredit => f.write_str("the other end sent more body than it had credit for"),
            Self::BadProof(why) => write!(f, "the hello is not good: {why}"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for fileos_core::Error {
    fn from(error: WireError) -> Self {
        fileos_core::Error::invalid(error.to_string()).with_source(error)
    }
}

/// Writes fields to the end of a `Vec`.
pub(crate) struct Writer<'a>(pub(crate) &'a mut Vec<u8>);

impl Writer<'_> {
    pub(crate) fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// A length as a `u16`, then the bytes.
    pub(crate) fn bytes(&mut self, what: &'static str, bytes: &[u8]) -> Result<(), WireError> {
        let len = u16::try_from(bytes.len()).map_err(|_e| WireError::TooLarge {
            what,
            len: bytes.len(),
            max: usize::from(u16::MAX),
        })?;
        self.u16(len);
        self.raw(bytes);
        Ok(())
    }
}

/// Reads fields from the front of a message.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        if self.bytes.len() < len {
            return Err(WireError::Cut);
        }
        let (front, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(front)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// A length as a `u16`, then the bytes.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// A length as a `u16`, then UTF-8.
    pub(crate) fn text(&mut self, what: &'static str) -> Result<&'a str, WireError> {
        std::str::from_utf8(self.bytes()?).map_err(|_e| WireError::Bad(what))
    }

    /// The rest of the message.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.bytes)
    }

    /// Says that every byte was read.
    pub(crate) fn end(&self) -> Result<(), WireError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(WireError::Extra)
        }
    }
}

/// Checks that a whole encoded message is not over [`crate::MAX_FRAME`].
pub(crate) fn frame_size(len: usize) -> Result<(), WireError> {
    if len > crate::MAX_FRAME {
        return Err(WireError::TooLarge {
            what: "a frame",
            len,
            max: crate::MAX_FRAME,
        });
    }
    Ok(())
}
