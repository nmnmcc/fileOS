use dcsctp::api::SendError;
use std::error::Error;
use std::fmt;

/// Errors from the SCTP subsystem.
#[derive(Debug, PartialEq)]
pub enum SctpError {
    /// SCTP did not take a message (for example, it is larger than the peer takes).
    Send(SendError),

    /// SCTP is already started.
    AlreadyInited,

    /// Stream was not ready and we tried to write.
    WriteBeforeEstablished,

    /// The initial DCEP is not valid.
    DcepOpenTooSmall,

    /// The initial DCEP is not the correct message type.
    DcepIncorrectMessageType,

    /// The initial DCEP cant be read as utf-8.
    DcepBadUtf8,
}

impl fmt::Display for SctpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SctpError::Send(err) => write!(f, "{}", err),
            SctpError::AlreadyInited => write!(f, "SCTP already initialized"),
            SctpError::WriteBeforeEstablished => {
                write!(f, "Write on a stream before it was established")
            }
            SctpError::DcepOpenTooSmall => write!(f, "DCEP open message too small"),
            SctpError::DcepIncorrectMessageType => write!(f, "DCEP incorrect message type"),
            SctpError::DcepBadUtf8 => write!(f, "DCEP bad UTF-8 string"),
        }
    }
}

impl Error for SctpError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            SctpError::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SendError> for SctpError {
    fn from(err: SendError) -> Self {
        SctpError::Send(err)
    }
}
