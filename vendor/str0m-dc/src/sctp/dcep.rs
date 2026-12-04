use std::str::from_utf8;

use super::SctpError as Error;

/// The channel type of a DCEP open, without the "unordered" bit (RFC 8832, section 5.1).
///
/// fileOS fork: upstream took this type from sctp-proto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelType {
    /// DATA_CHANNEL_RELIABLE
    Reliable = 0x00,
    /// DATA_CHANNEL_PARTIAL_RELIABLE_REXMIT
    Rexmit = 0x01,
    /// DATA_CHANNEL_PARTIAL_RELIABLE_TIMED
    Timed = 0x02,
}

// 0                   1                   2                   3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |  Message Type |  Channel Type |            Priority           |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                    Reliability Parameter                      |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |         Label Length          |       Protocol Length         |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// \                                                               /
// |                             Label                             |
// /                                                               \
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// \                                                               /
// |                            Protocol                           |
// /                                                               \
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

/// Data channel establishment protocol.
/// RFC 8832
#[derive(Clone, Debug)]
pub struct DcepOpen {
    pub unordered: bool,
    pub channel_type: ChannelType,
    pub priority: u16,
    pub reliability_parameter: u32,
    pub label: String,
    pub protocol: String,
}

impl TryFrom<&[u8]> for DcepOpen {
    type Error = Error;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.len() < 12 {
            return Err(Error::DcepOpenTooSmall);
        }

        if buf[0] != 0x03 {
            return Err(Error::DcepIncorrectMessageType);
        }

        let unordered = buf[1] & 0x80 > 0;
        let channel_type = match buf[1] & 0x7f {
            0x00 => ChannelType::Reliable,
            0x01 => ChannelType::Rexmit,
            0x02 => ChannelType::Timed,
            _ => return Err(Error::DcepIncorrectMessageType),
        };
        let priority = u16::from_be_bytes([buf[2], buf[3]]);
        let reliability_parameter = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let len_label = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let len_proto = u16::from_be_bytes([buf[10], buf[11]]) as usize;

        if buf.len() < 12 + len_label + len_proto {
            return Err(Error::DcepOpenTooSmall);
        }

        let buf = &buf[12..];
        let label = from_utf8(&buf[0..len_label])
            .map_err(|_| Error::DcepBadUtf8)?
            .to_string();

        let buf = &buf[len_label..];
        let protocol = from_utf8(&buf[0..len_proto])
            .map_err(|_| Error::DcepBadUtf8)?
            .to_string();

        Ok(DcepOpen {
            unordered,
            channel_type,
            priority,
            reliability_parameter,
            label,
            protocol,
        })
    }
}

impl DcepOpen {
    /// The message, or `None` when the label or protocol is longer than 65535 bytes.
    pub fn marshal(&self) -> Option<Vec<u8>> {
        let bytes_label = self.label.as_bytes();
        let bytes_proto = self.protocol.as_bytes();
        let len_label = u16::try_from(bytes_label.len()).ok()?;
        let len_proto = u16::try_from(bytes_proto.len()).ok()?;
        let mut buf = Vec::with_capacity(12 + bytes_label.len() + bytes_proto.len());
        buf.push(0x03);
        buf.push((self.channel_type as u8) | if self.unordered { 0x80 } else { 0x00 });
        buf.extend_from_slice(&self.priority.to_be_bytes());
        buf.extend_from_slice(&self.reliability_parameter.to_be_bytes());
        buf.extend_from_slice(&len_label.to_be_bytes());
        buf.extend_from_slice(&len_proto.to_be_bytes());
        buf.extend_from_slice(bytes_label);
        buf.extend_from_slice(bytes_proto);
        Some(buf)
    }
}

pub struct DcepAck;

impl TryFrom<&[u8]> for DcepAck {
    type Error = Error;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.is_empty() {
            return Err(Error::DcepOpenTooSmall);
        }

        if buf[0] != 0x02 {
            return Err(Error::DcepIncorrectMessageType);
        }

        Ok(DcepAck)
    }
}

impl DcepAck {
    pub fn marshal(&self) -> Vec<u8> {
        vec![0x02]
    }
}
