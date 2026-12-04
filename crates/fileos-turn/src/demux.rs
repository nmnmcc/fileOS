// SPDX-License-Identifier: AGPL-3.0-only

//! The first-byte demux of RFC 7983 (with the TURN range of RFC 9443):
//! STUN, DTLS and TURN `ChannelData` can come on one port, and the first
//! byte says which one a packet is.

/// What a packet on a shared port is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// STUN (first byte 0 to 3).
    Stun,
    /// DTLS (first byte 20 to 63).
    Dtls,
    /// TURN `ChannelData` (first byte 64 to 79).
    ChannelData,
    /// Anything else (ZRTP, RTP and RTCP, and junk). We drop it.
    Other,
}

/// The kind of a packet, from its first byte.
pub fn demux(first_byte: u8) -> Kind {
    match first_byte {
        0..=3 => Kind::Stun,
        20..=63 => Kind::Dtls,
        64..=79 => Kind::ChannelData,
        _ => Kind::Other,
    }
}
