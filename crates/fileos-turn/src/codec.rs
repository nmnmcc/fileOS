// SPDX-License-Identifier: AGPL-3.0-only

//! Our own STUN and TURN codec: messages (RFC 8489, RFC 8656) and
//! `ChannelData`.
//!
//! [`Message::parse`] is strict. It refuses a message when the header is
//! wrong, when the length in the header is not the length of the bytes,
//! when an attribute does not fit, when a known attribute has the wrong
//! size, when there are more than [`MAX_ATTRIBUTES`] attributes, and when
//! FINGERPRINT is there but wrong. Attributes after MESSAGE-INTEGRITY
//! (other than FINGERPRINT) are left out, as RFC 8489 says. The check of
//! MESSAGE-INTEGRITY needs the key, so it is a separate step:
//! [`Message::check_integrity`].
//!
//! [`Writer`] makes messages. It gives the attributes in the order they
//! are added, with MESSAGE-INTEGRITY and FINGERPRINT at the end.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use md5::{Digest as _, Md5};
use ring::hmac;

/// The magic cookie of every STUN message.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// The size of a STUN header.
pub const HEADER: usize = 20;
/// The largest STUN message: a header and the largest length.
pub const MAX_MESSAGE: usize = HEADER + 0xFFFC;
/// The most attributes one message may have. Browsers send at most 7.
pub const MAX_ATTRIBUTES: usize = 32;
/// The size of a `ChannelData` header.
pub const CHANNEL_HEADER: usize = 4;
/// The first channel number (RFC 8656).
pub const FIRST_CHANNEL: u16 = 0x4000;
/// The last channel number (RFC 8656).
pub const LAST_CHANNEL: u16 = 0x4FFF;
/// The protocol number of UDP, for REQUESTED-TRANSPORT.
pub const UDP: u8 = 17;

const FINGERPRINT_XOR: u32 = 0x5354_554E;
// The longest USERNAME, and the longest REALM, NONCE, SOFTWARE and reason
// phrase (RFC 8489: fewer than 509 bytes, and fewer than 128 characters,
// which is at most 763 bytes).
const MAX_USERNAME: usize = 508;
const MAX_TEXT: usize = 763;

/// STUN and TURN methods.
pub mod method {
    /// Binding (RFC 8489).
    pub const BINDING: u16 = 0x001;
    /// Allocate (RFC 8656).
    pub const ALLOCATE: u16 = 0x003;
    /// Refresh (RFC 8656).
    pub const REFRESH: u16 = 0x004;
    /// Send (an indication, RFC 8656).
    pub const SEND: u16 = 0x006;
    /// Data (an indication, RFC 8656).
    pub const DATA: u16 = 0x007;
    /// `CreatePermission` (RFC 8656).
    pub const CREATE_PERMISSION: u16 = 0x008;
    /// `ChannelBind` (RFC 8656).
    pub const CHANNEL_BIND: u16 = 0x009;
}

/// Attribute types.
pub mod kind {
    /// MAPPED-ADDRESS.
    pub const MAPPED_ADDRESS: u16 = 0x0001;
    /// USERNAME.
    pub const USERNAME: u16 = 0x0006;
    /// MESSAGE-INTEGRITY.
    pub const MESSAGE_INTEGRITY: u16 = 0x0008;
    /// ERROR-CODE.
    pub const ERROR_CODE: u16 = 0x0009;
    /// UNKNOWN-ATTRIBUTES.
    pub const UNKNOWN_ATTRIBUTES: u16 = 0x000A;
    /// CHANNEL-NUMBER.
    pub const CHANNEL_NUMBER: u16 = 0x000C;
    /// LIFETIME.
    pub const LIFETIME: u16 = 0x000D;
    /// XOR-PEER-ADDRESS.
    pub const XOR_PEER_ADDRESS: u16 = 0x0012;
    /// DATA.
    pub const DATA: u16 = 0x0013;
    /// REALM.
    pub const REALM: u16 = 0x0014;
    /// NONCE.
    pub const NONCE: u16 = 0x0015;
    /// XOR-RELAYED-ADDRESS.
    pub const XOR_RELAYED_ADDRESS: u16 = 0x0016;
    /// REQUESTED-ADDRESS-FAMILY.
    pub const REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
    /// EVEN-PORT. We do not take it.
    pub const EVEN_PORT: u16 = 0x0018;
    /// REQUESTED-TRANSPORT.
    pub const REQUESTED_TRANSPORT: u16 = 0x0019;
    /// DONT-FRAGMENT.
    pub const DONT_FRAGMENT: u16 = 0x001A;
    /// XOR-MAPPED-ADDRESS.
    pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
    /// RESERVATION-TOKEN. We do not take it.
    pub const RESERVATION_TOKEN: u16 = 0x0022;
    /// ADDITIONAL-ADDRESS-FAMILY.
    pub const ADDITIONAL_ADDRESS_FAMILY: u16 = 0x8000;
    /// SOFTWARE.
    pub const SOFTWARE: u16 = 0x8022;
    /// FINGERPRINT.
    pub const FINGERPRINT: u16 = 0x8028;
}

/// The class of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A request.
    Request,
    /// An indication.
    Indication,
    /// A success response.
    Success,
    /// An error response.
    Error,
}

impl Class {
    fn bits(self) -> u16 {
        match self {
            Class::Request => 0b00,
            Class::Indication => 0b01,
            Class::Success => 0b10,
            Class::Error => 0b11,
        }
    }

    fn of(bits: u16) -> Class {
        match bits & 0b11 {
            0b00 => Class::Request,
            0b01 => Class::Indication,
            0b10 => Class::Success,
            _ => Class::Error,
        }
    }
}

/// An address family, for REQUESTED-ADDRESS-FAMILY and
/// ADDITIONAL-ADDRESS-FAMILY.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family of an address.
    pub fn of(ip: IpAddr) -> Family {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}

/// One attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attr<'a> {
    /// MAPPED-ADDRESS (read only; we write XOR-MAPPED-ADDRESS).
    MappedAddress(SocketAddr),
    /// XOR-MAPPED-ADDRESS.
    XorMappedAddress(SocketAddr),
    /// XOR-PEER-ADDRESS.
    XorPeerAddress(SocketAddr),
    /// XOR-RELAYED-ADDRESS.
    XorRelayedAddress(SocketAddr),
    /// USERNAME.
    Username(&'a str),
    /// REALM.
    Realm(&'a str),
    /// NONCE.
    Nonce(&'a str),
    /// SOFTWARE.
    Software(&'a str),
    /// ERROR-CODE.
    ErrorCode {
        /// The code, 300 to 699.
        code: u16,
        /// The reason phrase.
        reason: &'a str,
    },
    /// UNKNOWN-ATTRIBUTES.
    UnknownAttributes(Vec<u16>),
    /// LIFETIME, in seconds.
    Lifetime(u32),
    /// DATA.
    Data(&'a [u8]),
    /// REQUESTED-TRANSPORT: the protocol number.
    RequestedTransport(u8),
    /// REQUESTED-ADDRESS-FAMILY.
    RequestedAddressFamily(Family),
    /// ADDITIONAL-ADDRESS-FAMILY.
    AdditionalAddressFamily(Family),
    /// CHANNEL-NUMBER.
    ChannelNumber(u16),
    /// DONT-FRAGMENT.
    DontFragment,
    /// MESSAGE-INTEGRITY: an HMAC-SHA1.
    MessageIntegrity([u8; 20]),
    /// FINGERPRINT.
    Fingerprint(u32),
    /// Any other attribute. EVEN-PORT and RESERVATION-TOKEN are here too:
    /// we do not take them, so they are unknown to us.
    Other {
        /// The attribute type.
        kind: u16,
        /// The value, with no padding.
        value: &'a [u8],
    },
}

impl Attr<'_> {
    /// The attribute type.
    pub fn kind(&self) -> u16 {
        match self {
            Attr::MappedAddress(_) => kind::MAPPED_ADDRESS,
            Attr::XorMappedAddress(_) => kind::XOR_MAPPED_ADDRESS,
            Attr::XorPeerAddress(_) => kind::XOR_PEER_ADDRESS,
            Attr::XorRelayedAddress(_) => kind::XOR_RELAYED_ADDRESS,
            Attr::Username(_) => kind::USERNAME,
            Attr::Realm(_) => kind::REALM,
            Attr::Nonce(_) => kind::NONCE,
            Attr::Software(_) => kind::SOFTWARE,
            Attr::ErrorCode { .. } => kind::ERROR_CODE,
            Attr::UnknownAttributes(_) => kind::UNKNOWN_ATTRIBUTES,
            Attr::Lifetime(_) => kind::LIFETIME,
            Attr::Data(_) => kind::DATA,
            Attr::RequestedTransport(_) => kind::REQUESTED_TRANSPORT,
            Attr::RequestedAddressFamily(_) => kind::REQUESTED_ADDRESS_FAMILY,
            Attr::AdditionalAddressFamily(_) => kind::ADDITIONAL_ADDRESS_FAMILY,
            Attr::ChannelNumber(_) => kind::CHANNEL_NUMBER,
            Attr::DontFragment => kind::DONT_FRAGMENT,
            Attr::MessageIntegrity(_) => kind::MESSAGE_INTEGRITY,
            Attr::Fingerprint(_) => kind::FINGERPRINT,
            Attr::Other { kind, .. } => *kind,
        }
    }
}

/// Why bytes are not a good message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes than the header, or the length is wrong.
    Size,
    /// Not a STUN message: the first two bits or the magic cookie.
    NotStun,
    /// An attribute does not fit, or a known one has a wrong value.
    Attribute(u16),
    /// More than [`MAX_ATTRIBUTES`] attributes.
    TooManyAttributes,
    /// FINGERPRINT is not the last attribute, or it is wrong.
    Fingerprint,
    /// A bad `ChannelData` message.
    ChannelData,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Size => f.write_str("the message has the wrong size"),
            Error::NotStun => f.write_str("not a STUN message"),
            Error::Attribute(kind) => write!(f, "bad attribute 0x{kind:04x}"),
            Error::TooManyAttributes => f.write_str("too many attributes"),
            Error::Fingerprint => f.write_str("bad FINGERPRINT"),
            Error::ChannelData => f.write_str("bad ChannelData message"),
        }
    }
}

impl std::error::Error for Error {}

/// A parsed STUN message. It keeps the bytes it came from, for the check
/// of MESSAGE-INTEGRITY.
#[derive(Clone, Debug)]
pub struct Message<'a> {
    /// The method.
    pub method: u16,
    /// The class.
    pub class: Class,
    /// The transaction ID.
    pub transaction: [u8; 12],
    /// The attributes, in order, up to MESSAGE-INTEGRITY and FINGERPRINT.
    pub attrs: Vec<Attr<'a>>,
    raw: &'a [u8],
    integrity_at: Option<usize>,
}

impl<'a> Message<'a> {
    /// Parses one whole message. The bytes must be exactly one message.
    ///
    /// # Errors
    ///
    /// When the bytes are not one good message (see [`Error`]).
    pub fn parse(bytes: &'a [u8]) -> Result<Message<'a>, Error> {
        if bytes.len() < HEADER || bytes.len() > MAX_MESSAGE {
            return Err(Error::Size);
        }
        let kind = u16::from_be_bytes([bytes[0], bytes[1]]);
        if kind & 0xC000 != 0 {
            return Err(Error::NotStun);
        }
        let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) != MAGIC_COOKIE {
            return Err(Error::NotStun);
        }
        if length % 4 != 0 || HEADER + length != bytes.len() {
            return Err(Error::Size);
        }
        let method = (kind & 0x000F) | ((kind >> 1) & 0x0070) | ((kind >> 2) & 0x0F80);
        let class = Class::of(((kind >> 4) & 0b01) | ((kind >> 7) & 0b10));
        let mut transaction = [0u8; 12];
        transaction.copy_from_slice(&bytes[8..20]);

        let mut attrs = Vec::new();
        let mut integrity_at = None;
        let mut at = HEADER;
        let mut count = 0;
        while at < bytes.len() {
            if bytes.len() - at < 4 {
                return Err(Error::Size);
            }
            let kind = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
            let len = usize::from(u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]));
            let padded = len.div_ceil(4) * 4;
            if bytes.len() - at - 4 < padded {
                return Err(Error::Attribute(kind));
            }
            count += 1;
            if count > MAX_ATTRIBUTES {
                return Err(Error::TooManyAttributes);
            }
            let value = &bytes[at + 4..at + 4 + len];
            if kind == kind::FINGERPRINT {
                // FINGERPRINT is always last, and it covers all before it.
                if len != 4 || at + 8 != bytes.len() {
                    return Err(Error::Fingerprint);
                }
                let got = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                if got != fingerprint(&bytes[..at]) {
                    return Err(Error::Fingerprint);
                }
                attrs.push(Attr::Fingerprint(got));
                break;
            }
            if integrity_at.is_none() {
                let attr = decode(kind, value, &transaction)?;
                if let Attr::MessageIntegrity(_) = attr {
                    integrity_at = Some(at);
                }
                attrs.push(attr);
            }
            at += 4 + padded;
        }
        Ok(Message {
            method,
            class,
            transaction,
            attrs,
            raw: bytes,
            integrity_at,
        })
    }

    /// The bytes the message came from.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The first attribute of this type.
    pub fn get(&self, kind: u16) -> Option<&Attr<'a>> {
        self.attrs.iter().find(|a| a.kind() == kind)
    }

    /// USERNAME, if there is one.
    pub fn username(&self) -> Option<&'a str> {
        self.attrs.iter().find_map(|a| match a {
            Attr::Username(s) => Some(*s),
            _ => None,
        })
    }

    /// REALM, if there is one.
    pub fn realm(&self) -> Option<&'a str> {
        self.attrs.iter().find_map(|a| match a {
            Attr::Realm(s) => Some(*s),
            _ => None,
        })
    }

    /// NONCE, if there is one.
    pub fn nonce(&self) -> Option<&'a str> {
        self.attrs.iter().find_map(|a| match a {
            Attr::Nonce(s) => Some(*s),
            _ => None,
        })
    }

    /// LIFETIME, if there is one.
    pub fn lifetime(&self) -> Option<u32> {
        self.attrs.iter().find_map(|a| match a {
            Attr::Lifetime(s) => Some(*s),
            _ => None,
        })
    }

    /// DATA, if there is one.
    pub fn data(&self) -> Option<&'a [u8]> {
        self.attrs.iter().find_map(|a| match a {
            Attr::Data(d) => Some(*d),
            _ => None,
        })
    }

    /// Every XOR-PEER-ADDRESS, in order.
    pub fn peers(&self) -> Vec<SocketAddr> {
        self.attrs
            .iter()
            .filter_map(|a| match a {
                Attr::XorPeerAddress(p) => Some(*p),
                _ => None,
            })
            .collect()
    }

    /// The code of ERROR-CODE, if there is one.
    pub fn error_code(&self) -> Option<u16> {
        self.attrs.iter().find_map(|a| match a {
            Attr::ErrorCode { code, .. } => Some(*code),
            _ => None,
        })
    }

    /// Whether the message has MESSAGE-INTEGRITY.
    pub fn has_integrity(&self) -> bool {
        self.integrity_at.is_some()
    }

    /// Whether the message has FINGERPRINT (it was checked by `parse`).
    pub fn has_fingerprint(&self) -> bool {
        matches!(self.attrs.last(), Some(Attr::Fingerprint(_)))
    }

    /// Checks MESSAGE-INTEGRITY with a key (for TURN, the long-term key).
    /// False when the message has no MESSAGE-INTEGRITY.
    pub fn check_integrity(&self, key: &[u8]) -> bool {
        let Some(at) = self.integrity_at else {
            return false;
        };
        let mut head = [0u8; HEADER];
        head.copy_from_slice(&self.raw[..HEADER]);
        let length = (at + 24 - HEADER) as u16;
        head[2..4].copy_from_slice(&length.to_be_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&head);
        ctx.update(&self.raw[HEADER..at]);
        let tag = ctx.sign();
        let got = &self.raw[at + 4..at + 24];
        // Compare in constant time.
        let mut diff = 0u8;
        for (a, b) in tag.as_ref().iter().zip(got) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// The comprehension-required attributes we do not know (types
    /// 0x0000 to 0x7FFF), for a 420 answer.
    pub fn unknown_required(&self) -> Vec<u16> {
        let mut out: Vec<u16> = self
            .attrs
            .iter()
            .filter_map(|a| match a {
                Attr::Other { kind, .. } if *kind < 0x8000 => Some(*kind),
                _ => None,
            })
            .collect();
        out.dedup();
        out
    }
}

fn text(kind: u16, value: &[u8], max: usize) -> Result<&str, Error> {
    if value.len() > max {
        return Err(Error::Attribute(kind));
    }
    std::str::from_utf8(value).map_err(|_err| Error::Attribute(kind))
}

fn fixed<const N: usize>(kind: u16, value: &[u8]) -> Result<[u8; N], Error> {
    value.try_into().map_err(|_err| Error::Attribute(kind))
}

fn family(kind: u16, value: &[u8]) -> Result<Family, Error> {
    let v: [u8; 4] = fixed(kind, value)?;
    match v[0] {
        0x01 => Ok(Family::V4),
        0x02 => Ok(Family::V6),
        _ => Err(Error::Attribute(kind)),
    }
}

fn decode<'a>(kind: u16, value: &'a [u8], transaction: &[u8; 12]) -> Result<Attr<'a>, Error> {
    Ok(match kind {
        kind::MAPPED_ADDRESS => Attr::MappedAddress(address(kind, value, None)?),
        kind::XOR_MAPPED_ADDRESS => {
            Attr::XorMappedAddress(address(kind, value, Some(transaction))?)
        }
        kind::XOR_PEER_ADDRESS => Attr::XorPeerAddress(address(kind, value, Some(transaction))?),
        kind::XOR_RELAYED_ADDRESS => {
            Attr::XorRelayedAddress(address(kind, value, Some(transaction))?)
        }
        kind::USERNAME => Attr::Username(text(kind, value, MAX_USERNAME)?),
        kind::REALM => Attr::Realm(text(kind, value, MAX_TEXT)?),
        kind::NONCE => Attr::Nonce(text(kind, value, MAX_TEXT)?),
        kind::SOFTWARE => Attr::Software(text(kind, value, MAX_TEXT)?),
        kind::ERROR_CODE => {
            if value.len() < 4 {
                return Err(Error::Attribute(kind));
            }
            let class = u16::from(value[2] & 0x07);
            let number = u16::from(value[3]);
            if !(3..=6).contains(&class) || number > 99 {
                return Err(Error::Attribute(kind));
            }
            Attr::ErrorCode {
                code: class * 100 + number,
                reason: text(kind, &value[4..], MAX_TEXT)?,
            }
        }
        kind::UNKNOWN_ATTRIBUTES => {
            if !value.len().is_multiple_of(2) {
                return Err(Error::Attribute(kind));
            }
            Attr::UnknownAttributes(
                value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect(),
            )
        }
        kind::LIFETIME => Attr::Lifetime(u32::from_be_bytes(fixed(kind, value)?)),
        kind::DATA => Attr::Data(value),
        kind::REQUESTED_TRANSPORT => Attr::RequestedTransport(fixed::<4>(kind, value)?[0]),
        kind::REQUESTED_ADDRESS_FAMILY => Attr::RequestedAddressFamily(family(kind, value)?),
        kind::ADDITIONAL_ADDRESS_FAMILY => Attr::AdditionalAddressFamily(family(kind, value)?),
        kind::CHANNEL_NUMBER => {
            let v: [u8; 4] = fixed(kind, value)?;
            Attr::ChannelNumber(u16::from_be_bytes([v[0], v[1]]))
        }
        kind::DONT_FRAGMENT => {
            if !value.is_empty() {
                return Err(Error::Attribute(kind));
            }
            Attr::DontFragment
        }
        kind::MESSAGE_INTEGRITY => Attr::MessageIntegrity(fixed(kind, value)?),
        _ => Attr::Other { kind, value },
    })
}

fn address(kind: u16, value: &[u8], xor: Option<&[u8; 12]>) -> Result<SocketAddr, Error> {
    if value.len() < 4 {
        return Err(Error::Attribute(kind));
    }
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    match (value[1], value.len()) {
        (0x01, 8) => {
            let mut ip = [value[4], value[5], value[6], value[7]];
            if xor.is_some() {
                for (b, c) in ip.iter_mut().zip(cookie) {
                    *b ^= c;
                }
            }
            Ok(SocketAddr::new(Ipv4Addr::from(ip).into(), port))
        }
        (0x02, 20) => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&value[4..20]);
            if let Some(t) = xor {
                let pad = cookie.iter().chain(t.iter());
                for (b, c) in ip.iter_mut().zip(pad) {
                    *b ^= c;
                }
            }
            Ok(SocketAddr::new(Ipv6Addr::from(ip).into(), port))
        }
        _ => Err(Error::Attribute(kind)),
    }
}

/// The FINGERPRINT value of the bytes before it.
pub fn fingerprint(bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(bytes);
    h.finalize() ^ FINGERPRINT_XOR
}

/// The long-term key of RFC 8489: MD5(username ":" realm ":" password).
/// Our usernames and passwords are ASCII, so `OpaqueString` changes
/// nothing.
pub fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(username.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

/// The 16-bit message type of a method and class.
pub fn message_type(method: u16, class: Class) -> u16 {
    let c = class.bits();
    (method & 0x000F)
        | ((method & 0x0070) << 1)
        | ((method & 0x0F80) << 2)
        | ((c & 0b01) << 4)
        | ((c & 0b10) << 7)
}

/// Makes one STUN message.
#[derive(Debug)]
pub struct Writer {
    buf: Vec<u8>,
    transaction: [u8; 12],
}

impl Writer {
    /// Starts a message.
    pub fn new(method: u16, class: Class, transaction: [u8; 12]) -> Writer {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&message_type(method, class).to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&transaction);
        Writer { buf, transaction }
    }

    fn raw(&mut self, kind: u16, value: &[u8]) {
        self.buf.extend_from_slice(&kind.to_be_bytes());
        self.buf
            .extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(value);
        let pad = (4 - value.len() % 4) % 4;
        self.buf.extend_from_slice(&[0, 0, 0][..pad]);
    }

    fn address(&mut self, kind: u16, addr: SocketAddr, xor: bool) {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut port = addr.port();
        if xor {
            port ^= (MAGIC_COOKIE >> 16) as u16;
        }
        let mut v = Vec::with_capacity(20);
        match addr.ip() {
            IpAddr::V4(ip) => {
                v.extend_from_slice(&[0, 0x01]);
                v.extend_from_slice(&port.to_be_bytes());
                let mut o = ip.octets();
                if xor {
                    for (b, c) in o.iter_mut().zip(cookie) {
                        *b ^= c;
                    }
                }
                v.extend_from_slice(&o);
            }
            IpAddr::V6(ip) => {
                v.extend_from_slice(&[0, 0x02]);
                v.extend_from_slice(&port.to_be_bytes());
                let mut o = ip.octets();
                if xor {
                    let pad = cookie.iter().chain(self.transaction.iter());
                    for (b, c) in o.iter_mut().zip(pad) {
                        *b ^= c;
                    }
                }
                v.extend_from_slice(&o);
            }
        }
        self.raw(kind, &v);
    }

    /// Adds an attribute. MESSAGE-INTEGRITY and FINGERPRINT are made by
    /// [`Writer::finish`], so they are not added here.
    pub fn add(&mut self, attr: &Attr<'_>) -> &mut Writer {
        let kind = attr.kind();
        match attr {
            Attr::MappedAddress(a) => self.address(kind, *a, false),
            Attr::XorMappedAddress(a) | Attr::XorPeerAddress(a) | Attr::XorRelayedAddress(a) => {
                self.address(kind, *a, true);
            }
            Attr::Username(s) | Attr::Realm(s) | Attr::Nonce(s) | Attr::Software(s) => {
                self.raw(kind, s.as_bytes());
            }
            Attr::ErrorCode { code, reason } => {
                let mut v = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
                v.extend_from_slice(reason.as_bytes());
                self.raw(kind, &v);
            }
            Attr::UnknownAttributes(list) => {
                let v: Vec<u8> = list.iter().flat_map(|k| k.to_be_bytes()).collect();
                self.raw(kind, &v);
            }
            Attr::Lifetime(s) => self.raw(kind, &s.to_be_bytes()),
            Attr::Data(d) => self.raw(kind, d),
            Attr::RequestedTransport(p) => self.raw(kind, &[*p, 0, 0, 0]),
            Attr::RequestedAddressFamily(f) | Attr::AdditionalAddressFamily(f) => {
                let b = match f {
                    Family::V4 => 0x01,
                    Family::V6 => 0x02,
                };
                self.raw(kind, &[b, 0, 0, 0]);
            }
            Attr::ChannelNumber(n) => {
                let b = n.to_be_bytes();
                self.raw(kind, &[b[0], b[1], 0, 0]);
            }
            Attr::DontFragment => self.raw(kind, &[]),
            Attr::MessageIntegrity(_) | Attr::Fingerprint(_) => {}
            Attr::Other { value, .. } => self.raw(kind, value),
        }
        self
    }

    fn set_length(&mut self, extra: usize) {
        let len = (self.buf.len() - HEADER + extra) as u16;
        self.buf[2..4].copy_from_slice(&len.to_be_bytes());
    }

    /// Ends the message: MESSAGE-INTEGRITY with the key if there is one,
    /// then FINGERPRINT if asked.
    pub fn finish(mut self, key: Option<&[u8]>, with_fingerprint: bool) -> Vec<u8> {
        if let Some(key) = key {
            self.set_length(24);
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
            let tag = hmac::sign(&key, &self.buf);
            self.raw(kind::MESSAGE_INTEGRITY, tag.as_ref());
        }
        if with_fingerprint {
            self.set_length(8);
            let f = fingerprint(&self.buf);
            self.raw(kind::FINGERPRINT, &f.to_be_bytes());
        }
        self.set_length(0);
        self.buf
    }
}

/// A `ChannelData` message: the channel number and the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelData<'a> {
    /// The channel number.
    pub number: u16,
    /// The data.
    pub data: &'a [u8],
}

impl<'a> ChannelData<'a> {
    /// Parses one `ChannelData` message. Padding to 4 bytes may follow the
    /// data (it must on TCP; it may on UDP), and nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::ChannelData`] when the bytes are not one good message.
    pub fn parse(bytes: &'a [u8]) -> Result<ChannelData<'a>, Error> {
        if bytes.len() < CHANNEL_HEADER {
            return Err(Error::ChannelData);
        }
        let number = u16::from_be_bytes([bytes[0], bytes[1]]);
        if !(FIRST_CHANNEL..=LAST_CHANNEL).contains(&number) {
            return Err(Error::ChannelData);
        }
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let end = CHANNEL_HEADER + len;
        if bytes.len() != end && bytes.len() != end.div_ceil(4) * 4 {
            return Err(Error::ChannelData);
        }
        Ok(ChannelData {
            number,
            data: &bytes[CHANNEL_HEADER..end],
        })
    }

    /// The bytes, padded to 4 bytes when `pad` is set (always on TCP).
    pub fn to_bytes(&self, pad: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(CHANNEL_HEADER + self.data.len() + 3);
        v.extend_from_slice(&self.number.to_be_bytes());
        v.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        v.extend_from_slice(self.data);
        if pad {
            v.resize(v.len().div_ceil(4) * 4, 0);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_types_match_rfc_values() {
        assert_eq!(message_type(method::BINDING, Class::Request), 0x0001);
        assert_eq!(message_type(method::BINDING, Class::Success), 0x0101);
        assert_eq!(message_type(method::ALLOCATE, Class::Error), 0x0113);
        assert_eq!(message_type(method::SEND, Class::Indication), 0x0016);
        assert_eq!(message_type(method::DATA, Class::Indication), 0x0017);
    }

    #[test]
    fn a_message_goes_round() {
        let t = [7u8; 12];
        let mut w = Writer::new(method::ALLOCATE, Class::Request, t);
        w.add(&Attr::RequestedTransport(UDP))
            .add(&Attr::XorPeerAddress("[2001:db8::1]:9".parse().unwrap()))
            .add(&Attr::Username("u"));
        let bytes = w.finish(Some(b"key"), true);
        let m = Message::parse(&bytes).unwrap();
        assert_eq!(m.method, method::ALLOCATE);
        assert_eq!(m.class, Class::Request);
        assert_eq!(m.peers(), vec!["[2001:db8::1]:9".parse().unwrap()]);
        assert!(m.check_integrity(b"key"));
        assert!(!m.check_integrity(b"other"));
        assert!(m.has_fingerprint());
    }
}
