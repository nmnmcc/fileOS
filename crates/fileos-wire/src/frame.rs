// SPDX-License-Identifier: AGPL-3.0-only

//! The frames of an HTTP exchange.
//!
//! A frame is one kind byte, then its fields:
//!
//! | Kind | Frame    | Fields                                                                     |
//! | ---- | -------- | -------------------------------------------------------------------------- |
//! | 1    | `Head`   | method, target, service (0, or 1 and the name), headers                    |
//! | 2    | `Status` | code (`u16`), reason, headers                                              |
//! | 3    | `Body`   | the rest of the frame                                                      |
//! | 4    | `End`    | nothing                                                                    |
//! | 5    | `Abort`  | code (`u16`)                                                               |
//! | 6    | `Credit` | bytes (`u32`)                                                              |
//!
//! Headers are a count (`u16`), then for each one its name (text) and its
//! value (bytes). Texts and bytes are a `u16` length and the bytes.

use crate::codec::{Reader, WireError, Writer, frame_size};
use crate::{MAX_CHUNK, MAX_FRAME};

/// One frame of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame {
    /// The start of a request.
    Head {
        /// Such as `GET`.
        method: String,
        /// The path and query, such as `/photos?page=2`, as the browser
        /// sent it.
        target: String,
        /// The fileOS app or outside service the request is for, by name.
        /// `None` is the kernel.
        service: Option<String>,
        /// The headers in their order, as they are.
        headers: Vec<(String, Vec<u8>)>,
    },
    /// The start of an answer.
    Status {
        code: u16,
        reason: String,
        /// The headers in their order, as they are.
        headers: Vec<(String, Vec<u8>)>,
    },
    /// Body bytes: at most [`MAX_CHUNK`]. They take credit.
    Body(Vec<u8>),
    /// The body is done.
    End,
    /// The exchange stops here, with a code from [`abort`].
    Abort { code: u16 },
    /// The other end may send this many more bytes of body.
    Credit(u32),
}

/// The codes of [`Frame::Abort`].
pub mod abort {
    /// The end that sent it does not want the exchange any more.
    pub const CANCELLED: u16 = 1;
    /// The other end broke the rules of the exchange.
    pub const PROTOCOL: u16 = 2;
    /// The fileOS app or outside service stopped in the middle.
    pub const UPSTREAM: u16 = 3;
    /// The end that sent it is going away.
    pub const GOING_AWAY: u16 = 4;
}

const HEAD: u8 = 1;
const STATUS: u8 = 2;
const BODY: u8 = 3;
const END: u8 = 4;
const ABORT: u8 = 5;
const CREDIT: u8 = 6;

impl Frame {
    /// Writes the frame to the end of `out`.
    ///
    /// # Errors
    ///
    /// When the frame breaks a rule that [`Frame::decode`] checks, such as a
    /// body over [`MAX_CHUNK`] or a header value with a line break. Then
    /// `out` is as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let result = self.check().and_then(|()| self.write(&mut Writer(out)));
        let result = result.and_then(|()| frame_size(out.len() - start));
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    /// Reads one frame: all of `bytes`.
    ///
    /// # Errors
    ///
    /// When the bytes are not one good frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        frame_size(bytes.len())?;
        let mut r = Reader::new(bytes);
        let frame = match r.u8()? {
            HEAD => {
                let method = r.text("the method")?.to_owned();
                let target = r.text("the target")?.to_owned();
                let service = match r.u8()? {
                    0 => None,
                    1 => Some(r.text("the service")?.to_owned()),
                    _ => return Err(WireError::Bad("the service")),
                };
                let headers = read_headers(&mut r)?;
                Self::Head {
                    method,
                    target,
                    service,
                    headers,
                }
            }
            STATUS => {
                let code = r.u16()?;
                let reason = r.text("the reason")?.to_owned();
                let headers = read_headers(&mut r)?;
                Self::Status {
                    code,
                    reason,
                    headers,
                }
            }
            BODY => Self::Body(r.rest().to_vec()),
            END => Self::End,
            ABORT => Self::Abort { code: r.u16()? },
            CREDIT => Self::Credit(r.u32()?),
            kind => return Err(WireError::UnknownKind(kind)),
        };
        r.end()?;
        frame.check()?;
        Ok(frame)
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), WireError> {
        match self {
            Self::Head {
                method,
                target,
                service,
                headers,
            } => {
                w.u8(HEAD);
                w.bytes("the method", method.as_bytes())?;
                w.bytes("the target", target.as_bytes())?;
                match service {
                    None => w.u8(0),
                    Some(name) => {
                        w.u8(1);
                        w.bytes("the service", name.as_bytes())?;
                    }
                }
                write_headers(w, headers)?;
            }
            Self::Status {
                code,
                reason,
                headers,
            } => {
                w.u8(STATUS);
                w.u16(*code);
                w.bytes("the reason", reason.as_bytes())?;
                write_headers(w, headers)?;
            }
            Self::Body(data) => {
                w.u8(BODY);
                w.raw(data);
            }
            Self::End => w.u8(END),
            Self::Abort { code } => {
                w.u8(ABORT);
                w.u16(*code);
            }
            Self::Credit(bytes) => {
                w.u8(CREDIT);
                w.u32(*bytes);
            }
        }
        Ok(())
    }

    /// The rules for the values in a frame, the same for both ends. They
    /// keep anything that would change the meaning of HTTP/1 upstream (line
    /// breaks, spaces in a target) off the line.
    fn check(&self) -> Result<(), WireError> {
        match self {
            Self::Head {
                method,
                target,
                service,
                headers,
            } => {
                if !is_token(method) {
                    return Err(WireError::Bad("the method"));
                }
                if !is_visible(target) {
                    return Err(WireError::Bad("the target"));
                }
                if service.as_deref().is_some_and(|name| !is_visible(name)) {
                    return Err(WireError::Bad("the service"));
                }
                check_headers(headers)
            }
            Self::Status {
                code,
                reason,
                headers,
            } => {
                if !(100..=999).contains(code) {
                    return Err(WireError::Bad("the status code"));
                }
                if reason.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                    return Err(WireError::Bad("the reason"));
                }
                check_headers(headers)
            }
            Self::Body(data) if data.len() > MAX_CHUNK => Err(WireError::TooLarge {
                what: "a body frame",
                len: data.len(),
                max: MAX_CHUNK,
            }),
            Self::Body(_) | Self::End | Self::Abort { .. } | Self::Credit(_) => Ok(()),
        }
    }
}

fn write_headers(w: &mut Writer<'_>, headers: &[(String, Vec<u8>)]) -> Result<(), WireError> {
    let count = u16::try_from(headers.len()).map_err(|_e| WireError::TooLarge {
        what: "the list of headers",
        len: headers.len(),
        max: usize::from(u16::MAX),
    })?;
    w.u16(count);
    for (name, value) in headers {
        w.bytes("a header name", name.as_bytes())?;
        w.bytes("a header value", value)?;
    }
    Ok(())
}

fn read_headers(r: &mut Reader<'_>) -> Result<Vec<(String, Vec<u8>)>, WireError> {
    let count = r.u16()?;
    // Every header takes at least 4 bytes, so a frame cannot ask for more
    // room than this.
    let mut headers = Vec::with_capacity(usize::from(count).min(MAX_FRAME / 4));
    for _ in 0..count {
        let name = r.text("a header name")?.to_owned();
        let value = r.bytes()?.to_vec();
        headers.push((name, value));
    }
    Ok(headers)
}

fn check_headers(headers: &[(String, Vec<u8>)]) -> Result<(), WireError> {
    for (name, value) in headers {
        if !is_token(name) {
            return Err(WireError::Bad("a header name"));
        }
        if value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(WireError::Bad("a header value"));
        }
    }
    Ok(())
}

/// A token of RFC 9110: what methods and header names are made of.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Visible ASCII with no spaces, as a request target is on the line.
fn is_visible(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: &Frame) -> Vec<u8> {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes).unwrap();
        assert_eq!(&Frame::decode(&bytes).unwrap(), frame);
        bytes
    }

    #[test]
    fn a_body_chunk_over_16_kib_is_refused() {
        round_trip(&Frame::Body(vec![7; MAX_CHUNK]));

        let mut out = vec![9];
        let error = Frame::Body(vec![7; MAX_CHUNK + 1])
            .encode(&mut out)
            .unwrap_err();
        assert!(matches!(error, WireError::TooLarge { .. }), "{error}");
        assert_eq!(out, [9], "a frame that is refused leaves nothing behind");

        let mut bytes = vec![BODY];
        bytes.extend(vec![7; MAX_CHUNK + 1]);
        assert!(matches!(
            Frame::decode(&bytes),
            Err(WireError::TooLarge { .. })
        ));
    }

    #[test]
    fn several_set_cookie_lines_stay_apart() {
        let frame = Frame::Status {
            code: 200,
            reason: "OK".into(),
            headers: vec![
                ("Set-Cookie".into(), b"a=1; Path=/".to_vec()),
                ("Content-Type".into(), b"text/html".to_vec()),
                (
                    "Set-Cookie".into(),
                    b"b=2; Expires=Wed, 09 Jun 2027 10:18:14 GMT".to_vec(),
                ),
            ],
        };
        let bytes = round_trip(&frame);
        let Frame::Status { headers, .. } = Frame::decode(&bytes).unwrap() else {
            panic!("not a status");
        };
        let cookies: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name == "Set-Cookie")
            .map(|(_, value)| value.as_slice())
            .collect();
        assert_eq!(
            cookies,
            [
                b"a=1; Path=/".as_slice(),
                b"b=2; Expires=Wed, 09 Jun 2027 10:18:14 GMT"
            ]
        );
        assert_eq!(headers[1].0, "Content-Type", "the order is kept");
    }

    #[test]
    fn line_breaks_and_bad_names_are_refused_both_ways() {
        let bad = [
            Frame::Head {
                method: "GET".into(),
                target: "/a".into(),
                service: None,
                headers: vec![("X".into(), b"1\r\nEvil: 2".to_vec())],
            },
            Frame::Head {
                method: "GET".into(),
                target: "/a b".into(),
                service: None,
                headers: vec![],
            },
            Frame::Head {
                method: "G T".into(),
                target: "/".into(),
                service: None,
                headers: vec![],
            },
            Frame::Head {
                method: "GET".into(),
                target: "/".into(),
                service: Some(String::new()),
                headers: vec![],
            },
            Frame::Head {
                method: "GET".into(),
                target: "/".into(),
                service: None,
                headers: vec![("Bad Name".into(), b"x".to_vec())],
            },
            Frame::Status {
                code: 99,
                reason: "Low".into(),
                headers: vec![],
            },
            Frame::Status {
                code: 200,
                reason: "O\nK".into(),
                headers: vec![],
            },
        ];
        for frame in bad {
            let mut out = Vec::new();
            frame.encode(&mut out).expect_err(&format!("{frame:?}"));
            assert_eq!(out, []);
            // Write it by hand, as a bad other end would, and read it.
            frame.write(&mut Writer(&mut out)).unwrap();
            Frame::decode(&out).expect_err(&format!("{frame:?}"));
        }
    }

    #[test]
    fn a_head_too_large_for_one_frame_is_refused() {
        let frame = Frame::Head {
            method: "GET".into(),
            target: "/".into(),
            service: None,
            headers: vec![("Cookie".into(), vec![b'a'; 40_000]); 2],
        };
        let mut out = Vec::new();
        assert!(matches!(
            frame.encode(&mut out),
            Err(WireError::TooLarge {
                what: "a frame",
                ..
            })
        ));
        assert_eq!(out, []);
    }
}
