// SPDX-License-Identifier: AGPL-3.0-only

//! The messages of channel 0: the hello and the close.
//!
//! | Kind | Message     | Fields                                  |
//! | ---- | ----------- | --------------------------------------- |
//! | 1    | `Challenge` | 32 random bytes                         |
//! | 2    | `Hello`     | the kind of proof (0 for none), a proof |
//! | 3    | `Welcome`   | nothing                                 |
//! | 4    | `Close`     | code (`u16`), reason (text)             |
//!
//! A node or device proof is the key (32 bytes) and the ed25519 signature
//! (64 bytes). A session proof is the token (text), the key as a JWK (text)
//! and the signature (bytes). The rules of the hello are in the docs of the
//! crate.

use fileos_core::{PublicKey, SecretKey, Signature};

use crate::codec::{Reader, WireError, Writer, frame_size};

/// A message on [`crate::CONTROL`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Control {
    /// 32 new random bytes that the other end signs in its next hello.
    Challenge([u8; 32]),
    /// Who this end is. `None` is nobody yet (a page that has not signed
    /// in).
    Hello(Option<Proof>),
    /// The last hello of the other end was taken.
    Welcome,
    /// The line is closing, with a code from [`close`] and a reason for
    /// people.
    Close { code: u16, reason: String },
}

/// The codes of [`Control::Close`].
pub mod close {
    /// The work is done; nothing went wrong.
    pub const DONE: u16 = 0;
    /// The other end broke the rules of the line, such as a message that
    /// could not be read.
    pub const PROTOCOL: u16 = 1;
    /// The hello proof is not good.
    pub const BAD_PROOF: u16 = 2;
    /// The proof is good, but this end does not let it in: for example, the
    /// device was taken back or the account is off.
    pub const DENIED: u16 = 3;
    /// No hello came in time.
    pub const TOO_SLOW: u16 = 4;
    /// This end is stopping.
    pub const GOING_AWAY: u16 = 5;
    /// This end has too much work now; try again later.
    pub const BUSY: u16 = 6;
}

/// What a hello says this end is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A server node of the authority, by its node key.
    Node = 1,
    /// A device of an account, by its device key.
    Device = 2,
    /// A sign-in session in a browser, by the key its token is bound to.
    Session = 3,
}

/// The proof in a hello.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Proof {
    /// A node key signed the hello bytes.
    Node { key: PublicKey, sig: Signature },
    /// A device key signed the hello bytes.
    Device { key: PublicKey, sig: Signature },
    /// The key that `token` is bound to signed the hello bytes. `jwk` is
    /// that key (P-256 or Ed25519, as for `DPoP`), and `sig` is its raw
    /// signature, as `WebCrypto` gives it.
    Session {
        token: String,
        jwk: String,
        sig: Vec<u8>,
    },
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node { key, .. } => write!(f, "Proof::Node({key})"),
            Self::Device { key, .. } => write!(f, "Proof::Device({key})"),
            // Never the token itself: it would end up in logs.
            Self::Session { jwk, .. } => write!(f, "Proof::Session({jwk})"),
        }
    }
}

/// The most bytes of a session token in a hello.
pub const MAX_TOKEN: usize = 4096;
/// The most bytes of a JWK in a hello.
pub const MAX_JWK: usize = 1024;
/// The most bytes of a session signature in a hello.
pub const MAX_SIG: usize = 256;
/// The most bytes of the reason in a close.
pub const MAX_REASON: usize = 1024;

const CONTEXT: &[u8] = b"fileOS 2026 line hello\0";

/// The two ends of a line, by the SHA-256 fingerprints of their DTLS
/// certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    /// The fingerprint of this end.
    pub local: [u8; 32],
    /// The fingerprint of the other end, which the DTLS handshake checked.
    pub remote: [u8; 32],
}

impl Line {
    /// The bytes this end signs for a hello of `kind`, with the newest
    /// challenge of the other end.
    pub fn to_sign(&self, kind: Kind, challenge: &[u8; 32]) -> Vec<u8> {
        hello_bytes(kind, &self.local, &self.remote, challenge)
    }

    /// The bytes the other end signed for a hello of `kind`, with the
    /// newest challenge of this end.
    pub fn to_check(&self, kind: Kind, challenge: &[u8; 32]) -> Vec<u8> {
        hello_bytes(kind, &self.remote, &self.local, challenge)
    }
}

/// `CONTEXT || kind || from || to || challenge`: the end that signs, the end
/// that checks, and the challenge of the end that checks.
fn hello_bytes(kind: Kind, from: &[u8; 32], to: &[u8; 32], challenge: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTEXT.len() + 1 + 96);
    out.extend_from_slice(CONTEXT);
    out.push(kind as u8);
    out.extend_from_slice(from);
    out.extend_from_slice(to);
    out.extend_from_slice(challenge);
    out
}

impl Proof {
    /// A node proof for this end of `line`, over the other end's newest
    /// `challenge`.
    pub fn node(key: &SecretKey, line: &Line, challenge: &[u8; 32]) -> Self {
        Self::Node {
            key: key.public(),
            sig: key.sign(&line.to_sign(Kind::Node, challenge)),
        }
    }

    /// A device proof for this end of `line`, over the other end's newest
    /// `challenge`.
    pub fn device(key: &SecretKey, line: &Line, challenge: &[u8; 32]) -> Self {
        Self::Device {
            key: key.public(),
            sig: key.sign(&line.to_sign(Kind::Device, challenge)),
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Self::Node { .. } => Kind::Node,
            Self::Device { .. } => Kind::Device,
            Self::Session { .. } => Kind::Session,
        }
    }

    /// Checks a node or device proof that came over `line`, against the
    /// newest `challenge` this end sent. Gives the key that is proved.
    ///
    /// The caller still checks what the key may do (that the node is a
    /// node of the authority, that the device is not taken back), and sends
    /// a new challenge before the next hello.
    ///
    /// # Errors
    ///
    /// [`WireError::BadProof`] when the signature is not good, when the two
    /// ends have the same fingerprint, or for a session proof, which the
    /// authority checks with `fileos-auth` over [`Line::to_check`].
    pub fn check_key(&self, line: &Line, challenge: &[u8; 32]) -> Result<PublicKey, WireError> {
        if line.local == line.remote {
            return Err(WireError::BadProof(
                "the two ends have the same fingerprint",
            ));
        }
        let (key, sig) = match self {
            Self::Node { key, sig } | Self::Device { key, sig } => (key, sig),
            Self::Session { .. } => {
                return Err(WireError::BadProof("a session is checked by the authority"));
            }
        };
        if key.verify(&line.to_check(self.kind(), challenge), sig) {
            Ok(*key)
        } else {
            Err(WireError::BadProof("the signature"))
        }
    }

    fn check(&self) -> Result<(), WireError> {
        if let Self::Session { token, jwk, sig } = self {
            for (what, len, max) in [
                ("a session token", token.len(), MAX_TOKEN),
                ("a JWK", jwk.len(), MAX_JWK),
                ("a session signature", sig.len(), MAX_SIG),
            ] {
                if len > max {
                    return Err(WireError::TooLarge { what, len, max });
                }
            }
            if token.is_empty() || jwk.is_empty() || sig.is_empty() {
                return Err(WireError::Bad("a session proof"));
            }
        }
        Ok(())
    }
}

const CHALLENGE: u8 = 1;
const HELLO: u8 = 2;
const WELCOME: u8 = 3;
const CLOSE: u8 = 4;

impl Control {
    /// Writes the message to the end of `out`.
    ///
    /// # Errors
    ///
    /// When a part is larger than it may be. Then `out` is as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let result = self.check().and_then(|()| self.write(&mut Writer(out)));
        let result = result.and_then(|()| frame_size(out.len() - start));
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    /// Reads one message: all of `bytes`.
    ///
    /// # Errors
    ///
    /// When the bytes are not one good message.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        frame_size(bytes.len())?;
        let mut r = Reader::new(bytes);
        let message = match r.u8()? {
            CHALLENGE => Self::Challenge(r.array()?),
            HELLO => Self::Hello(match r.u8()? {
                0 => None,
                1 => Some(Proof::Node {
                    key: PublicKey(r.array()?),
                    sig: Signature(r.array()?),
                }),
                2 => Some(Proof::Device {
                    key: PublicKey(r.array()?),
                    sig: Signature(r.array()?),
                }),
                3 => Some(Proof::Session {
                    token: r.text("a session token")?.to_owned(),
                    jwk: r.text("a JWK")?.to_owned(),
                    sig: r.bytes()?.to_vec(),
                }),
                _ => return Err(WireError::Bad("the kind of proof")),
            }),
            WELCOME => Self::Welcome,
            CLOSE => Self::Close {
                code: r.u16()?,
                reason: r.text("the reason")?.to_owned(),
            },
            kind => return Err(WireError::UnknownKind(kind)),
        };
        r.end()?;
        message.check()?;
        Ok(message)
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), WireError> {
        match self {
            Self::Challenge(nonce) => {
                w.u8(CHALLENGE);
                w.raw(nonce);
            }
            Self::Hello(proof) => {
                w.u8(HELLO);
                match proof {
                    None => w.u8(0),
                    Some(proof) => {
                        w.u8(proof.kind() as u8);
                        match proof {
                            Proof::Node { key, sig } | Proof::Device { key, sig } => {
                                w.raw(&key.0);
                                w.raw(&sig.0);
                            }
                            Proof::Session { token, jwk, sig } => {
                                w.bytes("a session token", token.as_bytes())?;
                                w.bytes("a JWK", jwk.as_bytes())?;
                                w.bytes("a session signature", sig)?;
                            }
                        }
                    }
                }
            }
            Self::Welcome => w.u8(WELCOME),
            Self::Close { code, reason } => {
                w.u8(CLOSE);
                w.u16(*code);
                w.bytes("the reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn check(&self) -> Result<(), WireError> {
        match self {
            Self::Hello(Some(proof)) => proof.check(),
            Self::Close { reason, .. } if reason.len() > MAX_REASON => Err(WireError::TooLarge {
                what: "the reason",
                len: reason.len(),
                max: MAX_REASON,
            }),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [0xaa; 32];
    const B: [u8; 32] = [0xbb; 32];

    /// The line as each end sees it.
    fn ends() -> (Line, Line) {
        (
            Line {
                local: A,
                remote: B,
            },
            Line {
                local: B,
                remote: A,
            },
        )
    }

    fn round_trip(message: &Control) {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        assert_eq!(&Control::decode(&bytes).unwrap(), message);
    }

    #[test]
    fn a_device_proves_itself_over_the_line() {
        let (page, authority) = ends();
        let device = SecretKey::from_seed(&[1; 32]);
        let challenge = [7; 32];
        let proof = Proof::device(&device, &page, &challenge);
        round_trip(&Control::Hello(Some(proof.clone())));
        assert_eq!(
            proof.check_key(&authority, &challenge).unwrap(),
            device.public()
        );
    }

    #[test]
    fn a_proof_is_bound_to_the_line_and_the_challenge() {
        const SIGNATURE: WireError = WireError::BadProof("the signature");
        let (page, authority) = ends();
        let device = SecretKey::from_seed(&[1; 32]);
        let proof = Proof::device(&device, &page, &[7; 32]);

        // An old challenge: a hello that is sent again is refused.
        assert_eq!(proof.check_key(&authority, &[8; 32]), Err(SIGNATURE));
        // Another line, where a man in the middle has another fingerprint.
        let other = Line {
            local: B,
            remote: [0xcc; 32],
        };
        assert_eq!(proof.check_key(&other, &[7; 32]), Err(SIGNATURE));
        // Sent back to the end that made it.
        assert_eq!(proof.check_key(&page, &[7; 32]), Err(SIGNATURE));
        // A device proof is not a node proof.
        let Proof::Device { key, sig } = proof else {
            unreachable!()
        };
        let as_node = Proof::Node { key, sig };
        assert_eq!(as_node.check_key(&authority, &[7; 32]), Err(SIGNATURE));
        // Both ends with the same fingerprint.
        let same = Line {
            local: A,
            remote: A,
        };
        let proof = Proof::node(&device, &same, &[7; 32]);
        assert!(matches!(
            proof.check_key(&same, &[7; 32]),
            Err(WireError::BadProof(_))
        ));
    }

    #[test]
    fn a_session_proof_is_left_to_the_authority() {
        let (page, authority) = ends();
        let challenge = [9; 32];
        assert_eq!(
            page.to_sign(Kind::Session, &challenge),
            authority.to_check(Kind::Session, &challenge)
        );
        let proof = Proof::Session {
            token: "token".into(),
            jwk: r#"{"kty":"OKP","crv":"Ed25519","x":"AA"}"#.into(),
            sig: vec![1; 64],
        };
        round_trip(&Control::Hello(Some(proof.clone())));
        assert!(matches!(
            proof.check_key(&authority, &challenge),
            Err(WireError::BadProof(_))
        ));
        assert!(!format!("{proof:?}").contains("token"));
    }

    #[test]
    fn every_control_message_round_trips() {
        let key = SecretKey::from_seed(&[2; 32]);
        for message in [
            Control::Challenge([3; 32]),
            Control::Hello(None),
            Control::Hello(Some(Proof::node(&key, &ends().0, &[4; 32]))),
            Control::Welcome,
            Control::Close {
                code: close::DENIED,
                reason: "the device was taken back".into(),
            },
        ] {
            round_trip(&message);
        }
    }

    #[test]
    fn parts_over_their_limits_are_refused() {
        let too_large = [
            Control::Close {
                code: close::DONE,
                reason: "x".repeat(MAX_REASON + 1),
            },
            Control::Hello(Some(Proof::Session {
                token: "t".repeat(MAX_TOKEN + 1),
                jwk: "{}".into(),
                sig: vec![1],
            })),
            Control::Hello(Some(Proof::Session {
                token: "t".into(),
                jwk: "{}".into(),
                sig: vec![1; MAX_SIG + 1],
            })),
        ];
        for message in too_large {
            let mut out = Vec::new();
            message.encode(&mut out).unwrap_err();
            assert_eq!(out, []);
            message.write(&mut Writer(&mut out)).unwrap();
            Control::decode(&out).unwrap_err();
        }
        assert_eq!(
            Control::decode(&[HELLO, 9]),
            Err(WireError::Bad("the kind of proof"))
        );
        assert_eq!(Control::decode(&[WELCOME, 0]), Err(WireError::Extra));
        assert_eq!(Control::decode(&[0x7f]), Err(WireError::UnknownKind(0x7f)));
    }
}
