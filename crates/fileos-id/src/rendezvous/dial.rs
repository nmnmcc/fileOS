// SPDX-License-Identifier: AGPL-3.0-only

//! The steps of one try to connect through signaling, for the end that
//! dials (a browser or a node), and helpers for the node that answers.
//! Sans-IO.

use fileos_core::{Bytes, Error, PublicKey, SecretKey};

use super::{
    MAX_SIGNAL_BYTES, Refusal, Request, Response, SIGNAL_TIMEOUT, SignalPayload, TurnCreds,
};
use crate::fingerprint::FingerprintProof;

/// What a [`Dial`] gives to the code that makes the WebRTC connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialEvent {
    /// The answer of the node. Its proof is checked: it is signed by the
    /// node that was dialed, is good now, is for the fingerprint in the SDP,
    /// and is bound to the ICE user name of the SDP.
    Answer {
        sdp: String,
        proof: FingerprintProof,
    },
    /// One more ICE candidate of the node (an empty one: there are no
    /// more).
    Candidate(String),
    /// STUN and TURN servers that the node gives for this try.
    Ice {
        stun: Vec<String>,
        turn: Vec<TurnCreds>,
    },
    /// The dial has ended. No more events come.
    Ended(DialEnd),
}

/// Why a [`Dial`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialEnd {
    /// The node answered, and no more replies can come: the last signal
    /// was sent [`SIGNAL_TIMEOUT`] ago.
    Done,
    /// The node is not attached to the rendezvous node, or went away.
    Gone,
    /// The rendezvous node said no.
    Refused(Refusal),
    /// No answer came in [`SIGNAL_TIMEOUT`] after the last signal.
    TimedOut,
}

/// One try to connect to the node `to` through a rendezvous node.
///
/// 1. [`new`](Self::new) with the SDP offer; send what
///    [`requests`](Self::requests) gives on the connection to the
///    rendezvous node.
/// 2. Give every message from the rendezvous node to
///    [`answer`](Self::answer), and call [`tick`](Self::tick) from time to
///    time. Send more of your own candidates with
///    [`signal`](Self::signal).
/// 3. [`DialEvent::Answer`] comes once, with a proof that is checked;
///    candidates may come before and after it.
/// 4. The dial ends on [`Response::Gone`], on a refusal, or when no more
///    replies can come.
///
/// A dial has its own nonce. A rendezvous node does not say which signal a
/// refusal or [`Response::Gone`] is for, so a connection carries one dial
/// at a time (or the host gives those to every dial on it).
#[derive(Debug)]
pub struct Dial {
    to: PublicKey,
    nonce: u64,
    out: Vec<Request>,
    /// When the last signal was made, plus [`SIGNAL_TIMEOUT`]: after this
    /// time the rendezvous node gives no more replies.
    deadline: u64,
    /// The connection the answer came from.
    answered: Option<u64>,
    ended: Option<DialEnd>,
}

impl Dial {
    /// A dial to the node `to`, with the nonce `nonce` (new and random for
    /// each dial), and the offer `offer`, at the time `now`.
    ///
    /// # Errors
    ///
    /// When `offer` is not a [`SignalPayload::Offer`], or is too big.
    pub fn new(to: PublicKey, nonce: u64, offer: &SignalPayload, now: u64) -> Result<Self, Error> {
        if !matches!(offer, SignalPayload::Offer { .. }) {
            return Err(Error::invalid("a dial starts with an offer".into()));
        }
        let mut dial = Self {
            to,
            nonce,
            out: Vec::new(),
            deadline: 0,
            answered: None,
            ended: None,
        };
        dial.push(offer, now)?;
        Ok(dial)
    }

    fn push(&mut self, payload: &SignalPayload, now: u64) -> Result<(), Error> {
        self.out
            .push(Request::signal(self.to, self.nonce, payload)?);
        self.deadline = now.saturating_add(SIGNAL_TIMEOUT);
        Ok(())
    }

    /// The node this dial is for.
    pub fn to(&self) -> PublicKey {
        self.to
    }

    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// The time after which no more replies can come, unless more signals
    /// are sent.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    /// The node answered, with a proof that checks.
    pub fn is_answered(&self) -> bool {
        self.answered.is_some()
    }

    /// Why the dial ended, when it has.
    pub fn ended(&self) -> Option<DialEnd> {
        self.ended
    }

    /// Sends one more signal: a candidate of this end, or servers.
    ///
    /// # Errors
    ///
    /// When the dial has ended, the payload is an offer or an answer, or it
    /// is too big.
    pub fn signal(&mut self, payload: &SignalPayload, now: u64) -> Result<(), Error> {
        if self.ended.is_some() {
            return Err(Error::invalid("the dial has ended".into()));
        }
        if matches!(
            payload,
            SignalPayload::Offer { .. } | SignalPayload::Answer { .. }
        ) {
            return Err(Error::invalid(
                "a dial sends only one offer: make a new dial".into(),
            ));
        }
        self.push(payload, now)
    }

    /// The requests to send now, in order.
    pub fn requests(&mut self) -> Vec<Request> {
        std::mem::take(&mut self.out)
    }

    fn end(&mut self, why: DialEnd) -> DialEvent {
        self.out.clear();
        self.ended = Some(why);
        DialEvent::Ended(why)
    }

    /// Ends the dial when its time is over at `now`.
    pub fn tick(&mut self, now: u64) -> Option<DialEvent> {
        if self.ended.is_some() || now < self.deadline {
            return None;
        }
        Some(self.end(if self.answered.is_some() {
            DialEnd::Done
        } else {
            DialEnd::TimedOut
        }))
    }

    /// Takes a message from the rendezvous node, at the time `now`. Gives
    /// what it means for the dial, or `None` when it is not for this dial.
    ///
    /// # Errors
    ///
    /// When it is a signal for this dial that is thrown away: an answer
    /// whose proof does not check, is of another node, or is not bound to
    /// the ICE user name of the answer; a second answer; a payload from
    /// another connection than the answer; or bytes that are not a payload.
    /// The dial goes on: a good answer may still come.
    pub fn answer(&mut self, response: Response, now: u64) -> Result<Option<DialEvent>, Error> {
        if self.ended.is_some() {
            return Ok(None);
        }
        if let Some(end) = self.tick(now) {
            return Ok(Some(end));
        }
        let (from, payload) = match response {
            Response::Gone => return Ok(Some(self.end(DialEnd::Gone))),
            Response::Refused(refusal) => return Ok(Some(self.end(DialEnd::Refused(refusal)))),
            Response::Signal {
                from,
                nonce,
                payload,
            } if nonce == self.nonce => (from, payload),
            _ => return Ok(None),
        };
        if self.answered.is_some_and(|a| a != from) {
            return Err(Error::invalid(
                "a signal from another connection than the answer".into(),
            ));
        }
        match SignalPayload::from_bytes(&payload.0)? {
            SignalPayload::Offer { .. } => {
                Err(Error::invalid("an offer in reply to a dial".into()))
            }
            answer @ SignalPayload::Answer { .. } => {
                if self.answered.is_some() {
                    return Err(Error::invalid("a second answer".into()));
                }
                // An answer has a proof bound to its ICE user name, or it
                // does not check.
                if answer.check(now)? != Some(self.to) {
                    return Err(Error::invalid(
                        "an answer proved by another node than the one dialed".into(),
                    ));
                }
                let SignalPayload::Answer { sdp, proof } = answer else {
                    unreachable!("matched above");
                };
                self.answered = Some(from);
                Ok(Some(DialEvent::Answer { sdp, proof }))
            }
            SignalPayload::Candidate(candidate) => Ok(Some(DialEvent::Candidate(candidate))),
            SignalPayload::Ice { stun, turn } => Ok(Some(DialEvent::Ice { stun, turn })),
        }
    }
}

/// The value of the first `a=ice-ufrag` line of an SDP.
pub fn ice_ufrag(sdp: &str) -> Option<&str> {
    sdp.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("a=ice-ufrag:"))
}

impl SignalPayload {
    /// The answer of the node with the key `key`: the SDP answer `sdp`,
    /// with a proof that `sha256` is the fingerprint of its DTLS
    /// certificate, bound to the ICE user name of `sdp`, good until
    /// `expires`.
    ///
    /// # Errors
    ///
    /// When the SDP has no good ICE user name, or does not go with the
    /// proof (see [`FingerprintProof::check_sdp`]).
    pub fn answer(
        key: &SecretKey,
        sdp: String,
        sha256: [u8; 32],
        expires: u64,
    ) -> Result<Self, Error> {
        let ufrag = ice_ufrag(&sdp)
            .ok_or_else(|| Error::invalid("the SDP has no ICE user name".into()))?
            .to_string();
        let proof = FingerprintProof::sign(key, sha256, Some(ufrag), expires)?;
        proof.check_sdp(&sdp)?;
        Ok(SignalPayload::Answer { sdp, proof })
    }

    fn to_signal_bytes(&self) -> Result<Bytes, Error> {
        let bytes = self.to_bytes();
        if bytes.len() > MAX_SIGNAL_BYTES {
            return Err(Error::invalid(format!(
                "a signal has at most {MAX_SIGNAL_BYTES} bytes"
            )));
        }
        Ok(Bytes(bytes))
    }
}

impl Request {
    /// A signal to the node `to`.
    ///
    /// # Errors
    ///
    /// When the payload is over [`MAX_SIGNAL_BYTES`].
    pub fn signal(to: PublicKey, nonce: u64, payload: &SignalPayload) -> Result<Self, Error> {
        Ok(Request::Signal {
            to,
            nonce,
            payload: payload.to_signal_bytes()?,
        })
    }

    /// The reply of an attached node to the signal that came from the
    /// connection `to` with the nonce `nonce` (the `from` and `nonce` of
    /// [`Response::Signal`]).
    ///
    /// # Errors
    ///
    /// When the payload is over [`MAX_SIGNAL_BYTES`].
    pub fn reply(to: u64, nonce: u64, payload: &SignalPayload) -> Result<Self, Error> {
        Ok(Request::Reply {
            to,
            nonce,
            payload: payload.to_signal_bytes()?,
        })
    }
}
