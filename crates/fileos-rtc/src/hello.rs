// SPDX-License-Identifier: AGPL-3.0-only

//! The hello gate on channel 0 (CONTROL) of every line.
//!
//! DTLS proves which certificate is at the other end. The hello proves who
//! is behind it: a node key, a device key, or a sign-in session (see
//! `fileos-wire`). Until the hello of the other end is taken, nothing it
//! sends on another channel goes up: it is held, up to a limit, and given
//! after [`Conns::admit`](crate::Conns::admit), or right after
//! [`Out::Anonymous`](crate::Out::Anonymous) when the policy lets in a hello
//! with no proof.
//!
//! 1. When channel 0 opens, this end sends `Control::Challenge`.
//! 2. When a challenge comes, this end answers with its own node hello,
//!    bound to the fingerprints of the line and that challenge.
//! 3. A hello of the other end is checked here (the signature over the
//!    line and the newest challenge of this end), then the upper layer is
//!    asked: it lets in only a key it already knows, never a key just
//!    because the same message has it. On a node line (one where the other
//!    end proved a node fingerprint in signaling), the hello must be a node
//!    hello of that same node.
//! 4. When the upper layer lets the line in, this end sends `Welcome` and a
//!    new challenge, so that the other end can say more later.

use std::collections::VecDeque;
use std::time::Instant;

use fileos_core::{PublicKey, SecretKey};
use fileos_wire::{Control, Kind, Line, Proof, close};

use crate::policy::ConnPolicy;

/// What came on another channel before the line was let in.
#[derive(Debug)]
pub(crate) enum Held {
    /// The other end opened an exchange.
    Open(u16),
    Data(u16, Vec<u8>),
    /// A channel closed.
    Closed(u16),
}

/// The bytes a held item counts for: its data and a little for itself.
fn cost(held: &Held) -> usize {
    match held {
        Held::Data(_, bytes) => bytes.len() + 64,
        _ => 64,
    }
}

/// What the gate asks the line to do.
#[derive(Debug)]
pub(crate) enum Step {
    /// Send this on CONTROL.
    Send(Control),
    /// Ask the upper layer about a key hello.
    Ask { kind: Kind, key: PublicKey },
    /// Ask the upper layer about a session hello.
    AskSession { proof: Proof, to_check: Vec<u8> },
    /// A hello with no proof was let in by the policy. Gives what was held,
    /// to go up after it, as [`Gate::admit`] does.
    Anonymous(Vec<Held>),
    /// The other end sent `Welcome`.
    Welcomed,
    /// Close the line with this code: this end decided it.
    Close { code: u16, reason: String },
    /// The other end closed the line.
    Remote { code: u16, reason: String },
}

/// The state of the hello of one line.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    /// The newest challenge this end sent, while no hello has used it.
    ours: Option<[u8; 32]>,
    /// A hello went up and has no answer yet.
    asking: bool,
    /// The line is let in.
    admitted: bool,
    /// The line must be let in before this time.
    deadline: Option<Instant>,
    held: VecDeque<Held>,
    held_bytes: usize,
}

impl Gate {
    pub(crate) fn admitted(&self) -> bool {
        self.admitted
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        if self.admitted { None } else { self.deadline }
    }

    pub(crate) fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// DTLS is up: the clock of the hello starts.
    pub(crate) fn start(&mut self, deadline: Instant) {
        self.deadline.get_or_insert(deadline);
    }

    /// Channel 0 is open: the first challenge of this end.
    pub(crate) fn challenge(&mut self, random: [u8; 32]) -> Control {
        self.ours = Some(random);
        Control::Challenge(random)
    }

    /// Keeps something of another channel until the line is let in. False
    /// when that would go over the limit.
    pub(crate) fn hold(&mut self, held: Held, limit: usize) -> bool {
        let cost = cost(&held);
        if self.held_bytes + cost > limit {
            return false;
        }
        self.held_bytes += cost;
        self.held.push_back(held);
        true
    }

    /// A message on CONTROL.
    ///
    /// `node` is the node that the other end proved in signaling, if any.
    /// `fresh` is 32 new random bytes, for a new challenge if one is needed.
    pub(crate) fn on_message(
        &mut self,
        bytes: &[u8],
        line: Option<&Line>,
        node: Option<PublicKey>,
        key: &SecretKey,
        policy: &ConnPolicy,
        fresh: [u8; 32],
    ) -> Vec<Step> {
        let close = |code: u16, reason: &str| {
            vec![Step::Close {
                code,
                reason: reason.into(),
            }]
        };
        let Ok(message) = Control::decode(bytes) else {
            return close(close::PROTOCOL, "a CONTROL message that cannot be read");
        };
        let Some(line) = line else {
            return close(close::PROTOCOL, "a CONTROL message before DTLS");
        };
        match message {
            Control::Challenge(challenge) => {
                vec![Step::Send(Control::Hello(Some(Proof::node(
                    key, line, &challenge,
                ))))]
            }
            Control::Welcome => vec![Step::Welcomed],
            Control::Close { code, reason } => vec![Step::Remote { code, reason }],
            Control::Hello(proof) => {
                // A challenge is good for one hello.
                let Some(challenge) = self.ours.take() else {
                    return close(close::PROTOCOL, "a hello with no challenge");
                };
                match proof {
                    None if node.is_some() => close(close::BAD_PROOF, "a node line with no proof"),
                    None if policy.anonymous => {
                        let first = !self.admitted;
                        self.admitted = true;
                        let mut steps = vec![
                            Step::Send(Control::Welcome),
                            Step::Send(Control::Challenge(fresh)),
                        ];
                        self.ours = Some(fresh);
                        if first {
                            // What came before the hello goes up now, in
                            // order, and not later with a key hello after
                            // newer data.
                            steps.push(Step::Anonymous(self.release()));
                        }
                        steps
                    }
                    None => close(close::DENIED, "this end takes no anonymous lines"),
                    Some(Proof::Session { .. }) if node.is_some() => {
                        close(close::BAD_PROOF, "a node line with a session proof")
                    }
                    Some(proof @ Proof::Session { .. }) => {
                        self.asking = true;
                        let to_check = line.to_check(Kind::Session, &challenge);
                        vec![Step::AskSession { proof, to_check }]
                    }
                    Some(proof) => match proof.check_key(line, &challenge) {
                        Err(_) => close(close::BAD_PROOF, "the hello proof is not good"),
                        Ok(got) => {
                            let kind = proof.kind();
                            if let Some(node) = node
                                && (kind != Kind::Node || got != node)
                            {
                                return close(
                                    close::BAD_PROOF,
                                    "the hello is not of the node of the fingerprint proof",
                                );
                            }
                            self.asking = true;
                            vec![Step::Ask { kind, key: got }]
                        }
                    },
                }
            }
            _ => close(close::PROTOCOL, "a CONTROL message of an unknown kind"),
        }
    }

    /// The upper layer lets the line in. Gives the messages to send and what
    /// was held, or `None` when no hello waits for an answer.
    pub(crate) fn admit(&mut self, random: [u8; 32]) -> Option<(Vec<Control>, Vec<Held>)> {
        if !self.asking {
            return None;
        }
        self.asking = false;
        self.admitted = true;
        self.ours = Some(random);
        Some((
            vec![Control::Welcome, Control::Challenge(random)],
            self.release(),
        ))
    }

    /// Gives back all that was held.
    fn release(&mut self) -> Vec<Held> {
        self.held_bytes = 0;
        self.held.drain(..).collect()
    }
}
