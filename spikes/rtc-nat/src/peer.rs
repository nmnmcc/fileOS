// SPDX-License-Identifier: AGPL-3.0-only

//! One WebRTC line of a node: data channels only, sans-IO, SDP API.
//!
//! The caller owns sockets and clocks. It feeds `on_datagram` and `on_timeout`
//! and acts on what `poll` gives back. The same code runs on real sockets
//! (`io.rs`) and in simulated time (`tests/sim.rs`).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::{SigningKey, VerifyingKey};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::config::{CryptoProvider, DtlsCert};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use crate::proof::{self, Proof};

#[derive(Debug)]
pub enum Out {
    Transmit {
        from: SocketAddr,
        to: SocketAddr,
        bytes: Vec<u8>,
    },
    Ice(IceConnectionState),
    Connected,
    Open(ChannelId, String),
    Data(ChannelId, Vec<u8>),
    /// The send buffer went below the threshold: write more.
    Writable(ChannelId),
    Closed(String),
}

pub struct NodePeer {
    rtc: Rtc,
    pending: Option<SdpPendingOffer>,
    out: VecDeque<Out>,
    next_timeout: Instant,
    closed: bool,
}

const BUFFER_LOW: usize = 64 * 1024;
/// Larger than any datagram we send. litep2p saw str0m panic on very large
/// datagrams, so they never reach str0m.
pub const MAX_DATAGRAM: usize = 2000;

impl NodePeer {
    pub fn new(cert: DtlsCert, now: Instant) -> Self {
        Self::with_provider(cert, now, crate::provider::provider())
    }

    /// With another crypto provider: the simulation gives one with seeded
    /// random values (see `provider::provider_with`).
    pub fn with_provider(cert: DtlsCert, now: Instant, provider: Arc<CryptoProvider>) -> Self {
        let rtc = Rtc::builder()
            .set_crypto_provider(provider)
            .set_dtls_cert(cert)
            .clear_codecs()
            .set_sctp_max_buffered_amount(1024 * 1024)
            .set_sctp_max_message_size(256 * 1024)
            .build(now);
        NodePeer {
            rtc,
            pending: None,
            out: VecDeque::new(),
            next_timeout: now,
            closed: false,
        }
    }

    /// A local address (host), a STUN-found one (srflx) or a TURN one (relay).
    /// Candidates added before `offer` or `answer` go in the SDP.
    pub fn add_local(&mut self, c: Candidate) -> Option<String> {
        let s = self.rtc.add_local_candidate(c).map(|c| c.to_sdp_string());
        self.drain();
        s
    }

    pub fn add_remote(&mut self, line: &str) -> Result<(), String> {
        let line = line.trim().trim_start_matches("a=");
        let c = Candidate::from_sdp_string(line).map_err(|e| format!("{e:?}"))?;
        self.rtc.add_remote_candidate(c);
        self.drain();
        Ok(())
    }

    /// Offerer: one data channel makes the "application" m-line.
    pub fn offer(&mut self, key: &SigningKey, expires: u64) -> (String, Proof, ChannelId) {
        let mut api = self.rtc.sdp_api();
        let cid = api.add_channel_with_config(ChannelConfig {
            label: "fileos".into(),
            ..Default::default()
        });
        let (offer, pending) = api.apply().expect("a change was made");
        self.pending = Some(pending);
        self.drain();
        let sdp = offer.to_sdp_string();
        let p = proof::sign(key, &sdp, expires).expect("our own SDP");
        (sdp, p, cid)
    }

    /// Answerer. The proof is checked BEFORE str0m sees the offer.
    pub fn answer(
        &mut self,
        now: Instant,
        sdp: &str,
        p: &Proof,
        expected: &VerifyingKey,
        key: &SigningKey,
        now_unix: u64,
        expires: u64,
    ) -> Result<(String, Proof), String> {
        proof::check(sdp, p, expected, now_unix)?;
        let offer = SdpOffer::from_sdp_string(sdp).map_err(|e| e.to_string())?;
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| e.to_string())?;
        self.drain();
        self.kick(now);
        let sdp = answer.to_sdp_string();
        let p = proof::sign(key, &sdp, expires)?;
        Ok((sdp, p))
    }

    /// The proof is checked BEFORE str0m sees the answer.
    pub fn accept_answer(
        &mut self,
        now: Instant,
        sdp: &str,
        p: &Proof,
        expected: &VerifyingKey,
        now_unix: u64,
    ) -> Result<(), String> {
        proof::check(sdp, p, expected, now_unix)?;
        let answer = SdpAnswer::from_sdp_string(sdp).map_err(|e| e.to_string())?;
        let pending = self.pending.take().ok_or("no offer")?;
        self.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| e.to_string())?;
        self.drain();
        self.kick(now);
        Ok(())
    }

    /// After `accept_offer`, str0m's ICE agent has no clock yet, and
    /// `poll_output` gives a timeout far in the future. Without this, the
    /// answerer sends no checks of its own until something comes in, and
    /// cannot punch through a NAT that drops what it has not seen (found in
    /// this spike).
    fn kick(&mut self, now: Instant) {
        if let Err(e) = self.rtc.handle_input(Input::Timeout(now)) {
            self.fail(format!("timeout: {e}"));
        }
        self.drain();
    }

    /// For one socket with many peers.
    pub fn accepts(&self, now: Instant, from: SocketAddr, to: SocketAddr, buf: &[u8]) -> bool {
        match Receive::new(Protocol::Udp, from, to, buf) {
            Ok(r) => self.rtc.accepts(&Input::Receive(now, r)),
            Err(_) => false,
        }
    }

    pub fn on_datagram(&mut self, now: Instant, from: SocketAddr, to: SocketAddr, buf: &[u8]) {
        if buf.len() > MAX_DATAGRAM {
            return;
        }
        let Ok(r) = Receive::new(Protocol::Udp, from, to, buf) else {
            return;
        };
        if let Err(e) = self.rtc.handle_input(Input::Receive(now, r)) {
            self.fail(format!("handle_input: {e}"));
        }
        self.drain();
    }

    pub fn on_timeout(&mut self, now: Instant) {
        if let Err(e) = self.rtc.handle_input(Input::Timeout(now)) {
            self.fail(format!("timeout: {e}"));
        }
        self.drain();
    }

    pub fn next_timeout(&self) -> Instant {
        self.next_timeout
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// False when the buffer is full: wait for `Out::Writable`.
    pub fn send(&mut self, cid: ChannelId, data: &[u8]) -> bool {
        let ok = match self.rtc.channel(cid) {
            Some(mut ch) => ch.write(true, data).unwrap_or(false),
            None => false,
        };
        self.drain();
        ok
    }

    pub fn remote_fingerprint(&mut self) -> Option<String> {
        self.rtc
            .direct_api()
            .remote_dtls_fingerprint()
            .map(|f| f.to_string())
    }

    pub fn poll(&mut self) -> Option<Out> {
        self.out.pop_front()
    }

    fn fail(&mut self, why: String) {
        self.rtc.disconnect();
        if !self.closed {
            self.closed = true;
            self.out.push_back(Out::Closed(why));
        }
    }

    /// The one rule of str0m: after every change, poll until Timeout.
    fn drain(&mut self) {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next_timeout = t;
                    return;
                }
                Ok(Output::Transmit(t)) => self.out.push_back(Out::Transmit {
                    from: t.source,
                    to: t.destination,
                    bytes: t.contents.to_vec(),
                }),
                Ok(Output::Event(e)) => match e {
                    Event::Connected => self.out.push_back(Out::Connected),
                    Event::IceConnectionStateChange(s) => {
                        self.out.push_back(Out::Ice(s));
                        if s == IceConnectionState::Disconnected {
                            // There is no "failed" in str0m; the caller times out.
                        }
                    }
                    Event::ChannelOpen(id, label) => {
                        if let Some(mut ch) = self.rtc.channel(id) {
                            ch.set_buffered_amount_low_threshold(BUFFER_LOW);
                        }
                        self.out.push_back(Out::Open(id, label));
                    }
                    Event::ChannelData(d) => self.out.push_back(Out::Data(d.id, d.data)),
                    Event::ChannelBufferedAmountLow(id) => self.out.push_back(Out::Writable(id)),
                    Event::Closed if !self.closed => {
                        self.closed = true;
                        self.out.push_back(Out::Closed("closed".into()));
                    }
                    _ => {}
                },
                Err(e) => {
                    self.fail(format!("poll_output: {e}"));
                    return;
                }
            }
        }
    }
}
