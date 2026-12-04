// SPDX-License-Identifier: AGPL-3.0-only

//! One WebRTC line with data channels only, sans-IO. The caller owns the
//! sockets and the clock: it calls `receive` and `timeout`, then acts on what
//! `poll` gives back. (Signed fingerprints are spike S1's work, not this one.)

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

/// The DTLS version str0m uses: `S5_DTLS=12|13|auto` (str0m's default is 1.2).
pub fn dtls_version() -> DtlsVersion {
    match std::env::var("S5_DTLS").as_deref() {
        Ok("13") => DtlsVersion::Dtls13,
        Ok("auto") => DtlsVersion::Auto,
        _ => DtlsVersion::Dtls12,
    }
}

pub enum Out {
    Transmit {
        proto: Protocol,
        from: SocketAddr,
        to: SocketAddr,
        bytes: Vec<u8>,
    },
    Ice(IceConnectionState),
    Connected,
    Open(ChannelId, String),
    Data {
        id: ChannelId,
        binary: bool,
        data: Vec<u8>,
    },
    Closed,
}

pub struct Peer {
    pub rtc: Rtc,
    pending: Option<SdpPendingOffer>,
    out: VecDeque<Out>,
    next_timeout: Instant,
    /// Set after str0m gave an error from `handle_input` or `poll_output`.
    pub error: Option<String>,
}

impl Peer {
    pub fn new(crypto: CryptoProvider, cert: DtlsCert, now: Instant) -> Self {
        let rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(crypto))
            .set_dtls_cert(cert)
            .clear_codecs()
            .set_sctp_max_buffered_amount(4 * 1024 * 1024)
            .set_sctp_max_message_size(256 * 1024)
            .set_dtls_version(dtls_version())
            .build(now);
        Peer {
            rtc,
            pending: None,
            out: VecDeque::new(),
            next_timeout: now,
            error: None,
        }
    }

    pub fn add_local(&mut self, c: Candidate) -> Option<String> {
        let s = self.rtc.add_local_candidate(c).map(|c| c.to_sdp_string());
        self.drain();
        s
    }

    pub fn add_remote(&mut self, c: Candidate) {
        self.rtc.add_remote_candidate(c);
        self.drain();
    }

    pub fn offer(&mut self) -> (String, ChannelId) {
        let mut api = self.rtc.sdp_api();
        let cid = api.add_channel_with_config(ChannelConfig {
            label: "fileos".into(),
            ..Default::default()
        });
        let (offer, pending) = api.apply().expect("a change was made");
        self.pending = Some(pending);
        self.drain();
        (offer.to_sdp_string(), cid)
    }

    pub fn answer(&mut self, offer_sdp: &str) -> Result<String, String> {
        let offer =
            SdpOffer::from_sdp_string(offer_sdp).map_err(|e| format!("offer parse: {e}"))?;
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| format!("accept_offer: {e}"))?;
        self.drain();
        Ok(answer.to_sdp_string())
    }

    pub fn accept_answer(&mut self, sdp: &str) -> Result<(), String> {
        let answer = SdpAnswer::from_sdp_string(sdp).map_err(|e| e.to_string())?;
        let pending = self.pending.take().ok_or("no offer")?;
        self.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| e.to_string())?;
        self.drain();
        Ok(())
    }

    /// Builds the str0m input for a datagram, or `None` if str0m cannot
    /// parse it (not STUN, DTLS, RTP or RTCP).
    pub fn input<'a>(
        now: Instant,
        proto: Protocol,
        from: SocketAddr,
        to: SocketAddr,
        buf: &'a [u8],
    ) -> Option<Input<'a>> {
        Receive::new(proto, from, to, buf)
            .ok()
            .map(|r| Input::Receive(now, r))
    }

    pub fn accepts(&self, input: &Input) -> bool {
        self.rtc.accepts(input)
    }

    pub fn handle(&mut self, input: Input) {
        if let Err(e) = self.rtc.handle_input(input) {
            self.error.get_or_insert(format!("handle_input: {e}"));
            self.rtc.disconnect();
        }
        self.drain();
    }

    pub fn receive(
        &mut self,
        now: Instant,
        proto: Protocol,
        from: SocketAddr,
        to: SocketAddr,
        buf: &[u8],
    ) {
        if let Some(i) = Self::input(now, proto, from, to, buf) {
            self.handle(i);
        }
    }

    pub fn timeout(&mut self, now: Instant) {
        self.handle(Input::Timeout(now));
    }

    pub fn next_timeout(&self) -> Instant {
        self.next_timeout
    }

    /// Returns false when the send buffer is full.
    pub fn send(&mut self, cid: ChannelId, binary: bool, data: &[u8]) -> bool {
        let ok = match self.rtc.channel(cid) {
            Some(mut ch) => ch.write(binary, data).unwrap_or(false),
            None => false,
        };
        self.drain();
        ok
    }

    pub fn poll(&mut self) -> Option<Out> {
        self.out.pop_front()
    }

    /// str0m's one rule: after every change, poll until Timeout.
    fn drain(&mut self) {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next_timeout = t;
                    return;
                }
                Ok(Output::Transmit(t)) => self.out.push_back(Out::Transmit {
                    proto: t.proto,
                    from: t.source,
                    to: t.destination,
                    bytes: t.contents.to_vec(),
                }),
                Ok(Output::Event(e)) => match e {
                    Event::Connected => self.out.push_back(Out::Connected),
                    Event::IceConnectionStateChange(s) => self.out.push_back(Out::Ice(s)),
                    Event::ChannelOpen(id, label) => self.out.push_back(Out::Open(id, label)),
                    Event::ChannelData(d) => self.out.push_back(Out::Data {
                        id: d.id,
                        binary: d.binary,
                        data: d.data,
                    }),
                    Event::Closed => self.out.push_back(Out::Closed),
                    _ => {}
                },
                Err(e) => {
                    self.error.get_or_insert(format!("poll_output: {e}"));
                    self.rtc.disconnect();
                    self.out.push_back(Out::Closed);
                    return;
                }
            }
        }
    }
}
