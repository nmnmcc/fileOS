// SPDX-License-Identifier: AGPL-3.0-only

//! One line: one str0m `Rtc`, its channels, its hello gate and its timers.
//!
//! Every call into str0m goes through [`shield`], so a panic in str0m (or
//! in dcsctp or dimpl under it) ends only this line. After every input the
//! line is drained: `poll_output` until it gives a timeout, which is the one
//! rule of str0m.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use fileos_core::{PublicKey, SecretKey};
use fileos_wire::{CONTENT, CONTROL, Control, EXCHANGE, Line, MAX_REASON, SIGNAL, TREE, close};
use str0m::change::SdpPendingOffer;
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Event, Input, Output, Rtc};

use crate::conns::{Link, Out, Random, Why};
use crate::direct::Source;
use crate::hello::{Gate, Held, Step};
use crate::policy::{ConnPolicy, Times};

/// The fixed channels of every line, with the labels this end gives them.
/// They are negotiated out of band, so the labels do not go on the wire.
pub(crate) const FIXED: [(u16, &str); 4] = [
    (CONTROL, "control"),
    (TREE, "tree"),
    (CONTENT, "content"),
    (SIGNAL, "signal"),
];

/// The config of a fixed channel.
pub(crate) fn fixed_config(id: u16, label: &str) -> ChannelConfig {
    ChannelConfig {
        label: label.into(),
        negotiated: Some(id),
        ..ChannelConfig::default()
    }
}

/// Runs `f` and catches a panic in it. The error is the panic message.
pub(crate) fn shield<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|panic| {
        let what = panic
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        format!("a panic in the WebRTC stack: {what}")
    })
}

/// What the other end of a WebRTC-direct session has shown before DTLS is
/// up, from least to most. A session is made from one STUN packet that
/// needs no way back, so its address may be a lie; these say how much it is
/// not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Shown {
    /// Only its first STUN check.
    #[default]
    Nothing,
    /// A `ClientHello` that DTLS read. A sender with a false address can
    /// send one too, but it costs a real `ClientHello`, and a browser sends
    /// its own one round trip after its first check.
    Hello,
    /// It sent back the DTLS cookie, which went only to its address: it gets
    /// the packets sent there, so its address is not a lie.
    WayBack,
}

/// Where DTLS of a WebRTC-direct session was sent before its cookie came
/// back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum DtlsTo {
    #[default]
    Nowhere,
    One(Source),
    /// To more than one address: the session moved, so no one can say
    /// which address got the cookie.
    Many,
}

impl DtlsTo {
    fn add(&mut self, to: Source) {
        *self = match *self {
            Self::Nowhere => Self::One(to),
            Self::One(one) if one == to => Self::One(one),
            _ => Self::Many,
        };
    }
}

/// How the line was made.
#[derive(Debug)]
pub(crate) enum Setup {
    /// This end made the offer; the pending offer waits for the answer.
    Offer(Option<SdpPendingOffer>),
    /// This end answered an offer.
    Answer,
    /// A WebRTC-direct session (ICE-lite, no signaling).
    Direct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// This end closed the line and gives its `Control::Close` time to go.
    Closing {
        until: Instant,
    },
    /// The line is over; `Conns` takes it away.
    Gone,
}

/// What a line needs from [`Conns`](crate::Conns) while it works.
pub(crate) struct Ctx<'a> {
    pub key: &'a SecretKey,
    pub policy: &'a ConnPolicy,
    pub random: &'a mut Random,
    pub out: &'a mut VecDeque<Out>,
}

/// One line.
pub(crate) struct Peer {
    pub link: Link,
    rtc: Rtc,
    /// The node that the other end proved in signaling, or that this end
    /// asked for in `connect`.
    pub node: Option<PublicKey>,
    pub setup: Setup,
    pub times: Times,
    local: [u8; 32],
    line: Option<Line>,
    /// Open channels: stream id to str0m channel, and back.
    streams: BTreeMap<u16, ChannelId>,
    ids: HashMap<ChannelId, u16>,
    /// Exchanges that this end opened and that are not open yet.
    opening: Vec<ChannelId>,
    /// Channels opened in band that are open now.
    exchanges: usize,
    pub gate: Gate,
    /// Channels whose last send was refused for lack of room, with the size
    /// of that send. [`Out::Writable`] comes for each when it fits again.
    blocked: BTreeMap<u16, usize>,
    /// What the other end has shown before DTLS is up (WebRTC-direct).
    pub shown: Shown,
    /// Where DTLS went before the cookie came back (WebRTC-direct).
    dtls_to: DtlsTo,
    /// The address that the other end showed it is at: the one its DTLS
    /// cookie went to (WebRTC-direct).
    pub source: Option<Source>,
    next: Instant,
    state: State,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("link", &self.link)
            .field("node", &self.node)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Peer {
    pub(crate) fn new(
        link: Link,
        rtc: Rtc,
        node: Option<PublicKey>,
        setup: Setup,
        local: [u8; 32],
        now: Instant,
    ) -> Self {
        let direct = matches!(setup, Setup::Direct);
        Self {
            link,
            rtc,
            node,
            setup,
            times: Times::new(now, direct),
            local,
            line: None,
            streams: BTreeMap::new(),
            ids: HashMap::new(),
            opening: Vec::new(),
            exchanges: 0,
            gate: Gate::default(),
            blocked: BTreeMap::new(),
            shown: Shown::Nothing,
            dtls_to: DtlsTo::Nowhere,
            source: None,
            next: now,
            state: State::Open,
        }
    }

    /// Runs `f` on the `Rtc`. A panic ends the line.
    fn guard<R>(&mut self, ctx: &mut Ctx<'_>, f: impl FnOnce(&mut Rtc) -> R) -> Option<R> {
        let rtc = &mut self.rtc;
        match shield(|| f(rtc)) {
            Ok(r) => Some(r),
            Err(panic) => {
                self.fail(Why::Stack(panic), ctx);
                None
            }
        }
    }

    pub(crate) fn is_gone(&self) -> bool {
        self.state == State::Gone
    }

    pub(crate) fn is_open(&self) -> bool {
        self.state == State::Open
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.line.is_some()
    }

    /// The next time this line needs [`Self::timeout`].
    pub(crate) fn wake(&self, policy: &ConnPolicy) -> Instant {
        let mut at = self.next;
        match self.state {
            State::Open => {
                if let Some(t) = self.gate.deadline() {
                    at = at.min(t);
                }
                if let Some(t) = policy.next_check(&self.times) {
                    at = at.min(t);
                }
            }
            State::Closing { until } => at = at.min(until),
            State::Gone => {}
        }
        at
    }

    /// Runs `f` on the `Rtc` (an SDP call, a new candidate), then drains.
    /// `None` when str0m panicked or the line is not open.
    pub(crate) fn with_rtc<R>(
        &mut self,
        now: Instant,
        ctx: &mut Ctx<'_>,
        f: impl FnOnce(&mut Rtc) -> R,
    ) -> Option<R> {
        if self.state != State::Open {
            return None;
        }
        let r = self.guard(ctx, f)?;
        self.drain(now, ctx);
        Some(r)
    }

    /// After an SDP change, str0m's ICE has no clock until it gets a
    /// timeout, and the answerer would send no checks of its own (spike S1,
    /// finding 2).
    pub(crate) fn kick(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        self.timeout(now, ctx);
    }

    /// Says if str0m takes this datagram: for one socket with many lines.
    pub(crate) fn accepts(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: &[u8],
    ) -> bool {
        if self.state == State::Gone {
            return false;
        }
        let Ok(r) = Receive::new(proto(tcp), from, to, bytes) else {
            return false;
        };
        let rtc = &self.rtc;
        shield(|| rtc.accepts(&Input::Receive(now, r))).unwrap_or(false)
    }

    /// Says if str0m takes this STUN packet by its ICE credentials only (not
    /// by the address it came from). `None` when it is not STUN.
    pub(crate) fn accepts_stun(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: &[u8],
    ) -> Option<bool> {
        if self.state == State::Gone {
            return Some(false);
        }
        let Ok(r) = Receive::new(proto(tcp), from, to, bytes) else {
            return Some(false);
        };
        let rtc = &self.rtc;
        shield(|| rtc.accepts_stun(&Input::Receive(now, r))).unwrap_or(Some(false))
    }

    pub(crate) fn receive(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        tcp: bool,
        bytes: &[u8],
        ctx: &mut Ctx<'_>,
    ) -> bool {
        if self.state == State::Gone {
            return false;
        }
        let Ok(r) = Receive::new(proto(tcp), from, to, bytes) else {
            return false;
        };
        match self.guard(ctx, |rtc| rtc.handle_input(Input::Receive(now, r))) {
            None => return false,
            // A bad datagram (junk, or a DTLS record that does not check)
            // does not end a line: anyone can send one. Only a stack that
            // stopped does.
            Some(Err(e)) if !self.rtc.is_alive() => {
                self.fail(Why::Stack(e.to_string()), ctx);
                return false;
            }
            Some(_) => {}
        }
        // Only what DTLS took counts, never the first byte of a packet:
        // anyone can send a byte from any address.
        let mut proved = false;
        if matches!(self.setup, Setup::Direct) && self.shown < Shown::WayBack {
            let api = self.rtc.direct_api();
            let (returned, hello) = (api.dtls_cookie_returned(), api.dtls_client_hello_read());
            if returned {
                // The cookie went only where DTLS was sent, so that is the
                // address the other end is at; never `from`, which can be a
                // lie.
                let DtlsTo::One(source) = self.dtls_to else {
                    self.fail(Why::Unclear, ctx);
                    return false;
                };
                self.shown = Shown::WayBack;
                self.source = Some(source);
                proved = true;
            } else if hello {
                self.shown = Shown::Hello;
            }
        }
        self.drain(now, ctx);
        self.settle(now, ctx);
        self.wake_writers(ctx);
        proved && self.is_open()
    }

    /// Says if a check of this end to `remote` got its response (see
    /// `Rtc::ice_checked`): the other end of this line gets the packets sent
    /// to `remote`.
    pub(crate) fn ice_checked(&self, remote: SocketAddr) -> bool {
        let rtc = &self.rtc;
        shield(|| rtc.ice_checked(remote)).unwrap_or(false)
    }

    pub(crate) fn timeout(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        if self.state == State::Gone {
            return;
        }
        match self.guard(ctx, |rtc| rtc.handle_input(Input::Timeout(now))) {
            None => return,
            Some(Err(e)) if !self.rtc.is_alive() => {
                self.fail(Why::Stack(e.to_string()), ctx);
                return;
            }
            Some(_) => {}
        }
        self.drain(now, ctx);
        self.settle(now, ctx);
        self.wake_writers(ctx);
    }

    /// The timers of fileOS: the hello, the dead-line policy and the close.
    fn settle(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        match self.state {
            State::Open => {
                if self.gate.deadline().is_some_and(|t| now >= t) {
                    self.close(
                        now,
                        close::TOO_SLOW,
                        "no hello was taken in time".into(),
                        ctx,
                    );
                } else if let Some(why) = ctx.policy.dead(&self.times, now) {
                    self.end(Why::Dead(why), ctx);
                }
            }
            State::Closing { until } => {
                // Close when the other end has the `Control::Close`, or when
                // it had time enough.
                let sent = self.buffered(CONTROL) == Some(0);
                if sent || now >= until {
                    self.shut(ctx);
                }
            }
            State::Gone => {}
        }
    }

    /// The bytes on a channel that the other end has not acknowledged.
    fn buffered(&mut self, stream: u16) -> Option<usize> {
        let id = *self.streams.get(&stream)?;
        let rtc = &mut self.rtc;
        shield(|| rtc.channel(id).map(|mut ch| ch.buffered_amount()))
            .ok()
            .flatten()
    }

    /// The bytes on all open channels that the other end has not
    /// acknowledged.
    fn total_buffered(&mut self) -> usize {
        let streams: Vec<u16> = self.streams.keys().copied().collect();
        streams.into_iter().filter_map(|s| self.buffered(s)).sum()
    }

    /// The most bytes that may wait on the line when one more message goes on
    /// `stream`: bulk may not use the part of the buffer kept for small
    /// messages.
    fn limit(stream: u16, policy: &ConnPolicy) -> usize {
        if matches!(stream, TREE | SIGNAL) {
            policy.send_buffer
        } else {
            policy.send_buffer.saturating_sub(policy.priority_reserve)
        }
    }

    /// Gives [`Out::Writable`] for every channel whose refused send fits now.
    ///
    /// It looks at the bytes of the whole line, not at one channel: with two
    /// bulk channels, each can stay under a threshold of its own while
    /// together they fill the buffer, and then no channel would ever cross
    /// its threshold. To not wake the caller for every acknowledgement, a
    /// channel is woken only when the line has at most half its limit
    /// waiting.
    fn wake_writers(&mut self, ctx: &mut Ctx<'_>) {
        if self.blocked.is_empty() || self.state != State::Open || !self.gate.admitted() {
            return;
        }
        let total = self.total_buffered();
        let streams = &self.streams;
        let mut woken = Vec::new();
        self.blocked.retain(|&stream, &mut len| {
            if !streams.contains_key(&stream) {
                return false;
            }
            let limit = Self::limit(stream, ctx.policy);
            if total + len <= limit && total <= limit / 2 {
                woken.push(stream);
                return false;
            }
            true
        });
        for channel in woken {
            ctx.out.push_back(Out::Writable {
                link: self.link,
                channel,
            });
        }
    }

    /// The one rule of str0m: after every change, poll until a timeout.
    pub(crate) fn drain(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        while self.state != State::Gone {
            match self.guard(ctx, Rtc::poll_output) {
                None => return,
                Some(Err(e)) => {
                    self.fail(Why::Stack(e.to_string()), ctx);
                    return;
                }
                Some(Ok(Output::Timeout(t))) => {
                    self.next = t;
                    return;
                }
                Some(Ok(Output::Transmit(t))) => {
                    // A DTLS record (RFC 7983: a first byte of 20 to 63).
                    if matches!(self.setup, Setup::Direct)
                        && self.shown < Shown::WayBack
                        && t.contents.first().is_some_and(|b| (20..=63).contains(b))
                    {
                        self.dtls_to.add(Source::of(t.destination));
                    }
                    ctx.out.push_back(Out::Transmit {
                        from: t.source,
                        to: t.destination,
                        tcp: t.proto == Protocol::Tcp,
                        bytes: t.contents.to_vec(),
                    });
                }
                Some(Ok(Output::Event(e))) => self.on_event(now, e, ctx),
            }
        }
    }

    fn on_event(&mut self, now: Instant, event: Event, ctx: &mut Ctx<'_>) {
        if let Event::IceConnectionStateChange(state) = event {
            self.times.ice(state, now);
            return;
        }
        if self.state != State::Open {
            // A closing line sends what it has; nothing more goes up.
            return;
        }
        match event {
            Event::Connected => self.on_connected(now, ctx),
            Event::ChannelOpen(id, label) => self.on_open(now, id, &label, ctx),
            Event::ChannelData(data) => {
                let Some(&stream) = self.ids.get(&data.id) else {
                    return;
                };
                if stream == CONTROL {
                    self.on_control(now, &data.data, ctx);
                } else {
                    self.up(now, Held::Data(stream, data.data), ctx);
                }
            }
            Event::ChannelClose(id) => {
                self.opening.retain(|o| *o != id);
                let Some(stream) = self.ids.remove(&id) else {
                    return;
                };
                self.streams.remove(&stream);
                if stream <= SIGNAL {
                    self.close(
                        now,
                        close::PROTOCOL,
                        "the other end closed a fixed channel".into(),
                        ctx,
                    );
                } else {
                    self.exchanges = self.exchanges.saturating_sub(1);
                    self.up(now, Held::Closed(stream), ctx);
                }
            }
            Event::Closed => self.fail(Why::Stack("the line was closed".into()), ctx),
            _ => {}
        }
    }

    fn on_connected(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        self.times.dtls = true;
        let remote = self
            .rtc
            .direct_api()
            .remote_dtls_fingerprint()
            .filter(|f| f.hash_func.eq_ignore_ascii_case("sha-256"))
            .and_then(|f| <[u8; 32]>::try_from(f.bytes.as_slice()).ok());
        let Some(remote) = remote else {
            self.fail(
                Why::Stack("the other end has no SHA-256 fingerprint".into()),
                ctx,
            );
            return;
        };
        self.line = Some(Line {
            local: self.local,
            remote,
        });
        self.gate.start(now + ctx.policy.hello);
        ctx.out.push_back(Out::Connected {
            link: self.link,
            node: self.node,
            local: self.local,
            remote,
        });
    }

    fn on_open(&mut self, now: Instant, id: ChannelId, label: &str, ctx: &mut Ctx<'_>) {
        let Some(stream) = self.rtc.direct_api().sctp_stream_id_by_channel_id(id) else {
            return;
        };
        let ours = self.opening.contains(&id);
        self.opening.retain(|o| *o != id);
        if stream > SIGNAL {
            // In band: an exchange of this end or of the other end.
            if !ours && (label != EXCHANGE || self.exchanges >= ctx.policy.max_exchanges) {
                // A label this end does not know, or too many: close it.
                let _ = self.guard(ctx, |rtc| rtc.direct_api().close_data_channel(id));
                return;
            }
            self.exchanges += 1;
        }
        self.streams.insert(stream, id);
        self.ids.insert(id, stream);
        if stream == CONTROL {
            let challenge = self.gate.challenge(ctx.random.bytes32());
            self.write_control(&challenge, ctx);
        } else if ours {
            ctx.out.push_back(Out::Opened {
                link: self.link,
                channel: stream,
            });
        } else if stream > SIGNAL {
            self.up(now, Held::Open(stream), ctx);
        }
    }

    /// Gives something of another channel up, or holds it until the line is
    /// let in.
    fn up(&mut self, now: Instant, held: Held, ctx: &mut Ctx<'_>) {
        if self.gate.admitted() {
            ctx.out.push_back(held_out(self.link, held));
        } else if !self.gate.hold(held, ctx.policy.held_before_admit) {
            self.close(
                now,
                close::PROTOCOL,
                "too much came before the hello".into(),
                ctx,
            );
        }
    }

    fn on_control(&mut self, now: Instant, bytes: &[u8], ctx: &mut Ctx<'_>) {
        let fresh = ctx.random.bytes32();
        let steps = self.gate.on_message(
            bytes,
            self.line.as_ref(),
            self.node,
            ctx.key,
            ctx.policy,
            fresh,
        );
        for step in steps {
            match step {
                Step::Send(message) => {
                    self.write_control(&message, ctx);
                }
                Step::Ask { kind, key } => ctx.out.push_back(Out::Hello {
                    link: self.link,
                    kind,
                    key,
                }),
                Step::AskSession { proof, to_check } => ctx.out.push_back(Out::HelloSession {
                    link: self.link,
                    proof,
                    to_check,
                }),
                Step::Anonymous(held) => {
                    ctx.out.push_back(Out::Anonymous { link: self.link });
                    for held in held {
                        ctx.out.push_back(held_out(self.link, held));
                    }
                }
                Step::Welcomed => {}
                Step::Close { code, reason } => {
                    self.close(now, code, reason, ctx);
                    return;
                }
                Step::Remote { code, reason } => {
                    self.end(Why::Remote { code, reason }, ctx);
                    return;
                }
            }
        }
    }

    /// Writes a message on a channel, whatever the gate says.
    fn write(&mut self, stream: u16, bytes: &[u8], ctx: &mut Ctx<'_>) -> bool {
        let Some(&id) = self.streams.get(&stream) else {
            return false;
        };
        matches!(
            self.guard(ctx, |rtc| rtc
                .channel(id)
                .map(|mut ch| ch.write(true, bytes))),
            Some(Some(Ok(true)))
        )
    }

    fn write_control(&mut self, message: &Control, ctx: &mut Ctx<'_>) -> bool {
        let mut bytes = Vec::new();
        if message.encode(&mut bytes).is_err() {
            return false;
        }
        self.write(CONTROL, &bytes, ctx)
    }

    /// Sends on a channel for the upper layer. False when the line is not
    /// let in, the channel is not open, or the send buffer has no room.
    pub(crate) fn send(
        &mut self,
        now: Instant,
        stream: u16,
        bytes: &[u8],
        ctx: &mut Ctx<'_>,
    ) -> bool {
        if self.state != State::Open
            || stream == CONTROL
            || !self.gate.admitted()
            || !self.streams.contains_key(&stream)
        {
            return false;
        }
        let limit = Self::limit(stream, ctx.policy);
        let fits = self.total_buffered() + bytes.len() <= limit;
        let sent = fits && self.write(stream, bytes, ctx);
        if !sent && self.state == State::Open && bytes.len() <= limit {
            // No room now: say when there is. (A message larger than the
            // limit never fits; no `Writable` comes for it.)
            self.blocked.insert(stream, bytes.len());
        }
        if fits {
            self.drain(now, ctx);
        }
        sent
    }

    /// Opens an exchange in band. Gives its channel, which str0m picks.
    pub(crate) fn open_exchange(&mut self, now: Instant, ctx: &mut Ctx<'_>) -> Option<u16> {
        if self.state != State::Open
            || !self.gate.admitted()
            || self.exchanges + self.opening.len() >= ctx.policy.max_exchanges
        {
            return None;
        }
        let config = ChannelConfig {
            label: EXCHANGE.into(),
            ..ChannelConfig::default()
        };
        let id = self.guard(ctx, |rtc| rtc.direct_api().create_data_channel(config))?;
        // str0m gives the stream id at its next timeout.
        self.timeout(now, ctx);
        let stream = self
            .rtc
            .direct_api()
            .sctp_stream_id_by_channel_id(id)
            .filter(|_| self.state == State::Open);
        if let Some(stream) = stream {
            if !self.streams.contains_key(&stream) {
                self.opening.push(id);
            }
            Some(stream)
        } else {
            let _ = self.with_rtc(now, ctx, |rtc| rtc.direct_api().close_data_channel(id));
            None
        }
    }

    /// Closes an exchange channel.
    pub(crate) fn close_channel(&mut self, now: Instant, stream: u16, ctx: &mut Ctx<'_>) -> bool {
        if stream <= SIGNAL {
            return false;
        }
        let Some(id) = self.streams.remove(&stream) else {
            return false;
        };
        self.ids.remove(&id);
        self.exchanges = self.exchanges.saturating_sub(1);
        self.with_rtc(now, ctx, |rtc| rtc.direct_api().close_data_channel(id))
            .is_some()
    }

    /// The upper layer lets the line in.
    pub(crate) fn admit(&mut self, now: Instant, ctx: &mut Ctx<'_>) -> bool {
        if self.state != State::Open {
            return false;
        }
        let Some((messages, held)) = self.gate.admit(ctx.random.bytes32()) else {
            return false;
        };
        for message in &messages {
            self.write_control(message, ctx);
        }
        for held in held {
            ctx.out.push_back(held_out(self.link, held));
        }
        self.drain(now, ctx);
        true
    }

    /// This end closes the line: it says why on CONTROL, then closes when
    /// that is sent (or after `close_linger`).
    pub(crate) fn close(&mut self, now: Instant, code: u16, reason: String, ctx: &mut Ctx<'_>) {
        if self.state != State::Open {
            return;
        }
        let mut reason = reason;
        if reason.len() > MAX_REASON {
            let mut end = MAX_REASON;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
        }
        ctx.out.push_back(Out::Closed {
            link: self.link,
            why: Why::Local {
                code,
                reason: reason.clone(),
            },
        });
        let sent = self.write_control(&Control::Close { code, reason }, ctx);
        if sent {
            self.state = State::Closing {
                until: now + ctx.policy.close_linger,
            };
            self.drain(now, ctx);
        } else {
            self.shut(ctx);
        }
    }

    /// Ends the line now, and says why.
    pub(crate) fn end(&mut self, why: Why, ctx: &mut Ctx<'_>) {
        if self.state == State::Open {
            ctx.out.push_back(Out::Closed {
                link: self.link,
                why,
            });
        }
        self.shut(ctx);
    }

    /// Closes the WebRTC stack (SCTP shutdown, DTLS `close_notify`) and sends
    /// what that gives.
    fn shut(&mut self, ctx: &mut Ctx<'_>) {
        self.state = State::Gone;
        let rtc = &mut self.rtc;
        if shield(|| rtc.close()).is_err() {
            return;
        }
        // The close gives a few packets; send them, but no more events.
        for _ in 0..64 {
            let rtc = &mut self.rtc;
            match shield(|| rtc.poll_output()) {
                Ok(Ok(Output::Transmit(t))) => ctx.out.push_back(Out::Transmit {
                    from: t.source,
                    to: t.destination,
                    tcp: t.proto == Protocol::Tcp,
                    bytes: t.contents.to_vec(),
                }),
                Ok(Ok(Output::Event(_))) => {}
                _ => break,
            }
        }
    }

    /// The stack broke, or the line lost its place: it ends with no more
    /// packets.
    pub(crate) fn fail(&mut self, why: Why, ctx: &mut Ctx<'_>) {
        if self.state == State::Open {
            ctx.out.push_back(Out::Closed {
                link: self.link,
                why,
            });
        }
        self.state = State::Gone;
        let rtc = &mut self.rtc;
        let _ = shield(|| rtc.disconnect());
    }

    /// For the test of
    /// [`Conns::dangerously_panic_in_str0m`](crate::Conns::dangerously_panic_in_str0m):
    /// makes str0m panic, with a second channel on the stream of CONTROL.
    pub(crate) fn panic_in_str0m(&mut self, now: Instant, ctx: &mut Ctx<'_>) {
        let config = fixed_config(CONTROL, "control");
        let _ = self.with_rtc(now, ctx, |rtc| rtc.direct_api().create_data_channel(config));
    }
}

fn proto(tcp: bool) -> Protocol {
    if tcp { Protocol::Tcp } else { Protocol::Udp }
}

fn held_out(link: Link, held: Held) -> Out {
    match held {
        Held::Open(channel) => Out::Opened { link, channel },
        Held::Data(channel, bytes) => Out::Data {
            link,
            channel,
            bytes,
        },
        Held::Closed(channel) => Out::ChannelClosed { link, channel },
    }
}
