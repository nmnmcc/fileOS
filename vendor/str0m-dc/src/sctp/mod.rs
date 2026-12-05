// SPDX-License-Identifier: MIT OR Apache-2.0
// fileOS fork: this module is new. Upstream str0m runs its data channels on
// sctp-proto; the fork runs them on our dcsctp fork (vendor/dcsctp). The API
// that the rest of str0m uses (`RtcSctp`, `SctpEvent`, `ChannelConfig`) is
// kept, so channel.rs, lib.rs and change/ work as before. SNAP (SCTP INIT in
// the SDP) is gone.

#![allow(clippy::new_without_default)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::panic::UnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dcsctp::api::{DcSctpSocket, LifecycleId, Message, Options, PpId, ResetStreamsError};
use dcsctp::api::{SendOptions, SocketEvent, SocketState, SocketTime, StreamId};
use dcsctp::api::{
    ZERO_CHECKSUM_ALTERNATE_ERROR_DETECTION_METHOD_LOWER_LAYER_DTLS,
    ZERO_CHECKSUM_ALTERNATE_ERROR_DETECTION_METHOD_NONE,
};

use crate::poll::Wake;

pub use dcsctp::api::SendError;

// fileOS fork: congestion control, loss detection and pacing of the SCTP sender (our dcsctp
// fork). Set with `RtcConfig::set_sctp_congestion`.
pub use dcsctp::api::Congestion as SctpCongestion;

mod dcep;
pub(crate) use dcep::{ChannelType, DcepAck, DcepOpen};

mod error;
pub use error::SctpError;

/// Default bytes that can be buffered inside str0m across all streams.
///
/// Configured by `RtcConfig::set_sctp_max_buffered_amount`.
pub(crate) const DEFAULT_MAX_BUFFERED_AMOUNT: usize = 128 * 1024;

/// Default maximum message size we advertise in SDP (what we can receive).
pub const LOCAL_MAX_MESSAGE_SIZE: u32 = 256 * 1024;

/// Default max message size if remote doesn't advertise
pub const DEFAULT_REMOTE_MAX_MESSAGE_SIZE: u32 = 64 * 1024;

/// Default SCTP receive window: how many bytes of incoming messages SCTP holds
/// before str0m takes them. The same as dcsctp's default.
///
/// Configured by `RtcConfig::set_sctp_receive_window`.
pub(crate) const DEFAULT_RECEIVE_WINDOW: usize = 5 * 1024 * 1024;

/// The DCEP priority "normal" (RFC 8832, section 5.1), and the default of a channel.
pub const PRIORITY_NORMAL: u16 = 256;

// Payload protocol identifiers for WebRTC (RFC 8831, section 8).
const PPID_DCEP: u32 = 50;
const PPID_STRING: u32 = 51;
const PPID_BINARY_PARTIAL: u32 = 52;
const PPID_BINARY: u32 = 53;
const PPID_STRING_PARTIAL: u32 = 54;
const PPID_STRING_EMPTY: u32 = 56;
const PPID_BINARY_EMPTY: u32 = 57;

/// How long `open_stream` keeps waiting when the reset handshake (RFC 6525) of
/// an earlier channel on the same stream id is not done.
/// Past this the peer is considered broken and the open gives up.
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Backstop poll interval while an open waits. The packets that finish the
/// reset normally drive the retry; this makes sure there is progress without them.
const STREAM_OPEN_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// No limit inside dcsctp for the send queue: `RtcSctp` keeps its own limit
/// (`max_buffered_amount`), counted until the peer acknowledges the data.
const DCSCTP_SEND_QUEUE_LIMIT: usize = 1 << 30;

/// Picks the SCTP stream priority of a data channel.
///
/// dcsctp sends from its streams with a weighted fair queue (RFC 8260): when
/// two channels both have data to send, one with twice the priority gets twice
/// the share of the line. A small message on one channel therefore does not
/// wait behind all the bulk data of another. This policy says which weight each
/// channel gets. It is asked once, when the channel opens. A value of 0 is
/// taken as 1.
pub trait ChannelPriority: Send + Sync + fmt::Debug {
    /// The priority of the channel with this config. `local` is true for a
    /// channel this side opened, false for one the peer opened.
    fn priority(&self, config: &ChannelConfig, local: bool) -> u16;
}

/// The default [`ChannelPriority`]: the priority in the channel config, which for a channel
/// the peer opened is the priority in its DCEP open message (RFC 8832). A priority of 0, which
/// some peers send, is "normal".
#[derive(Debug, Default, Clone, Copy)]
pub struct DcepPriority;

impl ChannelPriority for DcepPriority {
    fn priority(&self, config: &ChannelConfig, _local: bool) -> u16 {
        if config.priority == 0 {
            PRIORITY_NORMAL
        } else {
            config.priority
        }
    }
}

pub(crate) struct RtcSctp {
    state: RtcSctpState,
    socket: Box<dyn DcSctpSocket>,
    /// The time that is `SocketTime::zero()` for dcsctp.
    epoch: Instant,
    // Sorted by `id` so lookups can binary search. Keep it that way.
    entries: Vec<StreamEntry>,
    /// Stream ids with a reset handshake that is not done. The id can not be used
    /// again until both directions are reset.
    resets: BTreeMap<u16, ResetState>,
    // Completed resets awaiting delivery to the caller.
    // Used to guarantee emission ordering, ResetComplete must
    // be sent after Close.
    reset_complete: VecDeque<u16>,
    /// Stream ids the peer has reset. The channel closes only after the
    /// messages that came before the reset are given out.
    peer_resets: VecDeque<u16>,
    /// Events that came from the socket, to give to the caller.
    events: VecDeque<SctpEvent>,
    /// Packets from the socket to send.
    packets: VecDeque<Vec<u8>>,
    pushed_back_transmit: Option<VecDeque<Vec<u8>>>,
    /// Sent messages that the peer has not acknowledged: lifecycle id to stream
    /// id and bytes.
    in_flight: HashMap<u64, (u16, usize)>,
    /// The number of messages in `in_flight` for each stream id. A stream id is
    /// here only while the number is not 0.
    unacked: HashMap<u16, usize>,
    next_lifecycle: u64,
    /// Bytes accepted by `write` and not yet acknowledged, on all streams.
    total_buffered: usize,
    last_now: Instant,
    client: bool,
    /// The local side started a shutdown.
    closing: bool,
    local_max_message_size: u32,
    remote_max_message_size: u32,
    /// Bytes that can be buffered across all streams before `available()` is 0.
    max_buffered_amount: usize,
    priority: Arc<dyn ChannelPriority>,
    /// The most bytes of messages kept for streams that are not open yet.
    receive_window: usize,
}

/// This is okay because there is no way for a user of Rtc to interact with the Sctp subsystem
/// in a way that would allow them to observe a potentially broken invariant when catching a panic.
impl UnwindSafe for RtcSctp {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RtcSctpState {
    Uninited,
    AwaitRemoteAssociation,
    AwaitAssociationEstablished,
    Established,
    /// The association is gone (closed, aborted or lost).
    Gone,
}

#[derive(Debug, Default, Clone, Copy)]
struct ResetState {
    /// We asked to reset our outgoing stream.
    outgoing_requested: bool,
    /// The reset of our outgoing stream waits until the peer has acknowledged
    /// every message sent on it (see `reset_outgoing`).
    outgoing_waiting: bool,
    /// The peer reset its stream to us.
    incoming_done: bool,
    /// The peer has reset its side for our outgoing stream.
    outgoing_done: bool,
}

#[derive(Debug)]
struct StreamEntry {
    /// Config as provided when opening the channel. This is None if we discover
    /// the channel from the remote peer before getting a DcepOpen or local open_stream.
    config: Option<ChannelConfig>,
    /// Current state
    state: StreamEntryState,
    /// Actual stream id. Negotiated or automatically allocated.
    id: u16,
    /// If we are to close this entry.
    do_close: bool,
    /// fileOS fork: the peer has reset this stream. Messages that came before
    /// the reset are still given out, but nothing more is sent: dcsctp would
    /// keep it and send it after the reset, on the next channel with this id.
    peer_reset: bool,
    /// Deadline for retrying `open_stream` when it waits.
    open_deadline: Option<Instant>,
    /// Bytes written on this stream and not yet acknowledged by the peer.
    buffered: usize,
    /// If `buffered` drops to or below this, Rtc is to emit an event to the user.
    buffered_threshold: usize,
    /// Messages that came before the stream was open. At most the receive window
    /// of bytes is held: the peer must not send more than that before we read.
    held: VecDeque<Message>,
    /// Bytes in `held`.
    held_bytes: usize,
}

pub(crate) enum SctpEvent {
    Transmit {
        packets: VecDeque<Vec<u8>>,
    },
    Open {
        id: u16,
        label: String,
    },
    Close {
        id: u16,
        /// Whether a reset handshake is outstanding for this stream id.
        reset_pending: bool,
    },
    /// The reset handshake for a closed stream completed in both directions.
    /// The stream id is now safe to be used again.
    ///
    /// Always reported after the `Close` for the same id.
    StreamResetComplete {
        id: u16,
    },
    Data {
        id: u16,
        binary: bool,
        data: Vec<u8>,
    },
    BufferedAmountLow {
        id: u16,
    },
    AssociationLost,
}

/// These are the possible paths:
/// ```text
/// local inited, in-band                                     AwaitOpen -> AwaitDcepAck -> Open
/// local inited, out-of-band                                 AwaitOpen                 -> Open
/// remote inited, in-band     AwaitConfig -> (receive dcep)                            -> Open
/// remote inited, out-of-band AwaitConfig -> (open_stream)                             -> Open
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamEntryState {
    /// A new stream declared locally, not discovered from remote.
    AwaitOpen,
    /// A new stream, discovered from remote. It can either be in-band or out-of band
    /// We will either receive DcepOpen in-band, or a open_stream() call out-of-band.
    AwaitConfig,
    /// If we have sent DcepOpen and are waiting for the ack.
    AwaitDcepAck,
    /// Stream is open, ready to send data.
    Open,
    /// If some error occurs.
    Closed,
}

/// (Low level) configuration for a data channel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChannelConfig {
    /// The label to use for the user to identify the channel.
    pub label: String,
    /// Whether channel is guaranteed ordered delivery of messages.
    pub ordered: bool,
    /// The reliability setting, which can allow to drop messages.
    pub reliability: Reliability,
    /// Whether channel is negotiated in-band (DCEP) or out-of-band.
    /// None means in-band negotiated. Some(stream_id) means out-of-band.
    pub negotiated: Option<u16>,
    /// Protocol name.
    ///
    /// Defaults to ""
    pub protocol: String,
    /// The priority of the channel (RFC 8832): 128 is below normal, 256 normal,
    /// 512 high and 1024 extra high. It is sent in the DCEP open message, and the
    /// [`ChannelPriority`] policy turns it into the weight of the stream.
    ///
    /// fileOS fork: not in upstream str0m. Defaults to 256.
    pub priority: u16,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            label: Default::default(),
            ordered: true,
            reliability: Default::default(),
            negotiated: Default::default(),
            protocol: Default::default(),
            priority: PRIORITY_NORMAL,
        }
    }
}

/// Reliability setting of a data channel.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reliability {
    /// Packets are delivered in order, with retransmits.
    #[default]
    Reliable,
    /// Packets delivered out of order with a max lifetime.
    MaxPacketLifetime {
        /// The lifetime of a packet in milliseconds.
        lifetime: u16,
    },
    /// Packets delivered out of order with a max number of retransmits.
    MaxRetransmits {
        /// Number of retransmits before giving up.
        retransmits: u16,
    },
}

impl StreamEntry {
    fn new(id: u16, state: StreamEntryState) -> Self {
        StreamEntry {
            config: None,
            state,
            id,
            do_close: false,
            peer_reset: false,
            open_deadline: None,
            buffered: 0,
            buffered_threshold: 0,
            held: VecDeque::new(),
            held_bytes: 0,
        }
    }

    fn take_held(&mut self) -> VecDeque<Message> {
        self.held_bytes = 0;
        std::mem::take(&mut self.held)
    }

    fn set_state(&mut self, state: StreamEntryState) -> bool {
        if self.state == state {
            return false;
        }
        debug!("Stream {} {:?} -> {:?}", self.id, self.state, state);
        self.state = state;
        true
    }

    /// How to send user messages on this stream.
    fn send_options(&self, lifecycle_id: Option<LifecycleId>) -> SendOptions {
        let mut options = SendOptions {
            lifecycle_id,
            ..SendOptions::default()
        };
        if let Some(config) = &self.config {
            options.unordered = !config.ordered;
            match config.reliability {
                Reliability::Reliable => {}
                Reliability::MaxPacketLifetime { lifetime } => {
                    options.lifetime = Some(Duration::from_millis(lifetime as u64));
                }
                Reliability::MaxRetransmits { retransmits } => {
                    options.max_retransmissions = Some(retransmits);
                }
            }
        }
        options
    }
}

impl RtcSctp {
    /// A new SCTP for data channels.
    ///
    /// `mtu` is the size of a datagram; SCTP packets get the room that is left
    /// after DTLS. `receive_window` is how much of the incoming messages SCTP holds;
    /// it is made at least as big as `local_max_message_size`, so such a message
    /// can always arrive.
    pub fn new(
        mtu: usize,
        local_max_message_size: u32,
        receive_window: usize,
        now: Instant,
    ) -> Self {
        let options = Options {
            mtu: mtu.saturating_sub(crate::io::MAX_DTLS_OVERHEAD),
            max_message_size: DEFAULT_REMOTE_MAX_MESSAGE_SIZE as usize,
            max_receiver_window_buffer_size: receive_window
                .max(local_max_message_size as usize + 64 * 1024),
            max_send_buffer_size: DCSCTP_SEND_QUEUE_LIMIT,
            per_stream_send_queue_limit: DCSCTP_SEND_QUEUE_LIMIT,
            default_stream_priority: PRIORITY_NORMAL,
            // str0m never gave up on retransmissions, and the dead-line policy is
            // above str0m (in fileos-rtc). Keep that for now.
            max_retransmissions: None,
            max_init_retransmits: None,
            // I-DATA (RFC 8260) where the peer has it, so a small message is not
            // stuck behind a large one in the same packet stream.
            enable_message_interleaving: true,
            // fileOS fork: the default of fileOS for every association: Reno with
            // RACK-TLP and pacing. dcsctp's own default is upstream's (Reno, the
            // 3-dupack rule, no pacing).
            congestion: SctpCongestion::fileos(),
            ..Options::default()
        };
        let socket = dcsctp::new_socket("str0m", &options);
        let receive_window = options.max_receiver_window_buffer_size;

        RtcSctp {
            state: RtcSctpState::Uninited,
            socket,
            epoch: now,
            entries: Vec::new(),
            resets: BTreeMap::new(),
            reset_complete: VecDeque::new(),
            peer_resets: VecDeque::new(),
            events: VecDeque::new(),
            packets: VecDeque::new(),
            pushed_back_transmit: None,
            in_flight: HashMap::new(),
            unacked: HashMap::new(),
            next_lifecycle: 1,
            total_buffered: 0,
            last_now: now,
            client: false,
            closing: false,
            local_max_message_size,
            remote_max_message_size: DEFAULT_REMOTE_MAX_MESSAGE_SIZE,
            max_buffered_amount: DEFAULT_MAX_BUFFERED_AMOUNT,
            priority: Arc::new(DcepPriority),
            receive_window,
        }
    }

    #[cfg(test)]
    pub(crate) fn sctp_mtu(&self) -> usize {
        self.socket.options().mtu
    }

    pub fn is_inited(&self) -> bool {
        self.state != RtcSctpState::Uninited
    }

    pub fn is_closing(&self) -> bool {
        self.socket.state() == SocketState::ShuttingDown
    }

    pub fn is_closed(&self) -> bool {
        self.state == RtcSctpState::Gone
            || (self.is_inited() && self.socket.state() == SocketState::Closed && self.closing)
    }

    pub fn init(
        &mut self,
        client: bool,
        now: Instant,
        remote_max_message_size: Option<u32>,
    ) -> Result<(), SctpError> {
        if self.state != RtcSctpState::Uninited {
            return Err(SctpError::AlreadyInited);
        }

        self.client = client;
        self.set_now(now);

        if let Some(max_msg_size) = remote_max_message_size {
            self.remote_max_message_size = max_msg_size;
        }
        self.apply_remote_max_message_size();

        if client {
            // The DTLS client starts the association.
            debug!("New local association");
            self.socket.connect();
            self.drain_socket();
            set_state(&mut self.state, RtcSctpState::AwaitAssociationEstablished);
        } else {
            // Wait for the remote to start. A socket that is not connected
            // answers an INIT by itself.
            set_state(&mut self.state, RtcSctpState::AwaitRemoteAssociation);
        }

        Ok(())
    }

    pub fn is_client(&self) -> bool {
        self.client
    }

    pub fn local_max_message_size(&self) -> u32 {
        self.local_max_message_size
    }

    /// fileOS fork: sets the retransmission limits of dcsctp (see
    /// `RtcConfig::set_sctp_max_retransmissions`). dcsctp takes them only when the socket is
    /// made, so this makes the socket again with them. It does nothing after `init`.
    pub fn set_retransmit_limits(
        &mut self,
        max_retransmissions: Option<u32>,
        max_init_retransmits: Option<u32>,
    ) {
        if self.is_inited() {
            return;
        }
        let mut options = self.socket.options();
        options.max_retransmissions = max_retransmissions;
        options.max_init_retransmits = max_init_retransmits;
        self.socket = dcsctp::new_socket("str0m", &options);
    }

    pub fn set_max_buffered_amount(&mut self, max_buffered_amount: usize) {
        self.max_buffered_amount = max_buffered_amount;
    }

    pub fn set_priority_policy(&mut self, policy: Arc<dyn ChannelPriority>) {
        self.priority = policy;
    }

    /// fileOS fork: the congestion control, loss detection and pacing of the
    /// association. Only before it starts: the socket is made again with them.
    pub fn set_congestion(&mut self, congestion: SctpCongestion) {
        if self.is_inited() {
            warn!("SCTP congestion settings after the association started are not used");
            return;
        }
        let options = Options {
            congestion,
            ..self.socket.options()
        };
        self.socket = dcsctp::new_socket("str0m", &options);
    }

    /// fileOS fork: offer RFC 9653 zero checksum, with DTLS as the other way to find
    /// damaged packets. dcsctp uses it only when the peer offers the same method; with
    /// any other peer the packets have their checksum. Only before `init`: dcsctp takes
    /// its options when the socket is made, so this makes a new socket.
    pub fn set_zero_checksum(&mut self, enabled: bool) {
        assert!(
            self.state == RtcSctpState::Uninited,
            "set_zero_checksum after init"
        );
        let mut options = self.socket.options();
        options.zero_checksum_alternate_error_detection_method = if enabled {
            ZERO_CHECKSUM_ALTERNATE_ERROR_DETECTION_METHOD_LOWER_LAYER_DTLS
        } else {
            ZERO_CHECKSUM_ALTERNATE_ERROR_DETECTION_METHOD_NONE
        };
        self.socket = dcsctp::new_socket("str0m", &options);
    }

    /// Opens a new stream.
    pub fn open_stream(&mut self, id: u16, config: ChannelConfig) {
        // The channel might already have arrived via SCTP, and if it is negotiated out-of-band
        // we are waiting for the configuration.
        let entry = stream_entry(
            &mut self.entries,
            id,
            StreamEntryState::AwaitOpen,
            "open_stream",
        );

        let in_band = config.negotiated.is_none();

        // Stream should not already have a config, we are either waiting for DcepOpen, or this is
        // out-of-band configuration, in which case this call is setting the config.
        if entry.config.is_some() {
            warn!("Stream is already configured: {}", id);
            entry.do_close = true;
            return;
        }
        entry.config = Some(config);

        // If we are in AwaitConfig, the stream was discovered from the remote peer before
        // we got to do open_stream. This means we _must_ be in the out-of-band track,
        // since we shouldn't call open_stream on remotely started in-band.
        if entry.state == StreamEntryState::AwaitConfig {
            if in_band {
                warn!("open_stream in-band negotiation for remote stream: {}", id);
                entry.do_close = true;
            } else {
                // Out-of-band, and the remote started to send first.
                let config = entry.config.as_ref().expect("config just set");
                let priority = self.priority.priority(config, true).max(1);
                self.socket.set_stream_priority(StreamId(id), priority);
                let label = config.label.clone();
                entry.set_state(StreamEntryState::Open);
                let held = entry.take_held();
                self.events.push_back(SctpEvent::Open { id, label });
                for m in held {
                    self.deliver(m);
                }
            }
        }
    }

    /// Close stream.
    pub fn close_stream(&mut self, id: u16) {
        if let Some(entry) = entry_by_id_mut(&mut self.entries, id) {
            entry.do_close = true;
        }
    }

    pub fn close(&mut self) -> Result<(), SctpError> {
        if !self.is_inited() || self.closing {
            return Ok(());
        }
        self.closing = true;
        match self.socket.state() {
            // A graceful SHUTDOWN: data that is sent goes out first.
            SocketState::Connected => self.socket.shutdown(),
            SocketState::ShuttingDown | SocketState::Closed => {}
            // Not connected yet: ABORT, so `is_closed` becomes true.
            SocketState::Connecting => self.socket.close(),
        }
        self.drain_socket();
        Ok(())
    }

    pub fn is_open(&self, id: u16) -> bool {
        if self.state != RtcSctpState::Established {
            return false;
        }

        let Some(rec) = entry_by_id(&self.entries, id) else {
            return false;
        };

        rec.state == StreamEntryState::Open
    }

    /// Bytes that `write` takes now: the buffer limit less what is not yet
    /// acknowledged by the peer.
    pub fn available(&self) -> usize {
        if self.state != RtcSctpState::Established {
            return 0;
        }
        self.max_buffered_amount.saturating_sub(self.total_buffered)
    }

    pub fn write(&mut self, id: u16, binary: bool, buf: &[u8]) -> Result<usize, SctpError> {
        if self.state != RtcSctpState::Established || self.is_closing() || self.is_closed() {
            return Err(SctpError::WriteBeforeEstablished);
        }

        let idx = entry_index(&self.entries, id).map_err(|_| SctpError::WriteBeforeEstablished)?;
        let entry = &self.entries[idx];
        if entry.state != StreamEntryState::Open || entry.do_close || entry.peer_reset {
            return Err(SctpError::WriteBeforeEstablished);
        }

        let ppid = match (binary, buf.is_empty()) {
            (true, false) => PPID_BINARY,
            (true, true) => PPID_BINARY_EMPTY,
            (false, false) => PPID_STRING,
            (false, true) => PPID_STRING_EMPTY,
        };

        // RFC 8831 section 6.6: an empty message is sent as one 0 byte with the
        // "empty" PPID. SCTP has no DATA chunk with no data.
        let payload = if buf.is_empty() {
            Bytes::from_static(&[0])
        } else {
            Bytes::copy_from_slice(buf)
        };
        let len = payload.len();

        let lifecycle = self.next_lifecycle;
        self.next_lifecycle += 1;
        let options = self.entries[idx].send_options(LifecycleId::new(lifecycle));
        let message = Message::new(StreamId(id), PpId(ppid), payload);

        if let Err(e) = self.socket.send(message, &options) {
            self.drain_socket();
            return Err(SctpError::Send(e));
        }

        self.in_flight.insert(lifecycle, (id, len));
        *self.unacked.entry(id).or_default() += 1;
        self.entries[idx].buffered += len;
        self.total_buffered += len;
        self.drain_socket();

        Ok(buf.len())
    }

    pub fn buffered_amount(&self, id: u16) -> usize {
        entry_by_id(&self.entries, id)
            .map(|e| e.buffered)
            .unwrap_or(0)
    }

    pub fn set_buffered_amount_low_threshold(&mut self, id: u16, threshold: usize) {
        let entry =
            entry_by_id_mut(&mut self.entries, id).expect("stream entry for valid channel id");
        entry.buffered_threshold = threshold;
    }

    fn set_now(&mut self, now: Instant) {
        if now > self.last_now {
            self.last_now = now;
        }
        self.socket.advance_time(self.socket_time(self.last_now));
    }

    fn socket_time(&self, t: Instant) -> SocketTime {
        SocketTime::zero() + t.saturating_duration_since(self.epoch)
    }

    pub fn handle_input(&mut self, now: Instant, data: &[u8]) {
        trace!("Handle input: {}", data.len());
        if !self.is_inited() || self.state == RtcSctpState::Gone {
            return;
        }
        self.set_now(now);
        self.socket.handle_input(Bytes::copy_from_slice(data));
        self.drain_socket();
    }

    pub fn handle_timeout(&mut self, now: Instant, wake: &mut Wake) {
        if self.state == RtcSctpState::Uninited {
            // Need to call `init()` before any timeouts are accepted.
            wake.no_events();
            wake.no_timeout();
            return;
        }

        let before_timeout = self.socket.poll_timeout();
        let before_events = self.packets.len() + self.events.len();

        // Remove closed entries.
        self.entries.retain(|e| e.state != StreamEntryState::Closed);

        self.set_now(now);
        self.drain_socket();

        if self.packets.len() + self.events.len() == before_events {
            wake.no_events();
        }
        let retrying = self
            .entries
            .iter()
            .any(|e| e.state == StreamEntryState::AwaitOpen && e.open_deadline.is_some());
        if !retrying && self.socket.poll_timeout() == before_timeout {
            wake.no_timeout();
        }
    }

    /// Takes every event out of the socket.
    fn drain_socket(&mut self) {
        while let Some(e) = self.socket.poll_event() {
            match e {
                SocketEvent::SendPacket(p) => self.packets.push_back(Vec::from(p)),
                SocketEvent::OnConnected() => {
                    debug!("SCTP association established");
                    self.apply_remote_max_message_size();
                    if self.state != RtcSctpState::Gone {
                        set_state(&mut self.state, RtcSctpState::Established);
                    }
                }
                SocketEvent::OnClosed() => {
                    debug!("Association closed");
                    self.association_gone();
                }
                SocketEvent::OnAborted(kind, reason) => {
                    debug!("Association aborted: {:?} {}", kind, reason);
                    self.association_gone();
                }
                SocketEvent::OnConnectionRestarted() => {
                    debug!("Association restarted by the peer");
                }
                SocketEvent::OnError(kind, reason) => {
                    debug!("SCTP error: {:?} {}", kind, reason);
                }
                SocketEvent::OnBufferedAmountLow(_) | SocketEvent::OnTotalBufferedAmountLow() => {
                    // str0m counts buffered bytes until they are acknowledged, see `write`.
                }
                SocketEvent::OnStreamsResetFailed(ids) => {
                    // The id stays held back: we can not know the peer is done with it.
                    debug!("Stream reset failed: {:?}", ids);
                }
                SocketEvent::OnStreamsResetPerformed(ids) => {
                    for StreamId(id) in ids {
                        self.resets.entry(id).or_default().outgoing_done = true;
                        self.maybe_reset_complete(id);
                    }
                }
                SocketEvent::OnIncomingStreamReset(ids) => {
                    for StreamId(id) in ids {
                        debug!("Stream {} reset by the peer", id);
                        let reset = self.resets.entry(id).or_default();
                        reset.incoming_done = true;
                        // Reset our side too, as browsers do, so the id can be used again.
                        // This does not wait for our data on the stream: the peer has
                        // closed the channel and drops what comes on it.
                        if !reset.outgoing_requested {
                            reset.outgoing_requested = true;
                            if self.socket.reset_streams(&[StreamId(id)]).is_err() {
                                reset.outgoing_done = true;
                            }
                        }
                        // fileOS fork: messages that came before the reset may
                        // still wait in the socket. `do_poll` closes the channel
                        // after it has given them out. Until then no write is
                        // taken (see `peer_reset`). An AwaitOpen entry is a new
                        // channel of ours waiting on the same id: not touched.
                        if let Some(entry) = entry_by_id_mut(&mut self.entries, id) {
                            if entry.state != StreamEntryState::Closed
                                && entry.state != StreamEntryState::AwaitOpen
                            {
                                entry.peer_reset = true;
                            }
                        }
                        self.peer_resets.push_back(id);
                        self.maybe_reset_complete(id);
                    }
                }
                SocketEvent::OnLifecycleEnd(lid) => self.lifecycle_end(lid.value()),
                SocketEvent::OnLifecycleMessageFullySent(_)
                | SocketEvent::OnLifecycleMessageMaybeExpired(_)
                | SocketEvent::OnLifecycleMessageExpired(_)
                | SocketEvent::OnLifecycleMessageDelivered(_) => {}
            }
        }
    }

    fn association_gone(&mut self) {
        if self.state == RtcSctpState::Gone {
            return;
        }
        set_state(&mut self.state, RtcSctpState::Gone);
        // No reset can complete on a dead association.
        self.resets.clear();
        self.reset_complete.clear();
        self.peer_resets.clear();
        if !self.closing {
            self.events.push_back(SctpEvent::AssociationLost);
        }
    }

    /// A sent message is acknowledged, or dropped by partial reliability.
    fn lifecycle_end(&mut self, lifecycle: u64) {
        let Some((id, len)) = self.in_flight.remove(&lifecycle) else {
            return;
        };
        self.total_buffered = self.total_buffered.saturating_sub(len);
        if let Some(n) = self.unacked.get_mut(&id) {
            *n -= 1;
            if *n == 0 {
                self.unacked.remove(&id);
                self.start_waiting_reset(id);
            }
        }
        let Some(entry) = entry_by_id_mut(&mut self.entries, id) else {
            return;
        };
        let before = entry.buffered;
        entry.buffered = entry.buffered.saturating_sub(len);
        if before > entry.buffered_threshold && entry.buffered <= entry.buffered_threshold {
            self.events.push_back(SctpEvent::BufferedAmountLow { id });
        }
    }

    fn maybe_reset_complete(&mut self, id: u16) {
        let Some(reset) = self.resets.get(&id) else {
            return;
        };
        if reset.incoming_done && reset.outgoing_done {
            debug!("Stream {} reset complete", id);
            self.resets.remove(&id);
            self.reset_complete.push_back(id);
        }
    }

    pub fn poll(&mut self) -> Option<SctpEvent> {
        let r = self.do_poll();

        if let Some(r) = &r {
            trace!("Poll {:?}", r);
        }

        r
    }

    pub fn do_poll(&mut self) -> Option<SctpEvent> {
        // DCEP writes and stream closes can leave more work. Restart until
        // that work is drained before reporting None: the RTC caches an idle
        // result. Use a loop so draining many channels does not grow the stack.
        'restart: loop {
            if self.state == RtcSctpState::Uninited {
                // Need to call `init()` before any polling starts.
                return None;
            }

            // Remove closed entries. handle_timeout() also does this, but the
            // remote can reuse a stream id (its reset handshake completed) before
            // our next timeout.
            self.entries.retain(|e| e.state != StreamEntryState::Closed);

            if let Some(t) = self.pushed_back_transmit.take() {
                return Some(SctpEvent::Transmit { packets: t });
            }

            if !self.packets.is_empty() {
                let packets = std::mem::take(&mut self.packets);
                return Some(SctpEvent::Transmit { packets });
            }

            if let Some(e) = self.events.pop_front() {
                return Some(e);
            }

            // Must wait for association state to be established before opening streams.
            if self.state != RtcSctpState::Established {
                return None;
            }

            for idx in 0..self.entries.len() {
                if self.entries[idx].do_close && self.entries[idx].state != StreamEntryState::Closed
                {
                    return Some(self.close_entry(idx));
                }

                if self.entries[idx].state == StreamEntryState::AwaitOpen {
                    match self.try_open(idx) {
                        OpenResult::Wait => continue,
                        OpenResult::Event(e) => return Some(e),
                        OpenResult::Restart => continue 'restart,
                    }
                }
            }

            if let Some(message) = self.socket.get_next_message() {
                self.handle_message(message);
                continue 'restart;
            }

            // The peer reset these streams, and every message that came before
            // the reset is given out (above). Close the channels now.
            if let Some(id) = self.peer_resets.pop_front() {
                // Only a live entry has anything to drop. An AwaitOpen
                // entry is a new channel waiting on the same id: it must
                // not be killed by the old one going away.
                if let Some(entry) = entry_by_id_mut(&mut self.entries, id) {
                    if entry.state != StreamEntryState::Closed
                        && entry.state != StreamEntryState::AwaitOpen
                    {
                        entry.do_close = true;
                    }
                }
                continue 'restart;
            }

            // Reset completions are reported last. Reaching here means the entry loop had
            // no `Close` left to emit, so the close for a released id has been delivered.
            if let Some(id) = self.reset_complete.pop_front() {
                return Some(SctpEvent::StreamResetComplete { id });
            }

            return None;
        }
    }

    /// Opens a locally declared stream, if the association lets us.
    fn try_open(&mut self, idx: usize) -> OpenResult {
        let id = self.entries[idx].id;

        if self.resets.contains_key(&id) {
            // RFC 6525 reset handshake for an earlier channel on this stream id
            // is not done. Stay in AwaitOpen and retry until past the deadline.
            let deadline = *self.entries[idx]
                .open_deadline
                .get_or_insert(self.last_now + STREAM_OPEN_TIMEOUT);
            if self.last_now < deadline {
                debug!("Stream {} open waits for an earlier reset", id);
                return OpenResult::Wait;
            }
            debug!(
                "Opening stream {} failed: the earlier reset did not finish",
                id
            );
            return OpenResult::Event(self.close_entry(idx));
        }

        let entry = &mut self.entries[idx];
        entry.open_deadline = None;
        let config = entry.config.as_ref().expect("config if AwaitOpen");
        let priority = self.priority.priority(config, true).max(1);
        self.socket.set_stream_priority(StreamId(id), priority);

        if config.negotiated.is_none() {
            // In-band: send DCEP open. It is always ordered and reliable (RFC 8832, section 6).
            let dcep: DcepOpen = config.into();
            let Some(buf) = dcep.marshal() else {
                warn!("Label or protocol too long on stream {}", id);
                return OpenResult::Event(self.close_entry(idx));
            };
            let message = Message::new(StreamId(id), PpId(PPID_DCEP), Bytes::from(buf));
            match self.socket.send(message, &SendOptions::default()) {
                Ok(()) => {
                    self.entries[idx].set_state(StreamEntryState::AwaitDcepAck);
                    self.drain_socket();
                    OpenResult::Restart
                }
                Err(e) => {
                    warn!("Failed to write DCEP open on stream {}: {:?}", id, e);
                    self.drain_socket();
                    OpenResult::Event(self.close_entry(idx))
                }
            }
        } else {
            // Out-of-band: open now.
            let label = config.label.clone();
            entry.set_state(StreamEntryState::Open);
            let held = entry.take_held();
            for m in held {
                self.deliver(m);
            }
            OpenResult::Event(SctpEvent::Open { id, label })
        }
    }

    /// Marks the entry closed, starts the reset of its stream, and gives the event.
    fn close_entry(&mut self, idx: usize) -> SctpEvent {
        let entry = &mut self.entries[idx];
        entry.do_close = true;
        entry.take_held();
        entry.set_state(StreamEntryState::Closed);
        let id = entry.id;
        let reset_pending = self.sctp_propagate_close(id);
        SctpEvent::Close { id, reset_pending }
    }

    /// Handles one message the socket has put together.
    fn handle_message(&mut self, message: Message) {
        let id = message.stream_id.0;

        // fileOS fork: we closed the channel on this id and the peer has not
        // reset its side yet, so the message is for the old channel. Drop it
        // here; it must not be held for a new channel on the same id.
        let live = entry_by_id(&self.entries, id).is_some_and(|e| {
            e.state != StreamEntryState::Closed && e.state != StreamEntryState::AwaitOpen
        });
        let old = self
            .resets
            .get(&id)
            .is_some_and(|r| r.outgoing_requested && !r.incoming_done);
        if old && !live {
            debug!("Drop a message on stream {}: the channel is closed", id);
            return;
        }

        let entry = stream_entry(
            &mut self.entries,
            id,
            StreamEntryState::AwaitConfig,
            "incoming message",
        );

        // fileOS fork: the entry can be made here, after the peer's reset was
        // seen: the messages before the reset come out of the socket later.
        // They belong to the channel the peer has reset, so no write is taken.
        if entry.state != StreamEntryState::AwaitOpen && self.peer_resets.contains(&id) {
            entry.peer_reset = true;
        }

        if message.ppid.0 != PPID_DCEP {
            if matches!(
                entry.state,
                StreamEntryState::AwaitOpen | StreamEntryState::AwaitConfig
            ) {
                // The peer sent on a stream that is not open here yet (a negotiated
                // channel that we did not open yet). Keep it until the stream opens.
                let held_total: usize = self.entries.iter().map(|e| e.held_bytes).sum();
                let entry = entry_by_id_mut(&mut self.entries, id).expect("entry");
                if held_total + message.payload.len() > self.receive_window {
                    warn!(
                        "Drop a message on stream {} that is not open: too much held",
                        id
                    );
                    return;
                }
                entry.held_bytes += message.payload.len();
                entry.held.push_back(message);
                return;
            }
            if entry.state == StreamEntryState::AwaitDcepAck {
                // RFC 8832, section 6: a user message on the stream means the
                // peer got our DATA_CHANNEL_OPEN, as an ack does.
                entry.set_state(StreamEntryState::Open);
                let label = entry
                    .config
                    .as_ref()
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                self.events.push_back(SctpEvent::Open { id, label });
            }
            self.deliver(message);
            return;
        }

        // It's Dcep, either a DcepOpen or DcepAck.
        match entry.state {
            // We are in AwaitConfig state which means we are either going to get it via
            // the DcepOpen, or by an out-of-band configuration via open_stream.
            // This indicates we are doing in-band.
            StreamEntryState::AwaitConfig => {
                let dcep: DcepOpen = match message.payload.as_ref().try_into() {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Failed to read incoming DCEP {}: {:?}", id, e);
                        entry.do_close = true;
                        return;
                    }
                };

                if entry.config.is_none() {
                    entry.config = Some((&dcep).into());
                } else {
                    warn!("Received DcepOpen for configured stream: {}", id);
                }

                let config = entry.config.as_ref().expect("config just set");
                let priority = self.priority.priority(config, false).max(1);
                self.socket.set_stream_priority(StreamId(id), priority);

                let ack = Message::new(
                    StreamId(id),
                    PpId(PPID_DCEP),
                    Bytes::from(DcepAck.marshal()),
                );
                // fileOS fork: the peer has reset the stream already, so it
                // gets no ack: dcsctp would send it on the next channel with
                // this id. The channel still opens here to give out the data.
                let sent = if entry.peer_reset {
                    Ok(())
                } else {
                    self.socket.send(ack, &SendOptions::default())
                };
                match sent {
                    Ok(()) => {
                        let entry = entry_by_id_mut(&mut self.entries, id).expect("entry");
                        entry.set_state(StreamEntryState::Open);
                        let held = entry.take_held();
                        self.events.push_back(SctpEvent::Open {
                            id,
                            label: dcep.label,
                        });
                        for m in held {
                            self.deliver(m);
                        }
                    }
                    Err(e) => {
                        warn!("Failed to write DCEP ack on stream {}: {:?}", id, e);
                        let entry = entry_by_id_mut(&mut self.entries, id).expect("entry");
                        entry.do_close = true;
                    }
                }
                self.drain_socket();
            }
            StreamEntryState::AwaitDcepAck => {
                let res: Result<DcepAck, _> = message.payload.as_ref().try_into();

                if let Err(e) = res {
                    warn!("Failed to read incoming DCEP ACK {}: {:?}", id, e);
                    entry.do_close = true;
                    return;
                }

                entry.set_state(StreamEntryState::Open);
                let config = entry.config.as_ref().expect("config when DcepAck");
                let label = config.label.clone();
                self.events.push_back(SctpEvent::Open { id, label });
            }
            StreamEntryState::Closed => {}
            _ => {
                warn!(
                    "Stream {} in wrong state when receiving DCEP: {:?}",
                    id, entry.state
                );
                entry.do_close = true;
            }
        }
    }

    /// Gives a user message to the caller.
    fn deliver(&mut self, message: Message) {
        let id = message.stream_id.0;
        let (binary, empty) = match message.ppid.0 {
            PPID_STRING => (false, false),
            PPID_BINARY => (true, false),
            PPID_STRING_EMPTY => (false, true),
            PPID_BINARY_EMPTY => (true, true),
            PPID_STRING_PARTIAL | PPID_BINARY_PARTIAL => {
                warn!(
                    "Drop a message with a deprecated partial PPID on stream {}",
                    id
                );
                return;
            }
            other => {
                warn!(
                    "Drop a message with unknown PPID {} on stream {}",
                    other, id
                );
                return;
            }
        };

        if let Some(entry) = entry_by_id(&self.entries, id) {
            if entry.do_close || entry.state == StreamEntryState::Closed {
                return;
            }
        }

        let limit = self.local_max_message_size as usize;
        if !empty && limit != 0 && message.payload.len() > limit {
            warn!(
                "Drop a message of {} bytes on stream {}: more than our limit of {}",
                message.payload.len(),
                id,
                limit
            );
            return;
        }

        let data = if empty {
            Vec::new()
        } else {
            Vec::from(message.payload)
        };
        self.events.push_back(SctpEvent::Data { id, binary, data });
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        let socket_timeout = if self.is_inited() {
            let t = self.socket.poll_timeout();
            (t != SocketTime::infinite_future()).then(|| self.epoch + (t - SocketTime::zero()))
        } else {
            None
        };

        // Wakeup backstop for entries whose open is waiting for an earlier reset.
        let retry_timeout = self
            .entries
            .iter()
            .any(|e| e.state == StreamEntryState::AwaitOpen && e.open_deadline.is_some())
            .then(|| self.last_now + STREAM_OPEN_RETRY_INTERVAL);

        match (socket_timeout, retry_timeout) {
            (Some(a), Some(r)) => Some(a.min(r)),
            (a, r) => a.or(r),
        }
    }

    pub fn push_back_transmit(&mut self, data: VecDeque<Vec<u8>>) {
        trace!("Push back transmit: {}", data.len());
        assert!(self.pushed_back_transmit.is_none());
        self.pushed_back_transmit = Some(data);
    }

    /// The send limit from the peer's `a=max-message-size` (0 is no limit).
    #[cfg(test)]
    pub(crate) fn remote_max_message_size(&self) -> u32 {
        self.remote_max_message_size
    }

    pub fn config(&self, sctp_stream_id: u16) -> Option<&ChannelConfig> {
        entry_by_id(&self.entries, sctp_stream_id).and_then(|s| s.config.as_ref())
    }

    /// Resets the outgoing sctp stream, so the peer closes too and the id can be used again.
    ///
    /// Returns whether a reset handshake is outstanding for `stream_id`.
    fn sctp_propagate_close(&mut self, stream_id: u16) -> bool {
        let connected = self.state == RtcSctpState::Established
            && self.socket.state() == SocketState::Connected;
        let requested = self
            .resets
            .get(&stream_id)
            .is_some_and(|r| r.outgoing_requested);

        if connected && !requested {
            if let Err(e) = self.reset_outgoing(stream_id) {
                debug!("No reset of stream {}: {:?}", stream_id, e);
            }
            self.drain_socket();
        }

        self.resets.contains_key(&stream_id)
    }

    /// Asks to reset our outgoing stream `id`, now or when the peer has
    /// acknowledged every message sent on it.
    ///
    /// fileOS fork: dcsctp drops the messages of a stream that are queued and
    /// not yet started when the stream is reset. So a close right after a
    /// `write` would lose data that `write` took. Upstream str0m on sctp-proto
    /// does not lose it: sctp-proto sends the reset only when the stream has no
    /// unacknowledged data. We do the same, so all data written before a close
    /// is delivered (or dropped by the partial reliability of the channel), as
    /// in browsers.
    fn reset_outgoing(&mut self, id: u16) -> Result<(), ResetStreamsError> {
        if self.unacked.contains_key(&id) {
            debug!("Stream {} reset waits for its data to be acknowledged", id);
            let reset = self.resets.entry(id).or_default();
            reset.outgoing_requested = true;
            reset.outgoing_waiting = true;
            return Ok(());
        }
        self.socket.reset_streams(&[StreamId(id)])?;
        self.resets.entry(id).or_default().outgoing_requested = true;
        Ok(())
    }

    /// Sends the reset of our outgoing stream `id` if it waits for the data on
    /// the stream to be acknowledged, and that is now done.
    fn start_waiting_reset(&mut self, id: u16) {
        let Some(reset) = self.resets.get_mut(&id) else {
            return;
        };
        if !reset.outgoing_waiting {
            return;
        }
        reset.outgoing_waiting = false;
        if let Err(e) = self.socket.reset_streams(&[StreamId(id)]) {
            // The `Close` already said a reset is coming, so the id is held. No
            // reset can come now: let the id go.
            debug!("No reset of stream {}: {:?}", id, e);
            self.resets.remove(&id);
            self.reset_complete.push_back(id);
        }
    }

    fn apply_remote_max_message_size(&mut self) {
        // 0 means the peer takes any size (RFC 8841, section 6).
        let limit = match self.remote_max_message_size {
            0 => usize::MAX,
            n => n as usize,
        };
        self.socket.set_max_message_size(limit);
    }
}

enum OpenResult {
    /// The open waits; look at the next entry.
    Wait,
    /// Give this event.
    Event(SctpEvent),
    /// The open sent something; poll again from the start.
    Restart,
}

fn set_state(current_state: &mut RtcSctpState, state: RtcSctpState) {
    if *current_state != state {
        debug!("{:?} => {:?}", current_state, state);
        *current_state = state;
    }
}

fn entry_index(entries: &[StreamEntry], id: u16) -> Result<usize, usize> {
    entries.binary_search_by_key(&id, |e| e.id)
}

fn entry_by_id(entries: &[StreamEntry], id: u16) -> Option<&StreamEntry> {
    entry_index(entries, id).ok().map(|i| &entries[i])
}

fn entry_by_id_mut(entries: &mut [StreamEntry], id: u16) -> Option<&mut StreamEntry> {
    entry_index(entries, id).ok().map(|i| &mut entries[i])
}

fn stream_entry<'a>(
    entries: &'a mut Vec<StreamEntry>,
    id: u16,
    initial_state: StreamEntryState,
    reason: &'static str,
) -> &'a mut StreamEntry {
    let idx = match entry_index(entries, id) {
        Ok(idx) => idx,
        Err(idx) => {
            debug!("New stream {} ({:?}): {}", id, initial_state, reason);
            entries.insert(idx, StreamEntry::new(id, initial_state));
            idx
        }
    };

    &mut entries[idx]
}

impl fmt::Debug for SctpEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transmit { packets } => f
                .debug_struct("Transmit")
                .field("packets", &packets.len())
                .finish(),
            Self::Open { id, label } => f
                .debug_struct("Open")
                .field("id", id)
                .field("label", label)
                .finish(),
            Self::Close { id, reset_pending } => f
                .debug_struct("Close")
                .field("id", id)
                .field("reset_pending", reset_pending)
                .finish(),
            Self::StreamResetComplete { id } => f
                .debug_struct("StreamResetComplete")
                .field("id", id)
                .finish(),
            Self::Data { id, binary, data } => f
                .debug_struct("Data")
                .field("id", id)
                .field("binary", binary)
                .field("data", &data.len())
                .finish(),
            Self::BufferedAmountLow { id } => {
                f.debug_struct("BufferedAmountLow").field("id", id).finish()
            }
            Self::AssociationLost => f.debug_struct("AssociationLost").finish(),
        }
    }
}

impl From<&ChannelConfig> for DcepOpen {
    fn from(v: &ChannelConfig) -> Self {
        let (channel_type, reliability_parameter) = (&v.reliability).into();
        DcepOpen {
            unordered: !v.ordered,
            channel_type,
            reliability_parameter,
            priority: v.priority,
            label: v.label.clone(),
            protocol: v.protocol.clone(),
        }
    }
}

impl From<&Reliability> for (ChannelType, u32) {
    fn from(v: &Reliability) -> Self {
        match v {
            Reliability::Reliable => (ChannelType::Reliable, 0),
            Reliability::MaxPacketLifetime { lifetime } => (ChannelType::Timed, *lifetime as u32),
            Reliability::MaxRetransmits { retransmits } => {
                (ChannelType::Rexmit, *retransmits as u32)
            }
        }
    }
}

impl From<&DcepOpen> for ChannelConfig {
    fn from(v: &DcepOpen) -> Self {
        ChannelConfig {
            label: v.label.clone(),
            ordered: !v.unordered,
            reliability: (v.channel_type, v.reliability_parameter).into(),
            negotiated: None,
            protocol: v.protocol.clone(),
            priority: v.priority,
        }
    }
}

impl From<(ChannelType, u32)> for Reliability {
    fn from((r, p): (ChannelType, u32)) -> Self {
        // The DCEP parameter is 32 bits; the API keeps 16 (as upstream str0m).
        let p = p.min(u16::MAX as u32) as u16;
        match r {
            ChannelType::Reliable => Reliability::Reliable,
            ChannelType::Rexmit => Reliability::MaxRetransmits { retransmits: p },
            ChannelType::Timed => Reliability::MaxPacketLifetime { lifetime: p },
        }
    }
}

#[cfg(test)]
mod tests;
