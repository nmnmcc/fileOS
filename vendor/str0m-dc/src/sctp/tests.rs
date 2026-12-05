// SPDX-License-Identifier: MIT OR Apache-2.0
// fileOS fork: tests of the SCTP glue on dcsctp. Two `RtcSctp` are joined
// straight, with no DTLS, so the tests look at SCTP only.

use std::time::{Duration, Instant};

use str0m_proto::DATAGRAM_MTU_TARGET;

use super::*;
use crate::poll::Readiness;

fn new_sctp(now: Instant) -> RtcSctp {
    RtcSctp::new(
        DATAGRAM_MTU_TARGET,
        LOCAL_MAX_MESSAGE_SIZE,
        DEFAULT_RECEIVE_WINDOW,
        now,
    )
}

/// Two joined `RtcSctp`, with the events that are not packets kept for the test.
struct Pair {
    now: Instant,
    a: RtcSctp,
    b: RtcSctp,
    a_events: Vec<SctpEvent>,
    b_events: Vec<SctpEvent>,
    /// Drop every packet from a to b while set.
    drop_a_to_b: bool,
    /// The checksum field of every packet a sent and b sent (for RFC 9653).
    a_sums: Vec<u32>,
    b_sums: Vec<u32>,
}

impl Pair {
    fn new() -> Self {
        Self::with(|_| {}, |_| {})
    }

    fn with(fa: impl FnOnce(&mut RtcSctp), fb: impl FnOnce(&mut RtcSctp)) -> Self {
        let now = Instant::now();
        let mut a = new_sctp(now);
        let mut b = new_sctp(now);
        fa(&mut a);
        fb(&mut b);
        a.init(true, now, None).unwrap();
        b.init(false, now, None).unwrap();
        let mut p = Pair {
            now,
            a,
            b,
            a_events: vec![],
            b_events: vec![],
            drop_a_to_b: false,
            a_sums: vec![],
            b_sums: vec![],
        };
        p.run(Duration::from_millis(50));
        assert!(p.a.is_open_assoc());
        assert!(p.b.is_open_assoc());
        p
    }

    /// Moves packets and events until both sides are quiet.
    fn pump(&mut self) {
        loop {
            let mut moved = false;
            while let Some(e) = self.a.poll() {
                moved = true;
                match e {
                    SctpEvent::Transmit { packets } => {
                        self.a_sums
                            .extend(packets.iter().map(|p| checksum_field(p)));
                        if !self.drop_a_to_b {
                            for p in packets {
                                self.b.handle_input(self.now, &p);
                            }
                        }
                    }
                    e => self.a_events.push(e),
                }
            }
            while let Some(e) = self.b.poll() {
                moved = true;
                match e {
                    SctpEvent::Transmit { packets } => {
                        self.b_sums
                            .extend(packets.iter().map(|p| checksum_field(p)));
                        for p in packets {
                            self.a.handle_input(self.now, &p);
                        }
                    }
                    e => self.b_events.push(e),
                }
            }
            if !moved {
                break;
            }
        }
    }

    /// Lets time go on by `d`, with timers, in small steps.
    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        loop {
            self.pump();
            let next = [self.a.poll_timeout(), self.b.poll_timeout()]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(end)
                .min(end)
                .max(self.now + Duration::from_millis(1));
            if next > end {
                break;
            }
            self.now = next;
            let mut r = Readiness::idle();
            self.a.handle_timeout(self.now, &mut r.wake());
            self.b.handle_timeout(self.now, &mut r.wake());
            if self.now >= end {
                self.pump();
                break;
            }
        }
    }

    fn take_b_data(&mut self) -> Vec<(u16, bool, Vec<u8>)> {
        let mut out = vec![];
        self.b_events.retain(|e| match e {
            SctpEvent::Data { id, binary, data } => {
                out.push((*id, *binary, data.clone()));
                false
            }
            _ => true,
        });
        out
    }
}

impl RtcSctp {
    fn is_open_assoc(&self) -> bool {
        self.state == RtcSctpState::Established
    }
}

/// The checksum field of an SCTP packet (RFC 9260, section 3.1).
fn checksum_field(packet: &[u8]) -> u32 {
    u32::from_be_bytes(packet[8..12].try_into().unwrap())
}

fn opened(events: &[SctpEvent], want: u16) -> bool {
    events
        .iter()
        .any(|e| matches!(e, SctpEvent::Open { id, .. } if *id == want))
}

#[test]
fn readiness_uninitialized_sctp_timeout_does_not_wake() {
    let now = Instant::now();
    let mut sctp = new_sctp(now);
    let mut readiness = Readiness::idle();
    sctp.handle_timeout(now, &mut readiness.wake());
    assert!(!readiness.wants_events());
    assert!(!readiness.wants_timeout());
    assert!(sctp.poll_timeout().is_none());
    assert!(sctp.poll().is_none());
}

#[test]
fn readiness_passive_sctp_has_no_events() {
    let now = Instant::now();
    let mut sctp = new_sctp(now);
    sctp.init(false, now, None).unwrap();
    let mut readiness = Readiness::idle();
    sctp.handle_timeout(now, &mut readiness.wake());
    assert!(!readiness.wants_events());
    assert!(sctp.poll().is_none());
}

#[test]
fn readiness_sctp_retransmission_keeps_both_signals() {
    let now = Instant::now();
    let mut sctp = new_sctp(now);
    sctp.init(true, now, None).unwrap();
    while sctp.poll().is_some() {}
    let deadline = sctp.poll_timeout().unwrap();
    let mut readiness = Readiness::idle();
    sctp.handle_timeout(deadline, &mut readiness.wake());
    assert!(readiness.wants_events());
    assert!(readiness.wants_timeout());
    assert!(matches!(sctp.poll(), Some(SctpEvent::Transmit { .. })));
    assert!(sctp.poll_timeout().unwrap() > deadline);
}

#[test]
fn init_twice_is_an_error() {
    let now = Instant::now();
    let mut sctp = new_sctp(now);
    sctp.init(true, now, None).unwrap();
    assert_eq!(sctp.init(true, now, None), Err(SctpError::AlreadyInited));
}

#[test]
fn sctp_packets_leave_room_for_dtls() {
    let sctp = new_sctp(Instant::now());
    assert_eq!(
        sctp.sctp_mtu(),
        DATAGRAM_MTU_TARGET - crate::io::MAX_DTLS_OVERHEAD
    );
}

#[test]
fn dcep_open_ack_and_data() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        label: "chat".into(),
        protocol: "proto".into(),
        priority: 512,
        ..Default::default()
    };
    p.a.open_stream(0, config.clone());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.a_events, 0), "{:?}", p.a_events);
    assert!(opened(&p.b_events, 0), "{:?}", p.b_events);
    // The peer sees the config from the DCEP open, priority too.
    assert_eq!(p.b.config(0), Some(&config));
    assert_eq!(p.a.socket.get_stream_priority(StreamId(0)), 512);
    assert_eq!(p.b.socket.get_stream_priority(StreamId(0)), 512);

    assert_eq!(p.a.write(0, true, b"hello").unwrap(), 5);
    assert_eq!(p.a.write(0, false, b"text").unwrap(), 4);
    p.run(Duration::from_millis(10));
    assert_eq!(
        p.take_b_data(),
        vec![(0, true, b"hello".to_vec()), (0, false, b"text".to_vec())]
    );
}

#[test]
fn empty_messages_are_one_zero_byte_with_the_empty_ppid() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));

    assert_eq!(p.a.write(0, true, b"").unwrap(), 0);
    assert_eq!(p.a.write(0, false, b"").unwrap(), 0);
    // Give a's packets to b by hand: `poll` would take the messages out.
    while let Some(e) = p.a.poll() {
        if let SctpEvent::Transmit { packets } = e {
            for pk in packets {
                p.b.handle_input(p.now, &pk);
            }
        }
    }
    // Look at what SCTP got before str0m turns it into events.
    let m1 = p.b.socket.get_next_message().unwrap();
    let m2 = p.b.socket.get_next_message().unwrap();
    assert_eq!(
        (m1.ppid.0, &m1.payload[..]),
        (PPID_BINARY_EMPTY, &[0u8][..])
    );
    assert_eq!(
        (m2.ppid.0, &m2.payload[..]),
        (PPID_STRING_EMPTY, &[0u8][..])
    );
    p.b.handle_message(m1);
    p.b.handle_message(m2);
    p.pump();
    assert_eq!(p.take_b_data(), vec![(0, true, vec![]), (0, false, vec![])]);
}

#[test]
fn data_before_ack_opens_the_channel() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    // Send the DCEP open, but keep everything from b away from a.
    while let Some(e) = p.a.poll() {
        if let SctpEvent::Transmit { packets } = e {
            for pk in packets {
                p.b.handle_input(p.now, &pk);
            }
        }
    }
    assert!(!opened(&p.a_events, 0));
    // A user message comes before the ack (RFC 8832, section 6).
    let m = Message::new(StreamId(0), PpId(PPID_BINARY), Bytes::from_static(b"x"));
    p.a.handle_message(m);
    let mut events = vec![];
    while let Some(e) = p.a.poll() {
        if !matches!(e, SctpEvent::Transmit { .. }) {
            events.push(e);
        }
    }
    assert!(
        matches!(events[0], SctpEvent::Open { id: 0, .. }),
        "{events:?}"
    );
    assert!(
        matches!(events[1], SctpEvent::Data { id: 0, .. }),
        "{events:?}"
    );
    assert!(p.a.is_open(0));
}

#[test]
fn negotiated_channel_on_both_sides() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        label: "n".into(),
        negotiated: Some(7),
        ..Default::default()
    };
    p.a.open_stream(7, config.clone());
    p.b.open_stream(7, config);
    p.run(Duration::from_millis(10));
    assert!(opened(&p.a_events, 7));
    assert!(opened(&p.b_events, 7));
    p.a.write(7, true, b"n1").unwrap();
    p.run(Duration::from_millis(10));
    assert_eq!(p.take_b_data(), vec![(7, true, b"n1".to_vec())]);
}

#[test]
fn negotiated_data_before_local_open_is_kept() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        label: "n".into(),
        negotiated: Some(3),
        ..Default::default()
    };
    p.a.open_stream(3, config.clone());
    p.run(Duration::from_millis(10));
    p.a.write(3, true, b"early").unwrap();
    p.run(Duration::from_millis(10));
    assert!(p.take_b_data().is_empty());
    p.b.open_stream(3, config);
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 3));
    assert_eq!(p.take_b_data(), vec![(3, true, b"early".to_vec())]);
}

#[test]
fn close_resets_both_ways_and_frees_the_id() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    p.a.close_stream(0);
    p.run(Duration::from_millis(50));
    let a_close = p
        .a_events
        .iter()
        .position(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
        .expect("a closes");
    let a_done = p
        .a_events
        .iter()
        .position(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
        .expect("a reset completes");
    assert!(a_close < a_done);
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
    );
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
    );

    // The id can be used again.
    p.a_events.clear();
    p.b_events.clear();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.a_events, 0));
    assert!(opened(&p.b_events, 0));
    p.a.write(0, true, b"again").unwrap();
    p.run(Duration::from_millis(10));
    assert_eq!(p.take_b_data(), vec![(0, true, b"again".to_vec())]);
}

/// dcsctp drops queued messages of a stream it resets. A close right after
/// writes must still deliver every message, and the id is free after that.
#[test]
fn close_after_writes_delivers_everything() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));
    for i in 0..100u8 {
        assert_eq!(p.a.write(0, true, &[i; 1000]).unwrap(), 1000);
    }
    p.a.close_stream(0);
    p.run(Duration::from_secs(5));
    let data = p.take_b_data();
    assert_eq!(data.len(), 100);
    for (i, (id, binary, d)) in data.iter().enumerate() {
        assert_eq!((*id, *binary), (0, true));
        assert_eq!(d, &vec![i as u8; 1000]);
    }
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
    );
    assert!(
        p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
    );
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
    );
}

/// When the peer resets its stream, we reset ours at once, even with data
/// queued on it: the peer has closed the channel and would drop that data.
#[test]
fn peer_close_with_our_writes_queued_frees_the_id() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));
    p.b_events.clear();
    for i in 0..100u8 {
        p.b.write(0, true, &[i; 1000]).unwrap();
    }
    p.a.close_stream(0);
    p.run(Duration::from_secs(5));
    assert_eq!(p.b.available(), DEFAULT_MAX_BUFFERED_AMOUNT);
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
    );
    for events in [&p.a_events, &p.b_events] {
        assert!(
            events
                .iter()
                .any(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
        );
    }
    // a closed the channel: nothing of b's data is given to a.
    assert!(
        !p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Data { .. }))
    );
}

/// A peer (a browser, say) may send its reset right after its last message,
/// before it is acknowledged. Messages that came before the reset are given out
/// before the channel closes.
#[test]
fn messages_before_a_peer_reset_are_given_out() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));
    p.b_events.clear();
    for i in 0..3u8 {
        p.a.write(0, true, &[i; 100]).unwrap();
    }
    // Reset at once, as a peer that does not wait for the acks.
    p.a.socket.reset_streams(&[StreamId(0)]).unwrap();
    p.a.drain_socket();
    p.a.resets.entry(0).or_default().outgoing_requested = true;
    p.a.entries[0].do_close = true;
    p.run(Duration::from_millis(500));
    let data = p.take_b_data();
    assert_eq!(data.len(), 3);
    let close = p
        .b_events
        .iter()
        .any(|e| matches!(e, SctpEvent::Close { id: 0, .. }));
    assert!(close);
}

/// a writes on stream 0 and resets it at once, as a peer that does not wait
/// for the acks. b gets every packet, then is polled to the end, and answers
/// each message it gets, as a node that echoes. The results of b's writes are
/// given back.
fn peer_resets_while_b_echoes(p: &mut Pair) -> Vec<Result<usize, SctpError>> {
    p.a.write(0, true, &[7; 100]).unwrap();
    p.a.socket.reset_streams(&[StreamId(0)]).unwrap();
    p.a.drain_socket();
    p.a.resets.entry(0).or_default().outgoing_requested = true;
    p.a.entries[0].do_close = true;
    while let Some(e) = p.a.poll() {
        match e {
            SctpEvent::Transmit { packets } => {
                for packet in packets {
                    p.b.handle_input(p.now, &packet);
                }
            }
            e => p.a_events.push(e),
        }
    }
    let mut writes = vec![];
    let mut b_out = vec![];
    while let Some(e) = p.b.poll() {
        match e {
            SctpEvent::Transmit { packets } => b_out.extend(packets),
            SctpEvent::Data { id, binary, data } => {
                writes.push(p.b.write(id, binary, &data));
                p.b_events.push(SctpEvent::Data { id, binary, data });
            }
            e => p.b_events.push(e),
        }
    }
    for packet in b_out {
        p.a.handle_input(p.now, &packet);
    }
    p.run(Duration::from_millis(500));
    // Nothing of the old channel is left, not even a message held for a
    // channel that is not open yet.
    assert!(p.a.entries.is_empty(), "a: {:?}", p.a.entries);
    assert!(p.b.entries.is_empty(), "b: {:?}", p.b.entries);
    writes
}

fn reset_complete(events: &[SctpEvent], want: u16) -> bool {
    events
        .iter()
        .any(|e| matches!(e, SctpEvent::StreamResetComplete { id } if *id == want))
}

/// fileOS fork: once the peer's reset is seen, b gives out the messages that
/// came before it but takes no write: dcsctp would send that write after the
/// reset, on the next channel with the same id.
#[test]
fn no_write_after_a_peer_reset_negotiated() {
    let mut p = Pair::new();
    let neg = ChannelConfig {
        negotiated: Some(0),
        ..Default::default()
    };
    p.a.open_stream(0, neg.clone());
    p.b.open_stream(0, neg.clone());
    p.run(Duration::from_millis(10));
    p.a_events.clear();
    p.b_events.clear();

    let writes = peer_resets_while_b_echoes(&mut p);
    assert_eq!(writes.len(), 1, "b must get the message before the reset");
    assert!(writes[0].is_err(), "b took a write after the peer reset");
    assert!(reset_complete(&p.a_events, 0));
    assert!(reset_complete(&p.b_events, 0));

    // The next channel on id 0 gets nothing of the old one.
    p.a_events.clear();
    p.b_events.clear();
    p.a.open_stream(0, neg.clone());
    p.b.open_stream(0, neg);
    p.run(Duration::from_millis(500));
    assert!(opened(&p.a_events, 0));
    assert!(
        !p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Data { .. })),
        "old data on the new channel: {:?}",
        p.a_events
    );
    p.b.write(0, true, &[9; 10]).unwrap();
    p.run(Duration::from_millis(100));
    let data: Vec<_> = p
        .a_events
        .iter()
        .filter_map(|e| match e {
            SctpEvent::Data { id: 0, data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(data, vec![vec![9; 10]]);
}

/// The same with in-band channels: the new channel opens on id 0.
#[test]
fn no_write_after_a_peer_reset_in_band() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    p.a_events.clear();
    p.b_events.clear();

    let writes = peer_resets_while_b_echoes(&mut p);
    assert_eq!(writes.len(), 1);
    assert!(writes[0].is_err(), "b took a write after the peer reset");
    assert!(reset_complete(&p.a_events, 0));
    assert!(reset_complete(&p.b_events, 0));

    p.a_events.clear();
    p.b_events.clear();
    let config = ChannelConfig {
        label: "new".into(),
        ..Default::default()
    };
    p.a.open_stream(0, config);
    p.run(Duration::from_millis(500));
    assert!(opened(&p.a_events, 0));
    assert!(
        p.b_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Open { id: 0, label } if label == "new"))
    );
    assert!(
        !p.a_events
            .iter()
            .chain(&p.b_events)
            .any(|e| matches!(e, SctpEvent::Close { .. } | SctpEvent::Data { .. })),
        "a: {:?} b: {:?}",
        p.a_events,
        p.b_events
    );
}

/// The peer opens in-band, writes and resets before b has polled, so b makes
/// the entry only after the reset is seen. b sends no DCEP ack and takes no
/// write, and a new channel on id 0 opens clean.
#[test]
fn no_write_or_ack_when_the_channel_comes_after_the_peer_reset() {
    let mut p = Pair::new();
    let neg = ChannelConfig {
        negotiated: Some(0),
        ..Default::default()
    };
    // a sends a DCEP open by hand on a stream it has open, so the open, the
    // data and the reset all reach b before b polls.
    p.a.open_stream(0, neg);
    p.pump();
    assert!(p.a.is_open(0));
    let config = ChannelConfig::default();
    let dcep: DcepOpen = (&config).into();
    send_raw_dcep(&mut p.a, 0, &dcep.marshal().unwrap());
    assert!(p.b.entries.is_empty());

    let writes = peer_resets_while_b_echoes(&mut p);
    assert!(opened(&p.b_events, 0));
    assert_eq!(writes.len(), 1);
    assert!(writes[0].is_err(), "b took a write after the peer reset");
    assert!(
        !p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Data { .. })),
        "a got old data: {:?}",
        p.a_events
    );
    // One close on each side, and no stream comes up again from a late
    // message of the old channel (a DCEP ack after the reset would do that).
    let closes = |events: &[SctpEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
            .count()
    };
    assert_eq!(closes(&p.a_events), 1, "a: {:?}", p.a_events);
    assert_eq!(closes(&p.b_events), 1, "b: {:?}", p.b_events);
    assert!(reset_complete(&p.a_events, 0));
    assert!(reset_complete(&p.b_events, 0));

    p.a_events.clear();
    p.b_events.clear();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(500));
    assert!(opened(&p.a_events, 0));
    assert!(opened(&p.b_events, 0));
    assert!(
        !p.a_events
            .iter()
            .chain(&p.b_events)
            .any(|e| matches!(e, SctpEvent::Close { .. } | SctpEvent::Data { .. })),
        "a: {:?} b: {:?}",
        p.a_events,
        p.b_events
    );
}

/// With a lifetime, a message that can not be delivered is dropped, and then
/// the waiting reset goes out.
#[test]
fn waiting_reset_goes_out_when_partial_reliability_drops_data() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        ordered: false,
        reliability: Reliability::MaxPacketLifetime { lifetime: 100 },
        ..Default::default()
    };
    p.a.open_stream(0, config);
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));
    p.drop_a_to_b = true;
    p.a.write(0, true, &[1; 1000]).unwrap();
    p.a.close_stream(0);
    p.run(Duration::from_millis(500));
    p.drop_a_to_b = false;
    p.run(Duration::from_secs(5));
    assert_eq!(p.a.buffered_amount(0), 0);
    assert!(
        p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::StreamResetComplete { id: 0 }))
    );
}

#[test]
fn reopen_waits_for_the_reset_then_gives_up() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    // The reset can not reach b.
    p.drop_a_to_b = true;
    p.a.close_stream(0);
    p.pump();
    p.a_events.clear();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_secs(5));
    assert!(!opened(&p.a_events, 0));
    p.run(Duration::from_secs(6));
    assert!(!opened(&p.a_events, 0));
    assert!(
        p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::Close { id: 0, .. }))
    );
}

#[test]
fn buffered_amount_until_acked_and_low_event() {
    let mut p = Pair::new();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    p.a.set_buffered_amount_low_threshold(0, 1000);
    p.a.write(0, true, &[1; 3000]).unwrap();
    assert_eq!(p.a.buffered_amount(0), 3000);
    assert_eq!(p.a.available(), DEFAULT_MAX_BUFFERED_AMOUNT - 3000);
    p.run(Duration::from_millis(500));
    assert_eq!(p.a.buffered_amount(0), 0);
    assert_eq!(p.a.available(), DEFAULT_MAX_BUFFERED_AMOUNT);
    assert!(
        p.a_events
            .iter()
            .any(|e| matches!(e, SctpEvent::BufferedAmountLow { id: 0 }))
    );
}

#[test]
fn too_large_messages() {
    // b takes at most 1000 bytes and a knows it.
    let mut p = Pair::with(
        |a| a.remote_max_message_size = 1000,
        |b| b.local_max_message_size = 1000,
    );
    p.a.apply_remote_max_message_size();
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert!(matches!(
        p.a.write(0, true, &[0; 1001]),
        Err(SctpError::Send(SendError::MessageTooLarge { .. }))
    ));
    p.a.write(0, true, &[0; 1000]).unwrap();
    p.run(Duration::from_millis(10));
    assert_eq!(p.take_b_data().len(), 1);

    // A peer that sends more than we said is dropped.
    p.a.remote_max_message_size = 0;
    p.a.apply_remote_max_message_size();
    p.a.write(0, true, &[0; 5000]).unwrap();
    p.run(Duration::from_millis(10));
    assert!(p.take_b_data().is_empty());
}

#[test]
fn priority_policy_is_asked() {
    #[derive(Debug)]
    struct Fixed;
    impl ChannelPriority for Fixed {
        fn priority(&self, _: &ChannelConfig, local: bool) -> u16 {
            if local { 1000 } else { 10 }
        }
    }
    let mut p = Pair::with(
        |a| a.set_priority_policy(Arc::new(Fixed)),
        |b| b.set_priority_policy(Arc::new(Fixed)),
    );
    p.a.open_stream(0, ChannelConfig::default());
    p.run(Duration::from_millis(10));
    assert_eq!(p.a.socket.get_stream_priority(StreamId(0)), 1000);
    assert_eq!(p.b.socket.get_stream_priority(StreamId(0)), 10);
}

#[test]
fn reliability_goes_into_dcep_and_send_options() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        ordered: false,
        reliability: Reliability::MaxRetransmits { retransmits: 2 },
        ..Default::default()
    };
    p.a.open_stream(0, config.clone());
    p.run(Duration::from_millis(10));
    assert_eq!(p.b.config(0), Some(&config));
    let o = entry_by_id(&p.a.entries, 0).unwrap().send_options(None);
    assert!(o.unordered);
    assert_eq!(o.max_retransmissions, Some(2));
}

#[test]
fn lost_association() {
    let mut p = Pair::new();
    p.a.socket.close();
    p.a.drain_socket();
    let mut lost = false;
    while let Some(e) = p.a.poll() {
        lost |= matches!(e, SctpEvent::AssociationLost);
    }
    assert!(lost);
    assert!(p.a.is_closed());
    assert_eq!(p.a.available(), 0);
}

#[test]
fn close_before_connected() {
    let now = Instant::now();
    let mut client = new_sctp(now);
    client.init(true, now, None).unwrap();
    client.close().unwrap();
    assert!(client.is_closed());
    while let Some(e) = client.poll() {
        assert!(!matches!(e, SctpEvent::AssociationLost), "we closed it");
    }

    let mut server = new_sctp(now);
    server.init(false, now, None).unwrap();
    server.close().unwrap();
    assert!(server.is_closed());
}

#[test]
fn close_after_connected_is_graceful() {
    let mut p = Pair::new();
    p.a.close().unwrap();
    assert!(p.a.is_closing() || p.a.is_closed());
    p.run(Duration::from_millis(50));
    assert!(p.a.is_closed());
    assert!(
        p.a_events
            .iter()
            .all(|e| !matches!(e, SctpEvent::AssociationLost))
    );
}

// fileOS fork: upstream's tests of its sctp-proto glue, on the dcsctp glue.
// Where upstream writes straight to the sctp-proto association, these send
// straight on the dcsctp socket.

/// Sends a DCEP message straight on the socket, not through `RtcSctp`.
fn send_raw_dcep(sctp: &mut RtcSctp, id: u16, payload: &[u8]) {
    let message = Message::new(
        StreamId(id),
        PpId(PPID_DCEP),
        Bytes::copy_from_slice(payload),
    );
    sctp.socket.send(message, &SendOptions::default()).unwrap();
    sctp.drain_socket();
}

/// Gives the packets `from` has made to `to`, with no poll of `from`.
fn transfer_packets(now: Instant, from: &mut RtcSctp, to: &mut RtcSctp) {
    for packet in std::mem::take(&mut from.packets) {
        to.handle_input(now, &packet);
    }
}

fn assert_close_before_idle(sctp: &mut RtcSctp, id: u16) {
    for _ in 0..100 {
        match sctp.poll() {
            Some(SctpEvent::Close {
                id: closed,
                reset_pending,
            }) => {
                assert_eq!(closed, id);
                assert!(reset_pending, "the malformed stream must start a reset");
                return;
            }
            Some(_) => {}
            None => panic!("SCTP reported idle before draining the deferred close"),
        }
    }
    panic!("SCTP did not finish draining");
}

#[test]
fn malformed_dcep_open_closes_before_idle() {
    let mut p = Pair::new();
    // Send an actual SCTP DATA chunk with an invalid DCEP OPEN body.
    send_raw_dcep(&mut p.a, 0, &[0xff]);
    let now = p.now;
    transfer_packets(now, &mut p.a, &mut p.b);
    assert_close_before_idle(&mut p.b, 0);
}

#[test]
fn unexpected_dcep_on_open_stream_closes_before_idle() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        negotiated: Some(0),
        ..Default::default()
    };
    p.a.open_stream(0, config.clone());
    p.b.open_stream(0, config);
    assert!(matches!(p.a.poll(), Some(SctpEvent::Open { id: 0, .. })));
    assert!(matches!(p.b.poll(), Some(SctpEvent::Open { id: 0, .. })));
    send_raw_dcep(&mut p.a, 0, &[2]);
    let now = p.now;
    transfer_packets(now, &mut p.a, &mut p.b);
    assert_close_before_idle(&mut p.b, 0);
}

#[test]
fn malformed_dcep_ack_closes_before_idle() {
    let mut p = Pair::new();
    let now = p.now;
    p.a.open_stream(0, ChannelConfig::default());
    while let Some(event) = p.a.poll() {
        if let SctpEvent::Transmit { packets } = event {
            for packet in packets {
                p.b.handle_input(now, &packet);
            }
        }
    }
    assert_eq!(
        entry_by_id(&p.a.entries, 0).unwrap().state,
        StreamEntryState::AwaitDcepAck
    );
    // Bypass b's DCEP handler (b is not polled) to return a malformed ACK.
    send_raw_dcep(&mut p.b, 0, &[0xff]);
    transfer_packets(now, &mut p.b, &mut p.a);
    assert_close_before_idle(&mut p.a, 0);
}

/// Upstream puts an old sctp-proto stream that is still closing under the new
/// entry. Here the old channel's reset can not finish (its packets are lost),
/// and a negotiated channel on the same id must not open while it waits.
#[test]
fn negotiated_reuse_does_not_report_open_for_old_closed_stream() {
    let mut p = Pair::new();
    let config = ChannelConfig {
        label: "old".to_string(),
        negotiated: Some(0),
        ..Default::default()
    };
    p.a.open_stream(0, config.clone());
    p.b.open_stream(0, config);
    p.run(Duration::from_millis(10));
    assert!(opened(&p.a_events, 0));
    p.drop_a_to_b = true;
    p.a.close_stream(0);
    p.pump();
    p.a_events.clear();

    p.a.open_stream(
        0,
        ChannelConfig {
            label: "replacement".to_string(),
            negotiated: Some(0),
            ..Default::default()
        },
    );
    p.run(Duration::from_secs(1));
    assert!(
        !opened(&p.a_events, 0),
        "replacement was reported open while the old stream still exists"
    );
}

#[test]
fn close_is_reported_before_reset_complete_when_events_are_batched() {
    let mut p = Pair::new();
    let now = p.now;
    let config = ChannelConfig {
        label: "batched-close".to_string(),
        negotiated: Some(0),
        ..Default::default()
    };
    p.a.open_stream(0, config.clone());
    p.b.open_stream(0, config);
    assert!(matches!(p.a.poll(), Some(SctpEvent::Open { id: 0, .. })));
    assert!(matches!(p.b.poll(), Some(SctpEvent::Open { id: 0, .. })));

    p.a.close_stream(0);
    assert!(matches!(p.a.poll(), Some(SctpEvent::Close { id: 0, .. })));

    // Move all reset packets in both directions without polling application
    // events. This batches the peer reset and the reset completion on b,
    // which is valid for a sans-I/O caller.
    for _ in 0..4 {
        transfer_packets(now, &mut p.a, &mut p.b);
        transfer_packets(now, &mut p.b, &mut p.a);
    }

    // a gave its Close above; b must give its Close first.
    for (sctp, mut closed) in [(&mut p.a, true), (&mut p.b, false)] {
        for _ in 0..10 {
            match sctp.poll() {
                Some(SctpEvent::Close { id: 0, .. }) => closed = true,
                Some(SctpEvent::StreamResetComplete { id: 0 }) => {
                    assert!(closed, "ResetComplete was reported before Close");
                    break;
                }
                Some(_) => {}
                None => panic!("the reset did not complete"),
            }
        }
    }
}

/// The DCEP-receiving side of an in-band channel must apply the DcepOpen
/// reliability parameters (here: unordered) to what it sends.
#[test]
fn dcep_receiver_applies_reliability_params() {
    let mut p = Pair::new();
    p.a.open_stream(
        0,
        ChannelConfig {
            ordered: false,
            ..Default::default()
        },
    );
    p.run(Duration::from_millis(10));
    assert!(opened(&p.b_events, 0));

    let payload = b"from dcep receiver";
    p.b.write(0, true, payload).unwrap();
    let wire: Vec<u8> = std::mem::take(&mut p.b.packets)
        .into_iter()
        .flatten()
        .collect();
    let pos = wire
        .windows(payload.len())
        .position(|w| w == payload)
        .unwrap();
    // The flags byte is the second byte of the chunk: 16 bytes before the
    // payload in DATA (type 0), 20 in I-DATA (type 64). 0x04 is the U flag.
    let flags = if wire[pos - 16] == 0 {
        wire[pos - 15]
    } else {
        assert_eq!(wire[pos - 20], 64, "a DATA or I-DATA chunk");
        wire[pos - 19]
    };
    assert!(flags & 0x04 != 0, "DCEP receiver should send unordered");
}

#[test]
fn max_payload_size_matches_mtu_minus_overhead() {
    let now = Instant::now();
    let overhead = crate::io::MAX_DTLS_OVERHEAD;
    let default_sctp = new_sctp(now);
    assert_eq!(default_sctp.sctp_mtu(), DATAGRAM_MTU_TARGET - overhead);
    let small_sctp = RtcSctp::new(900, LOCAL_MAX_MESSAGE_SIZE, DEFAULT_RECEIVE_WINDOW, now);
    assert_eq!(small_sctp.sctp_mtu(), 900 - overhead);
}

// fileOS fork: RFC 9653 zero checksum (`RtcConfig::set_sctp_zero_checksum`).

/// Joins two `RtcSctp` (a is the client, as the DTLS client is), with zero checksum
/// offered or not on each, and sends 64 KiB from a to b and back. Gives the pair, after
/// the data, with the checksums of the handshake taken out of `a_sums` and `b_sums`.
fn zero_checksum_pair(a_offers: bool, b_offers: bool) -> Pair {
    let mut p = Pair::with(
        |a| a.set_zero_checksum(a_offers),
        |b| b.set_zero_checksum(b_offers),
    );
    p.a_sums.clear();
    p.b_sums.clear();
    let config = ChannelConfig {
        negotiated: Some(1),
        ..Default::default()
    };
    p.a.open_stream(1, config.clone());
    p.b.open_stream(1, config);
    p.pump();
    let data = vec![7u8; 64 * 1024];
    p.a.write(1, true, &data).unwrap();
    p.run(Duration::from_millis(100));
    assert_eq!(p.take_b_data(), vec![(1, true, data.clone())]);
    p.b.write(1, true, &data).unwrap();
    p.run(Duration::from_millis(100));
    let back: Vec<_> = std::mem::take(&mut p.a_events)
        .into_iter()
        .filter_map(|e| match e {
            SctpEvent::Data { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(back, vec![data]);
    assert!(p.a_sums.len() > 10 && p.b_sums.len() > 10);
    p
}

fn uses_zero_checksum(sctp: &RtcSctp) -> bool {
    sctp.socket.get_metrics().unwrap().uses_zero_checksum
}

#[test]
fn zero_checksum_is_used_only_when_both_ends_offer_it() {
    for (a_offers, b_offers) in [(true, true), (true, false), (false, true), (false, false)] {
        let p = zero_checksum_pair(a_offers, b_offers);
        let both = a_offers && b_offers;
        let case = format!("a offers {a_offers}, b offers {b_offers}");
        assert_eq!(uses_zero_checksum(&p.a), both, "{case}");
        assert_eq!(uses_zero_checksum(&p.b), both, "{case}");
        if both {
            // Every packet after the handshake has no checksum, both ways.
            assert!(p.a_sums.iter().all(|s| *s == 0), "{case}: {:x?}", p.a_sums);
            assert!(p.b_sums.iter().all(|s| *s == 0), "{case}: {:x?}", p.b_sums);
        } else {
            // A CRC32C of 0 is one in 2^32: every packet has its checksum.
            assert!(p.a_sums.iter().all(|s| *s != 0), "{case}: {:x?}", p.a_sums);
            assert!(p.b_sums.iter().all(|s| *s != 0), "{case}: {:x?}", p.b_sums);
        }
    }
}

#[test]
fn a_browser_offer_never_gets_zero_checksum() {
    // Browsers (Chromium, Firefox and WebKit run dcsctp) do not offer zero checksum.
    // A node that offers it to a browser, as DTLS client (a) or as server (b), still
    // sends and gets every checksum. And if a browser did offer it one day, a node that
    // does not (fileOS turns it on only between nodes) does not use it either.
    for (node_is_client, node_offers, browser_offers) in [
        (true, true, false),
        (false, true, false),
        (true, false, true),
        (false, false, true),
    ] {
        let p = if node_is_client {
            zero_checksum_pair(node_offers, browser_offers)
        } else {
            zero_checksum_pair(browser_offers, node_offers)
        };
        let case = format!("node is client {node_is_client}, node offers {node_offers}");
        assert!(!uses_zero_checksum(&p.a), "{case}");
        assert!(!uses_zero_checksum(&p.b), "{case}");
        assert!(p.a_sums.iter().all(|s| *s != 0), "{case}: {:x?}", p.a_sums);
        assert!(p.b_sums.iter().all(|s| *s != 0), "{case}: {:x?}", p.b_sums);
    }
}

#[test]
fn rtc_config_gives_zero_checksum_to_sctp() {
    use dcsctp::api::ZeroChecksumAlternateErrorDetectionMethod as Method;
    let method = |config: crate::RtcConfig| {
        let rtc = config.build(Instant::now());
        rtc.sctp
            .socket
            .options()
            .zero_checksum_alternate_error_detection_method
    };
    assert_eq!(method(crate::RtcConfig::new()), Method(0));
    assert_eq!(
        method(crate::RtcConfig::new().set_sctp_zero_checksum(true)),
        Method(1)
    );
}
