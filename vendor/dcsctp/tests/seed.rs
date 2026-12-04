// SPDX-License-Identifier: Apache-2.0
//
// fileOS fork: with a seed for the thread, a socket makes the same packets in every run.

use bytes::Bytes;
use dcsctp::api::DcSctpSocket;
use dcsctp::api::Message;
use dcsctp::api::Options;
use dcsctp::api::PpId;
use dcsctp::api::SendOptions;
use dcsctp::api::SocketEvent;
use dcsctp::api::StreamId;

fn first_packet(socket: &mut dyn DcSctpSocket) -> Bytes {
    std::iter::from_fn(|| socket.poll_event())
        .find_map(|event| match event {
            SocketEvent::SendPacket(packet) => Some(packet),
            _ => None,
        })
        .expect("a packet")
}

/// The INIT that a new socket sends. It has the verification tag and the initial TSN.
fn init(seed: Option<u64>) -> Bytes {
    if let Some(seed) = seed {
        dcsctp::seed_thread_rng(seed);
    }
    let mut socket = dcsctp::new_socket("A", &Options::default());
    socket.connect();
    first_packet(socket.as_mut())
}

/// The INIT-ACK that a socket sends back for an INIT. It has a tag, a TSN and a tie-tag.
fn init_ack(seed: u64) -> Bytes {
    dcsctp::seed_thread_rng(seed);
    let mut a = dcsctp::new_socket("A", &Options::default());
    let mut z = dcsctp::new_socket("Z", &Options::default());
    a.connect();
    z.handle_input(first_packet(a.as_mut()));
    first_packet(z.as_mut())
}

#[test]
fn the_same_seed_gives_the_same_packets() {
    assert_eq!(init(Some(7)), init(Some(7)));
    assert_eq!(init_ack(7), init_ack(7));
    assert_ne!(init(Some(7)), init(Some(8)));
    assert_ne!(init_ack(7), init_ack(8));
}

#[test]
fn with_no_seed_the_packets_change() {
    // The thread starts with a random seed, and every socket takes new numbers from it.
    assert_ne!(init(None), init(None));
}

/// Moves packets between two sockets with no delay until both are quiet. Returns the packets
/// that `a` sent.
fn exchange(a: &mut dyn DcSctpSocket, b: &mut dyn DcSctpSocket) -> Vec<Bytes> {
    let mut sent_by_a = vec![];
    loop {
        let from_a: Vec<Bytes> = std::iter::from_fn(|| a.poll_event())
            .filter_map(|event| match event {
                SocketEvent::SendPacket(packet) => Some(packet),
                _ => None,
            })
            .collect();
        let from_b: Vec<Bytes> = std::iter::from_fn(|| b.poll_event())
            .filter_map(|event| match event {
                SocketEvent::SendPacket(packet) => Some(packet),
                _ => None,
            })
            .collect();
        if from_a.is_empty() && from_b.is_empty() {
            return sent_by_a;
        }
        for packet in from_a {
            sent_by_a.push(packet.clone());
            b.handle_input(packet);
        }
        for packet in from_b {
            a.handle_input(packet);
        }
    }
}

/// The packets that a socket sends to reset 16 streams that it used.
fn stream_reset(seed: u64) -> Vec<Bytes> {
    dcsctp::seed_thread_rng(seed);
    let mut a = dcsctp::new_socket("A", &Options::default());
    let mut b = dcsctp::new_socket("B", &Options::default());
    a.connect();
    exchange(a.as_mut(), b.as_mut());
    let streams: Vec<StreamId> = (1..=16).map(StreamId).collect();
    for stream in &streams {
        let message = Message::new(*stream, PpId(51), Bytes::from_static(b"hello"));
        a.send(message, &SendOptions::default()).unwrap();
    }
    exchange(a.as_mut(), b.as_mut());
    while b.get_next_message().is_some() {}
    a.reset_streams(&streams).unwrap();
    exchange(a.as_mut(), b.as_mut())
}

#[test]
fn the_same_seed_gives_the_same_stream_reset() {
    // The request lists the streams in the order of the map of streams in the send queue. With a
    // HashMap, that order changed from run to run.
    let first = stream_reset(3);
    assert!(!first.is_empty());
    for _ in 0..5 {
        assert_eq!(stream_reset(3), first);
    }
}
