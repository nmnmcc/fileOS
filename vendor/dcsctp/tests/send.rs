// SPDX-License-Identifier: Apache-2.0
//
// fileOS fork: a socket can move to another thread, and be shared by reference.

use dcsctp::api::DcSctpSocket;
use dcsctp::api::Options;
use dcsctp::api::SocketEvent;

fn is_send<T: Send + ?Sized>() {}
fn is_sync<T: Sync + ?Sized>() {}

fn count_packets(socket: &mut dyn DcSctpSocket) -> usize {
    std::iter::from_fn(|| socket.poll_event())
        .filter(|event| matches!(event, SocketEvent::SendPacket(_)))
        .count()
}

#[test]
fn socket_is_send() {
    is_send::<dyn DcSctpSocket>();
    is_send::<Box<dyn DcSctpSocket>>();
    is_sync::<dyn DcSctpSocket>();
    is_sync::<Box<dyn DcSctpSocket>>();

    // Make a socket on one thread and use it on another.
    let mut socket = dcsctp::new_socket("A", &Options::default());
    socket.connect();
    let handle = std::thread::spawn(move || {
        let packets = count_packets(socket.as_mut());
        (socket, packets)
    });
    let (mut socket, packets) = handle.join().unwrap();
    assert_eq!(packets, 1, "connect() sends one INIT");
    assert_eq!(count_packets(socket.as_mut()), 0);
}
