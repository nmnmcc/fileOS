// SPDX-License-Identifier: AGPL-3.0-only

//! litep2p saw str0m panic on one very large UDP datagram (litep2p 0.15.2,
//! PR #661). Here a connected str0m peer gets datagrams of many sizes and
//! kinds, up to the largest UDP payload (65507 bytes, as after IP
//! reassembly), and the line must still carry data after them.

use std::time::Duration;

use s5::pair::Pair;
use s5::provider::provider;
use str0m::net::Protocol;

fn kinds(n: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut stun = vec![0u8; n];
    if n >= 20 {
        stun[..8].copy_from_slice(&[
            0x00,
            0x01,
            ((n - 20) >> 8) as u8,
            (n - 20) as u8,
            0x21,
            0x12,
            0xa4,
            0x42,
        ]);
    }
    let mut dtls = vec![0x41u8; n];
    if n >= 13 {
        dtls[..13].copy_from_slice(&[
            23,
            0xfe,
            0xfd,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            9,
            ((n - 13) >> 8) as u8,
            (n - 13) as u8,
        ]);
    }
    let mut dtls_hs = dtls.clone();
    dtls_hs[0] = 22;
    let mut rtp = vec![0u8; n];
    rtp[0] = 0x80;
    if n > 1 {
        rtp[1] = 96;
    }
    let junk: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
    vec![
        ("stun", stun),
        ("dtls-appdata", dtls),
        ("dtls-handshake", dtls_hs),
        ("rtp", rtp),
        ("junk", junk),
    ]
}

#[test]
fn a_connected_line_survives_datagrams_of_every_size_and_kind() {
    let mut p = Pair::connect(provider(), provider()).expect("connect");
    let mut fed = 0;
    for n in [
        1usize, 13, 20, 1200, 1500, 2000, 2001, 2100, 4096, 9000, 16384, 65000, 65507,
    ] {
        for (_kind, d) in kinds(n) {
            for proto in [Protocol::Udp, Protocol::Tcp] {
                p.raw_to_b(proto, &d);
                p.exchange();
                fed += 1;
            }
        }
    }
    assert!(
        !p.closed,
        "junk closed the line: {:?} {:?}",
        p.a.error, p.b.error
    );
    let before = p.b_got;
    let cid = p.cid_a;
    assert!(p.a.send(cid, true, b"still there"));
    for _ in 0..100 {
        p.exchange();
        if p.b_got > before {
            break;
        }
        p.tick(Duration::from_millis(50));
    }
    assert_eq!(
        p.b_got - before,
        11,
        "after {fed} junk datagrams the line no longer carries data"
    );
}
