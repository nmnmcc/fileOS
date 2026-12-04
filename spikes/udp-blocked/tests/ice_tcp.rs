// SPDX-License-Identifier: AGPL-3.0-only

//! ICE-TCP between two str0m peers over real TCP sockets on loopback.
//! A has only an active TCP candidate (port 9, RFC 6544), B only a passive
//! one. str0m does not open or accept connections and does not frame
//! packets: this test is the "shell" that does (what fileos-net would do).

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use s5::framing::{Deframer, frame};
use s5::peer::{Out, Peer};
use str0m::Candidate;
use str0m::net::{Protocol, TcpType};

struct Conn {
    s: TcpStream,
    d: Deframer,
}

/// The sockets of one side. `local` is the address str0m knows as its
/// candidate; packets are given to str0m with that as the destination.
struct Shell {
    local: SocketAddr,
    listener: Option<TcpListener>,
    conns: HashMap<SocketAddr, Conn>,
    active: bool,
    sent: usize,
    dropped: usize,
}

impl Shell {
    fn transmit(&mut self, to: SocketAddr, bytes: &[u8]) {
        if !self.conns.contains_key(&to) && self.active {
            // Active side: open a connection on the first packet to `to`.
            if let Ok(s) = TcpStream::connect_timeout(&to, Duration::from_millis(500)) {
                s.set_nonblocking(true).unwrap();
                s.set_nodelay(true).unwrap();
                self.conns.insert(
                    to,
                    Conn {
                        s,
                        d: Deframer::default(),
                    },
                );
            }
        }
        match self.conns.get_mut(&to) {
            Some(c) => {
                let f = frame(bytes).unwrap();
                // Small writes on loopback; a full send buffer is a test bug.
                c.s.set_nonblocking(false).unwrap();
                c.s.write_all(&f).unwrap();
                c.s.set_nonblocking(true).unwrap();
                self.sent += 1;
            }
            None => self.dropped += 1,
        }
    }

    /// Accepts new connections and reads whole packets: (from, packet).
    fn read(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        if let Some(l) = &self.listener {
            while let Ok((s, peer)) = l.accept() {
                s.set_nonblocking(true).unwrap();
                s.set_nodelay(true).unwrap();
                self.conns.insert(
                    peer,
                    Conn {
                        s,
                        d: Deframer::default(),
                    },
                );
            }
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        for (peer, c) in self.conns.iter_mut() {
            loop {
                match c.s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => c.d.push(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("read: {e}"),
                }
            }
            while let Some(p) = c.d.next_packet() {
                out.push((*peer, p));
            }
        }
        out
    }
}

#[test]
fn ice_tcp_passive_candidate_pairs_with_an_active_one() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let b_addr = listener.local_addr().unwrap();
    let a_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();

    let now = Instant::now();
    let mut a = Peer::new(
        s5::provider::provider(),
        s5::cert::dtls_cert_from_node_seed(&[1; 32]),
        now,
    );
    let mut b = Peer::new(
        s5::provider::provider(),
        s5::cert::dtls_cert_from_node_seed(&[2; 32]),
        now,
    );
    a.add_local(
        Candidate::builder()
            .tcp()
            .host(a_addr)
            .tcptype(TcpType::Active)
            .build()
            .unwrap(),
    )
    .expect("active candidate accepted");
    b.add_local(
        Candidate::builder()
            .tcp()
            .host(b_addr)
            .tcptype(TcpType::Passive)
            .build()
            .unwrap(),
    )
    .expect("passive candidate accepted");
    let (offer, cid) = a.offer();
    assert!(offer.contains("tcptype active"), "{offer}");
    let answer = b.answer(&offer).unwrap();
    assert!(answer.contains("tcptype passive"), "{answer}");
    a.accept_answer(&answer).unwrap();

    let mut sa = Shell {
        local: a_addr,
        listener: None,
        conns: HashMap::new(),
        active: true,
        sent: 0,
        dropped: 0,
    };
    let mut sb = Shell {
        local: b_addr,
        listener: Some(listener),
        conns: HashMap::new(),
        active: false,
        sent: 0,
        dropped: 0,
    };

    let total = 1024 * 1024;
    let chunk = vec![9u8; 16 * 1024];
    let (mut open_a, mut open_b, mut sent, mut got) = (false, false, 0usize, 0usize);
    let (mut connected_at, mut open_at) = (None, None);
    let t0 = Instant::now();
    while got < total {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "no line after 20 s: open_a={open_a} open_b={open_b} got={got}"
        );
        let now = Instant::now();
        for (side, peer, shell) in [(0, &mut a, &mut sa), (1, &mut b, &mut sb)] {
            for (from, p) in shell.read() {
                let to = shell.local;
                peer.receive(now, Protocol::Tcp, from, to, &p);
            }
            if peer.next_timeout() <= now {
                peer.timeout(now);
            }
            while let Some(o) = peer.poll() {
                match o {
                    Out::Transmit {
                        proto, to, bytes, ..
                    } => {
                        assert_eq!(proto, Protocol::Tcp, "only TCP candidates exist");
                        shell.transmit(to, &bytes);
                    }
                    Out::Connected => {
                        connected_at.get_or_insert(t0.elapsed());
                    }
                    Out::Open(..) => {
                        open_at.get_or_insert(t0.elapsed());
                        if side == 0 {
                            open_a = true
                        } else {
                            open_b = true
                        }
                    }
                    Out::Data { data, .. } => got += data.len(),
                    Out::Closed => panic!("side {side} closed: {:?}", peer.error),
                    _ => {}
                }
            }
        }
        if open_a && open_b && sent < total && a.send(cid, true, &chunk) {
            sent += chunk.len();
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    println!(
        "ICE-TCP: connected after {connected_at:?}, channel open after {open_at:?}, 1 MiB after {:?}; \
         A sent {} packets on 1 connection, B sent {} and dropped {} (packets to the active port 9)",
        t0.elapsed(),
        sa.sent,
        sb.sent,
        sb.dropped
    );
    assert_eq!(sa.conns.len(), 1, "the active side opened one connection");
    assert_eq!(sb.conns.len(), 1, "the passive side took one connection");
}
