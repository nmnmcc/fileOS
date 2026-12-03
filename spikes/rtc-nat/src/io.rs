// SPDX-License-Identifier: AGPL-3.0-only

//! Real UDP sockets on this machine, with an optional NAT and a bad line in
//! front of them. Everything comes to one event queue (`Ev`), so the node loop
//! has one thread and one clock.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Instant;

use crate::nat::{Impair, Nat, NatKind};

pub enum Ev {
    Udp {
        sock: usize,
        from: SocketAddr,
        data: Vec<u8>,
    },
    Signal(String),
    SignalClosed(String),
}

enum Pending {
    Out {
        sock: usize,
        to: SocketAddr,
        bytes: Vec<u8>,
    },
    In {
        from: SocketAddr,
        to: SocketAddr,
        bytes: Vec<u8>,
    },
}

pub struct Io {
    tx: Sender<Ev>,
    bind_ip: IpAddr,
    nat: Option<Nat>,
    socks: Vec<Arc<UdpSocket>>,
    /// The address str0m sees as its own: the socket, or the inside address
    /// behind the NAT.
    pub local: SocketAddr,
    out_impair: Impair,
    in_impair: Impair,
    queue: BinaryHeap<Reverse<(Instant, u64)>>,
    pending: HashMap<u64, Pending>,
    seq: u64,
    pub send_errors: u64,
    pub no_route: u64,
}

impl Io {
    /// With `nat`, `inside` is the private address of the node; the NAT takes
    /// a new socket on `bind_ip` for each mapping. With no NAT, one socket is
    /// bound at `bind_ip:port`.
    pub fn new(
        tx: Sender<Ev>,
        bind_ip: IpAddr,
        port: u16,
        nat: Option<NatKind>,
        inside: SocketAddr,
        out_impair: Impair,
        in_impair: Impair,
    ) -> std::io::Result<Io> {
        let mut io = Io {
            tx,
            bind_ip,
            nat: nat.map(Nat::new),
            socks: Vec::new(),
            local: inside,
            out_impair,
            in_impair,
            queue: BinaryHeap::new(),
            pending: HashMap::new(),
            seq: 0,
            send_errors: 0,
            no_route: 0,
        };
        if io.nat.is_none() {
            let s = io.bind(port)?;
            io.local = s;
        }
        Ok(io)
    }

    fn bind(&mut self, port: u16) -> std::io::Result<SocketAddr> {
        let s = Arc::new(UdpSocket::bind(SocketAddr::new(self.bind_ip, port))?);
        let addr = s.local_addr()?;
        let idx = self.socks.len();
        self.socks.push(s.clone());
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                if tx
                    .send(Ev::Udp {
                        sock: idx,
                        from,
                        data: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(addr)
    }

    pub fn nat_refused(&self) -> u64 {
        self.nat.as_ref().map_or(0, |n| n.refused)
    }

    pub fn impair_counts(&self) -> (u64, u64, u64, u64) {
        (
            self.out_impair.passed,
            self.out_impair.dropped,
            self.in_impair.passed,
            self.in_impair.dropped,
        )
    }

    /// Send `bytes` that str0m (or our STUN client) wants to send from
    /// `self.local` to `to`.
    pub fn send(&mut self, now: Instant, to: SocketAddr, bytes: Vec<u8>) {
        // The test "internet" has one address: `bind_ip`. Anything else (the
        // inside address of another NAT, a browser's other interfaces) has no
        // route, so nothing leaves this machine.
        if to.ip() != self.bind_ip {
            self.no_route += 1;
            return;
        }
        let sock = match &mut self.nat {
            None => 0,
            Some(nat) => {
                let (id, new) = nat.outbound(self.local, to);
                if new {
                    match self.bind(0) {
                        Ok(public) => self.nat.as_mut().expect("nat").set_public(id, public),
                        Err(_) => {
                            self.send_errors += 1;
                            return;
                        }
                    }
                }
                id
            }
        };
        match self.out_impair.decide(now) {
            None => {}
            Some(t) if t <= now => self.send_now(sock, to, &bytes),
            Some(t) => self.push(t, Pending::Out { sock, to, bytes }),
        }
    }

    fn send_now(&mut self, sock: usize, to: SocketAddr, bytes: &[u8]) {
        if self.socks[sock].send_to(bytes, to).is_err() {
            self.send_errors += 1;
        }
    }

    fn push(&mut self, t: Instant, p: Pending) {
        self.seq += 1;
        self.pending.insert(self.seq, p);
        self.queue.push(Reverse((t, self.seq)));
    }

    /// A datagram came to socket `sock`. Returns `(from, to, data)` for the
    /// node, if the NAT lets it in and it is not lost or held back.
    pub fn on_udp(
        &mut self,
        now: Instant,
        sock: usize,
        from: SocketAddr,
        data: Vec<u8>,
    ) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        let to = match &mut self.nat {
            None => self.local,
            Some(nat) => nat.inbound(sock, from)?,
        };
        match self.in_impair.decide(now)? {
            t if t <= now => Some((from, to, data)),
            t => {
                self.push(
                    t,
                    Pending::In {
                        from,
                        to,
                        bytes: data,
                    },
                );
                None
            }
        }
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.queue.peek().map(|Reverse((t, _))| *t)
    }

    /// Sends what is due now, and returns what is due to come in.
    pub fn due(&mut self, now: Instant) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        let mut got = Vec::new();
        while let Some(Reverse((t, seq))) = self.queue.peek().copied() {
            if t > now {
                break;
            }
            self.queue.pop();
            match self.pending.remove(&seq).expect("queued") {
                Pending::Out { sock, to, bytes } => self.send_now(sock, to, &bytes),
                Pending::In { from, to, bytes } => got.push((from, to, bytes)),
            }
        }
        got
    }
}
