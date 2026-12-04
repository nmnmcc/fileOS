// SPDX-License-Identifier: AGPL-3.0-only

//! A small TURN server on real sockets, for trying `fileos-turn` with a
//! browser by hand. It is std only and is not library code: one thread,
//! sockets that do not block, and a short sleep when there is nothing to
//! do.
//!
//! ```sh
//! cargo run -p fileos-turn --example turn -- --listen 0.0.0.0:3478 \
//!     --relay-ip 192.168.1.20 --home
//! ```
//!
//! It listens on UDP and TCP at the same port, prints credentials for one
//! hour, and opens UDP relay sockets on `--relay-ip`. `--home` lets the
//! relay send to private addresses (only for a test on one machine or one
//! home network; the default policy refuses them). `--bytes-per-second`
//! sets the rate of the family (4 MiB/s by default).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fileos_turn::creds;
use fileos_turn::policy::{self, RelayPolicy};
use fileos_turn::tcp::Framer;
use fileos_turn::{SocketId, Transport, TurnOut, TurnServer};

struct Conn {
    stream: TcpStream,
    local: SocketAddr,
    framer: Framer,
    out: Vec<u8>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random(buf: &mut [u8]) {
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .is_ok();
    if !ok {
        let mut z = now_ms() ^ 0x9E37_79B9_7F4A_7C15;
        for b in buf {
            z = z.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *b = (z >> 33) as u8;
        }
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn main() {
    let mut listen: SocketAddr = "0.0.0.0:3478".parse().unwrap();
    let mut relay_ip: Option<IpAddr> = None;
    let mut secret = [0x5a; 32];
    let mut realm = "fileos.test".to_owned();
    let mut home = false;
    let mut rate = RelayPolicy::default().bytes_per_second;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || args.next().expect("a value after the flag");
        match a.as_str() {
            "--listen" => listen = value().parse().expect("--listen ip:port"),
            "--relay-ip" => relay_ip = Some(value().parse().expect("--relay-ip ip")),
            "--secret" => secret = hex32(&value()).expect("--secret: 64 hex digits"),
            "--realm" => realm = value(),
            "--home" => home = true,
            "--bytes-per-second" => rate = value().parse().expect("--bytes-per-second n"),
            _ => {
                eprintln!(
                    "flags: --listen ip:port, --relay-ip ip, --secret hex, --realm name, --home, \
                     --bytes-per-second n"
                );
                std::process::exit(2);
            }
        }
    }
    let relay_ip = relay_ip.unwrap_or(listen.ip());
    assert!(
        !relay_ip.is_unspecified(),
        "give --relay-ip: the address peers can reach"
    );
    let policy = RelayPolicy {
        refuse: if home {
            policy::only_unroutable
        } else {
            policy::special_use
        },
        bytes_per_second: rate,
        ..RelayPolicy::default()
    };
    let mut server = TurnServer::new(secret, realm.clone(), policy);

    let udp = UdpSocket::bind(listen).expect("bind UDP");
    udp.set_nonblocking(true).unwrap();
    let tcp = TcpListener::bind(listen).expect("bind TCP");
    tcp.set_nonblocking(true).unwrap();
    let udp_local = udp.local_addr().unwrap();

    let c = creds::mint(&secret, 0x0a0b_0c0d, 0x0102_0304, now_ms() / 1000 + 3600);
    println!(
        "{{\"listen\":\"{udp_local}\",\"realm\":\"{realm}\",\"username\":\"{}\",\"credential\":\"{}\"}}",
        c.username, c.password
    );

    let mut conns: BTreeMap<SocketAddr, Conn> = BTreeMap::new();
    let mut relays: BTreeMap<SocketId, (UdpSocket, SocketAddr)> = BTreeMap::new();
    let mut by_addr: BTreeMap<SocketAddr, SocketId> = BTreeMap::new();
    let mut buf = vec![0u8; 65_536];
    let mut rng = |b: &mut [u8]| random(b);
    let mut last_report = Instant::now();
    let (mut up, mut down) = (0u64, 0u64);

    loop {
        let now = now_ms();
        let mut busy = false;

        // Clients on UDP.
        loop {
            match udp.recv_from(&mut buf) {
                Ok((n, from)) => {
                    busy = true;
                    server.datagram(now, from, udp_local, Transport::Udp, &buf[..n], &mut rng);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("udp: {e}");
                    break;
                }
            }
        }

        // New clients on TCP.
        loop {
            match tcp.accept() {
                Ok((stream, peer)) => {
                    busy = true;
                    stream.set_nonblocking(true).unwrap();
                    let _ = stream.set_nodelay(true);
                    let local = stream.local_addr().unwrap();
                    eprintln!("tcp: {peer} connected");
                    conns.insert(
                        peer,
                        Conn {
                            stream,
                            local,
                            framer: Framer::default(),
                            out: Vec::new(),
                        },
                    );
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("tcp accept: {e}");
                    break;
                }
            }
        }

        // Bytes from TCP clients.
        let mut gone = Vec::new();
        for (peer, conn) in &mut conns {
            let room = conn.framer.room().min(buf.len());
            match conn.stream.read(&mut buf[..room]) {
                Ok(0) => gone.push(*peer),
                Ok(n) => {
                    busy = true;
                    if conn.framer.push(&buf[..n]).is_err() {
                        gone.push(*peer);
                        continue;
                    }
                    while let Some(frame) = conn.framer.next_message() {
                        match frame {
                            Ok(f) => server.datagram(
                                now,
                                *peer,
                                conn.local,
                                Transport::Tcp,
                                &f,
                                &mut rng,
                            ),
                            Err(e) => {
                                eprintln!("tcp {peer}: {e}");
                                gone.push(*peer);
                                break;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => gone.push(*peer),
            }
        }
        for peer in gone {
            if let Some(conn) = conns.remove(&peer) {
                eprintln!("tcp: {peer} closed");
                server.closed(peer, conn.local);
            }
        }

        // Data from peers on relay sockets.
        for (id, (sock, _)) in &relays {
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                busy = true;
                down += n as u64;
                server.relayed(*id, peer, &buf[..n], now);
            }
        }

        if server.poll_timeout().is_some_and(|t| t <= now) {
            server.timeout(now);
        }

        // Do what the server says.
        while let Some(out) = server.poll() {
            match out {
                TurnOut::Transmit {
                    from,
                    to,
                    transport,
                    bytes,
                } => {
                    if let Some(id) = by_addr.get(&from) {
                        up += bytes.len() as u64;
                        if let Some((sock, _)) = relays.get(id) {
                            let _ = sock.send_to(&bytes, to);
                        }
                    } else if transport == Transport::Udp {
                        let _ = udp.send_to(&bytes, to);
                    } else if let Some(conn) = conns.get_mut(&to) {
                        conn.out.extend_from_slice(&bytes);
                    }
                }
                TurnOut::AllocateSocket { id, family } => {
                    let bound = UdpSocket::bind(SocketAddr::new(relay_ip, 0))
                        .ok()
                        .filter(|_| fileos_turn::Family::of(relay_ip) == family);
                    let addr = bound.and_then(|s| {
                        s.set_nonblocking(true).ok()?;
                        let a = SocketAddr::new(relay_ip, s.local_addr().ok()?.port());
                        relays.insert(id, (s, a));
                        by_addr.insert(a, id);
                        Some(a)
                    });
                    eprintln!("relay {id:?} ({family:?}): {addr:?}");
                    server.allocated(now, id, addr);
                }
                TurnOut::FreeSocket { id } => {
                    if let Some((_, a)) = relays.remove(&id) {
                        by_addr.remove(&a);
                        eprintln!("relay {id:?} freed");
                    }
                }
            }
        }

        // Write what is waiting on TCP.
        for conn in conns.values_mut() {
            while !conn.out.is_empty() {
                match conn.stream.write(&conn.out) {
                    Ok(n) if n > 0 => {
                        conn.out.drain(..n);
                    }
                    _ => break,
                }
            }
        }

        if last_report.elapsed() >= Duration::from_secs(5) {
            last_report = Instant::now();
            eprintln!(
                "allocations {}, tcp clients {}, relayed to peers {up} bytes, from peers {down} bytes",
                server.allocation_count(),
                conns.len()
            );
        }
        if !busy {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
