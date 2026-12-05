// SPDX-License-Identifier: AGPL-3.0-only

//! Batched UDP for WebRTC lines: many datagrams for each system call.
//!
//! A data channel sends one datagram of about 1.2 KB for each SCTP packet.
//! With one system call for each datagram, the calls are most of the CPU
//! that a data channel costs. A [`Socket`] makes fewer calls:
//!
//! - On Linux, datagrams of the same size to the same address go out in one
//!   `sendmsg` with UDP GSO (`UDP_SEGMENT`, Linux 4.18): the kernel cuts
//!   them into datagrams. `recvmmsg` takes up to [`quinn_udp::BATCH_SIZE`]
//!   at once, and with UDP GRO the kernel joins datagrams of the same size
//!   from one source into one buffer.
//! - Elsewhere (macOS, Windows, BSD), one call for each datagram, as a plain
//!   socket does. macOS has `sendmsg_x` and `recvmsg_x`, but they are not a
//!   public API, so we do not use them.
//!
//! The system calls come from `quinn-udp`, which quinn (QUIC) uses for the
//! same work. ECN is off: no ECN bits are sent, and the bits that come in
//! are not read.
//!
//! This is the edge between the network and `fileos-rtc`: each
//! `Out::Transmit { to, bytes, .. }` goes into [`Socket::send_batch`] as a
//! [`Transmit`], and each [`Received`] from [`Socket::recv_batch`] goes into
//! `datagram(now, from, to, false, bytes)`. The libp2p code does not use it;
//! the WebRTC network (step N6 of the plan) does.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::ops::Range;

use quinn_udp::{RecvMeta, UdpSocketState};
use tokio::io::Interest;

/// The most bytes of all datagrams in one GSO send: the room in one UDP
/// datagram over IPv4 (65 535 less 20 bytes of IP and 8 of UDP header).
const MAX_GSO_BYTES: usize = 65_507;

/// The size of a [`Buf`] with no GRO. str0m takes datagrams up to 2000 bytes.
const DATAGRAM_ROOM: usize = 2048;

/// The size of a [`Buf`] with GRO: the kernel joins at most 64 KiB.
const GRO_ROOM: usize = 64 * 1024;

/// One datagram to send.
#[derive(Debug, Clone, Copy)]
pub struct Transmit<'a> {
    /// Where it goes.
    pub to: SocketAddr,
    /// The datagram.
    pub bytes: &'a [u8],
}

/// A buffer for [`Socket::recv_batch`]. Make them with [`Socket::bufs`], so
/// they have room for what the kernel joins with GRO.
pub struct Buf {
    bytes: Box<[u8]>,
}

impl fmt::Debug for Buf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buf")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// One datagram that came in. Its bytes are in the buffer `buf` of the
/// call to [`Socket::recv_batch`], at `range`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// Where it came from.
    pub from: SocketAddr,
    /// The local address it came to: the destination IP of the datagram
    /// where the system says it, with the port of the socket.
    pub to: SocketAddr,
    /// The index of the buffer.
    pub buf: usize,
    /// Where the datagram is in the buffer.
    pub range: Range<usize>,
}

impl Received {
    /// The bytes of the datagram.
    pub fn bytes<'a>(&self, bufs: &'a [Buf]) -> &'a [u8] {
        &bufs[self.buf].bytes[self.range.clone()]
    }
}

/// How many system calls and datagrams a [`Socket`] has had.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Calls that sent datagrams.
    pub send_calls: u64,
    /// Datagrams sent (one GSO call sends many).
    pub sent: u64,
    /// Datagrams not sent because of an error (UDP may lose datagrams; the
    /// protocols above send them again).
    pub send_errors: u64,
    /// Calls that took datagrams in.
    pub recv_calls: u64,
    /// Datagrams taken in.
    pub received: u64,
}

/// A UDP socket that sends and takes in datagrams in batches. See the
/// module docs.
pub struct Socket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    local: SocketAddr,
    /// The datagrams of one GSO send, one after the other.
    gso: Vec<u8>,
    counts: Counts,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket")
            .field("local", &self.local)
            .field("max_gso_segments", &self.state.max_gso_segments())
            .field("gro_segments", &self.state.gro_segments())
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

impl Socket {
    /// Binds a new socket to `addr`. Must be called in a tokio runtime.
    ///
    /// # Errors
    ///
    /// When the system can not bind or set up the socket.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::from_std(std::net::UdpSocket::bind(addr)?)
    }

    /// Makes a socket from a bound std socket. Must be called in a tokio
    /// runtime. The socket is made non-blocking.
    ///
    /// # Errors
    ///
    /// When the system can not set up the socket.
    pub fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        let state = UdpSocketState::new((&socket).into())?;
        let local = socket.local_addr()?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self {
            io,
            state,
            local,
            gso: Vec::new(),
            counts: Counts::default(),
        })
    }

    /// The local address of the socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// How many datagrams one send can carry: more than 1 with GSO.
    pub fn max_gso_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    /// How many datagrams the kernel may join into one buffer: more than 1
    /// with GRO.
    pub fn gro_segments(&self) -> usize {
        self.state.gro_segments()
    }

    /// The counts of calls and datagrams so far.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Sets the send and receive buffers of the kernel for this socket.
    /// The kernel may give less (on Linux, up to `net.core.wmem_max` and
    /// `net.core.rmem_max`).
    ///
    /// # Errors
    ///
    /// When the system refuses the sizes.
    pub fn set_buffer_sizes(&self, send: usize, recv: usize) -> io::Result<()> {
        self.state.set_send_buffer_size((&self.io).into(), send)?;
        self.state.set_recv_buffer_size((&self.io).into(), recv)
    }

    /// `n` buffers for [`Self::recv_batch`], with room for what GRO joins.
    /// More than [`quinn_udp::BATCH_SIZE`] are not used.
    pub fn bufs(&self, n: usize) -> Vec<Buf> {
        let room = if self.gro_segments() > 1 {
            GRO_ROOM
        } else {
            DATAGRAM_ROOM
        };
        (0..n)
            .map(|_| Buf {
                bytes: vec![0; room].into_boxed_slice(),
            })
            .collect()
    }

    /// Sends the datagrams, in their order. Waits while the send buffer of
    /// the kernel is full.
    ///
    /// A datagram that the system refuses (no route, too large) is dropped
    /// and counted in [`Counts::send_errors`], as a lost datagram would be.
    /// Not cancel safe: when the future is dropped, some datagrams may have
    /// gone out.
    ///
    /// # Errors
    ///
    /// When the socket can not be waited on.
    pub async fn send_batch(&mut self, transmits: &[Transmit<'_>]) -> io::Result<()> {
        let mut i = 0;
        while i < transmits.len() {
            let n = gso_run(&transmits[i..], self.state.max_gso_segments());
            let first = transmits[i];
            let (contents, segment_size) = if n == 1 {
                (first.bytes, None)
            } else {
                self.gso.clear();
                for t in &transmits[i..i + n] {
                    self.gso.extend_from_slice(t.bytes);
                }
                (self.gso.as_slice(), Some(first.bytes.len()))
            };
            let transmit = quinn_udp::Transmit {
                destination: first.to,
                ecn: None,
                contents,
                segment_size,
                src_ip: None,
            };
            match send(&self.io, &self.state, &transmit).await {
                Ok(()) => {
                    self.counts.send_calls += 1;
                    self.counts.sent += n as u64;
                }
                // The device can not do GSO after all: quinn-udp turned it
                // off. Send these datagrams again, one by one.
                Err(_) if n > 1 && self.state.max_gso_segments() == 1 => continue,
                Err(e) => {
                    tracing::debug!(to = %first.to, error = %e, "a UDP send failed");
                    self.counts.send_errors += n as u64;
                }
            }
            i += n;
        }
        Ok(())
    }

    /// Waits for datagrams and takes in what is there, at most one batch.
    /// Datagrams from one source come in the order they came to the socket.
    ///
    /// Cancel safe: no datagram is lost when the future is dropped.
    ///
    /// # Errors
    ///
    /// When the system can not read from the socket.
    pub async fn recv_batch(&mut self, bufs: &mut [Buf]) -> io::Result<Vec<Received>> {
        let n = bufs.len().min(quinn_udp::BATCH_SIZE);
        let mut meta = vec![RecvMeta::default(); n];
        let mut slices: Vec<IoSliceMut<'_>> = bufs[..n]
            .iter_mut()
            .map(|b| IoSliceMut::new(&mut b.bytes))
            .collect();
        let count = loop {
            self.io.readable().await?;
            match self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), &mut slices, &mut meta)
            }) {
                Ok(count) => break count,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        };
        self.counts.recv_calls += 1;
        let mut out = Vec::with_capacity(count);
        for (buf, m) in meta[..count].iter().enumerate() {
            let to = SocketAddr::new(m.dst_ip.unwrap_or(self.local.ip()), self.local.port());
            // With GRO, one buffer has many datagrams of `stride` bytes; the
            // last may be shorter.
            let stride = if m.stride == 0 { m.len } else { m.stride };
            let mut start = 0;
            while start < m.len {
                let end = (start + stride).min(m.len);
                out.push(Received {
                    from: m.addr,
                    to,
                    buf,
                    range: start..end,
                });
                start = end;
            }
            if m.len == 0 {
                out.push(Received {
                    from: m.addr,
                    to,
                    buf,
                    range: 0..0,
                });
            }
        }
        self.counts.received += out.len() as u64;
        Ok(out)
    }
}

/// How many of the first datagrams can go in one GSO send: the same address,
/// the same size (the last may be shorter), at most `max_segments` and
/// [`MAX_GSO_BYTES`] in all. At least 1.
fn gso_run(transmits: &[Transmit<'_>], max_segments: usize) -> usize {
    let first = transmits[0];
    let size = first.bytes.len();
    if max_segments <= 1 || size == 0 {
        return 1;
    }
    let mut n = 1;
    let mut total = size;
    for t in &transmits[1..] {
        if n == max_segments
            || t.to != first.to
            || t.bytes.is_empty()
            || t.bytes.len() > size
            || total + t.bytes.len() > MAX_GSO_BYTES
        {
            break;
        }
        n += 1;
        total += t.bytes.len();
        if t.bytes.len() < size {
            break;
        }
    }
    n
}

/// Sends one quinn-udp transmit, and waits while the socket is full.
async fn send(
    io: &tokio::net::UdpSocket,
    state: &UdpSocketState,
    transmit: &quinn_udp::Transmit<'_>,
) -> io::Result<()> {
    loop {
        io.writable().await?;
        match io.try_io(Interest::WRITABLE, || state.try_send(io.into(), transmit)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    fn loopback() -> SocketAddr {
        (Ipv4Addr::LOCALHOST, 0).into()
    }

    /// A datagram of `len` bytes that says who sent it and its number.
    fn datagram(sender: u8, seq: u32, len: usize) -> Vec<u8> {
        let mut d = vec![sender; len];
        d[1..5].copy_from_slice(&seq.to_be_bytes());
        d
    }

    /// Takes in datagrams until `want` came, or 5 s passed.
    async fn take(socket: &mut Socket, want: usize) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        let mut bufs = socket.bufs(32);
        let mut got = vec![];
        while got.len() < want {
            let batch =
                tokio::time::timeout(Duration::from_secs(5), socket.recv_batch(&mut bufs)).await;
            let Ok(batch) = batch else { break };
            for r in batch.unwrap() {
                got.push((r.from, r.to, r.bytes(&bufs).to_vec()));
            }
        }
        got
    }

    #[tokio::test]
    async fn a_batch_send_and_receive_keeps_every_datagram_and_its_order_per_source() {
        let mut a = Socket::bind(loopback()).unwrap();
        let mut b = Socket::bind(loopback()).unwrap();
        let mut r1 = Socket::bind(loopback()).unwrap();
        let mut r2 = Socket::bind(loopback()).unwrap();
        for s in [&r1, &r2] {
            s.set_buffer_sizes(1 << 22, 1 << 22).unwrap();
        }

        // a sends to r1 and r2 in turns, in runs of the same size and with
        // shorter ones between (so GSO runs end), and b sends to r1.
        let size = |seq: u32| if seq % 7 == 6 { 300 } else { 1200 };
        let mut sent: BTreeMap<(SocketAddr, SocketAddr), Vec<Vec<u8>>> = BTreeMap::new();
        for round in 0..10u32 {
            let mut a_out = vec![];
            for k in 0..10 {
                let seq = round * 10 + k;
                let to = if seq % 20 < 10 {
                    r1.local_addr()
                } else {
                    r2.local_addr()
                };
                a_out.push((to, datagram(1, seq, size(seq))));
            }
            let b_out: Vec<_> = (0..10)
                .map(|k| (r1.local_addr(), datagram(2, round * 10 + k, 1200)))
                .collect();
            for (socket, out) in [(&mut a, a_out), (&mut b, b_out)] {
                let transmits: Vec<_> = out
                    .iter()
                    .map(|(to, bytes)| Transmit { to: *to, bytes })
                    .collect();
                socket.send_batch(&transmits).await.unwrap();
                for (to, bytes) in out {
                    sent.entry((socket.local_addr(), to))
                        .or_default()
                        .push(bytes);
                }
            }
        }
        assert_eq!(a.counts().sent + b.counts().sent, 200);
        assert_eq!(a.counts().send_errors + b.counts().send_errors, 0);

        let mut got: BTreeMap<(SocketAddr, SocketAddr), Vec<Vec<u8>>> = BTreeMap::new();
        for (socket, want) in [(&mut r1, 150), (&mut r2, 50)] {
            let local = socket.local_addr();
            for (from, to, bytes) in take(socket, want).await {
                assert_eq!(to, local);
                got.entry((from, to)).or_default().push(bytes);
            }
            assert_eq!(socket.counts().received, want as u64);
        }
        assert_eq!(got, sent);
    }

    #[test]
    fn a_gso_run_has_one_address_and_one_size() {
        let to1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let to2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let big = [0u8; 1200];
        let small = [0u8; 100];
        let t = |to, bytes| Transmit { to, bytes };
        let run = |ts: &[Transmit<'_>], max| gso_run(ts, max);
        assert_eq!(run(&[t(to1, &big), t(to1, &big), t(to1, &big)], 64), 3);
        assert_eq!(run(&[t(to1, &big), t(to1, &big), t(to1, &big)], 1), 1);
        assert_eq!(run(&[t(to1, &big), t(to1, &big), t(to1, &big)], 2), 2);
        assert_eq!(run(&[t(to1, &big), t(to2, &big)], 64), 1);
        // A shorter one ends the run; a longer one does not go in.
        assert_eq!(run(&[t(to1, &big), t(to1, &small), t(to1, &big)], 64), 2);
        assert_eq!(run(&[t(to1, &small), t(to1, &big)], 64), 1);
        assert_eq!(run(&[t(to1, &[]), t(to1, &[])], 64), 1);
        // At most 64 KiB in all.
        let many = vec![t(to1, &big); 64];
        assert_eq!(run(&many, 64), MAX_GSO_BYTES / 1200);
    }

    /// The kernel version, as (major, minor).
    #[cfg(target_os = "linux")]
    fn kernel() -> (u32, u32) {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let mut parts = release.trim().split(['.', '-']);
        let major = parts.next().unwrap().parse().unwrap();
        let minor = parts.next().unwrap().parse().unwrap();
        (major, minor)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gso_is_used_when_the_kernel_has_it() {
        let mut a = Socket::bind(loopback()).unwrap();
        let mut r = Socket::bind(loopback()).unwrap();
        r.set_buffer_sizes(1 << 22, 1 << 22).unwrap();
        // UDP GSO came in Linux 4.18, UDP GRO in 5.0.
        if kernel() >= (4, 18) {
            assert!(a.max_gso_segments() > 1, "{a:?}");
        }
        if a.max_gso_segments() == 1 {
            return;
        }
        let out: Vec<_> = (0..40).map(|seq| datagram(1, seq, 1200)).collect();
        let transmits: Vec<_> = out
            .iter()
            .map(|bytes| Transmit {
                to: r.local_addr(),
                bytes,
            })
            .collect();
        a.send_batch(&transmits).await.unwrap();
        assert_eq!(a.counts().send_calls, 1);
        assert_eq!(a.counts().sent, 40);
        let got: Vec<_> = take(&mut r, 40).await.into_iter().map(|g| g.2).collect();
        assert_eq!(got, out);
        if kernel() >= (5, 0) {
            assert!(r.gro_segments() > 1, "{r:?}");
        }
        assert!(r.counts().recv_calls < 40, "{:?}", r.counts());
    }
}
