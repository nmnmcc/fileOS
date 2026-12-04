// SPDX-License-Identifier: AGPL-3.0-only

//! The TURN server (a part of RFC 8656), sans-IO.
//!
//! The caller owns the sockets and the clock. It gives the server what
//! comes in, and does what [`TurnServer::poll`] says:
//!
//! - [`TurnServer::datagram`]: a message from a client, on UDP, or one
//!   whole message from a TCP stream (cut by [`crate::tcp::Framer`]).
//! - [`TurnServer::allocated`]: the answer to [`TurnOut::AllocateSocket`],
//!   the address of the new relay socket (or none, when it failed).
//! - [`TurnServer::relayed`]: a datagram from a peer on a relay socket.
//! - [`TurnServer::closed`]: a client's TCP connection has closed.
//! - [`TurnServer::timeout`]: time has passed. [`TurnServer::poll_timeout`]
//!   says when to call it next.
//!
//! Time is Unix time in milliseconds (REST credentials have a Unix
//! expiry). Randomness comes from the caller.
//!
//! What the server does:
//!
//! - Allocations by 5-tuple. Clients come on UDP or TCP; relays are UDP
//!   only. The lifetime is 600 s by default and at most 3600 s. Refresh
//!   with LIFETIME 0 frees the allocation. A TCP allocation is freed when
//!   its connection closes. ADDITIONAL-ADDRESS-FAMILY gives two relays,
//!   IPv4 and IPv6.
//! - Long-term credentials, with REST usernames ([`crate::creds`]) and
//!   stateless nonces (401, then 438 when a nonce is old).
//! - Permissions (300 s) and channels (600 s, numbers 0x4000 to 0x4FFF),
//!   with the `ChannelBind` rules: one channel to one peer, and after a
//!   channel ends, its number and peer stay kept for 300 s.
//! - Send indications and `ChannelData` to peers; data from a peer goes to
//!   the client as `ChannelData` when a channel is bound, or else as a Data
//!   indication. Data from a peer with no permission is dropped.
//! - The [`RelayPolicy`]: no peers it refuses (403, and it is checked
//!   again for every packet, with the port), and quotas for each family
//!   (486, and relayed bytes over the rate are dropped).
//! - The node's own addresses: the server learns them from the `to`
//!   address of every message and from every relay address it gives out.
//!   It never sends to them (except to the policy's `own_ports`), and it
//!   drops all that comes from its own relay addresses to the listener. So
//!   a client cannot reach other services on the node, and cannot use TURN
//!   inside TURN. The one exception is a relay address of its own that is
//!   open now, the exact address and port: what goes there reaches only
//!   that allocation, which checks its own permissions. So two clients of
//!   one server, both on relays, reach each other.
//! - Answers before the credentials are good (401, 438, 400) count against
//!   the source's binding limit on UDP, where a source address can be
//!   false. On TCP they do not: there the source is true, and a client
//!   on TCP does not send a request again (RFC 8489 section 6.2.2), so a
//!   dropped answer would stop it for about 40 s.
//! - EVEN-PORT, RESERVATION-TOKEN and DONT-FRAGMENT are refused with 420:
//!   the caller's sockets cannot promise them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use crate::binding::{self, BindingServer};
use crate::codec::{
    self, Attr, ChannelData, Class, FIRST_CHANNEL, Family, LAST_CHANNEL, Message, UDP, Writer,
    kind, method,
};
use crate::creds::{self, NonceCheck, Nonces};
use crate::demux::{Kind, demux};
use crate::policy::{RelayPolicy, canonical};
use crate::quota::Quotas;

/// The lifetime of an allocation when the client asks for less, in seconds.
pub const DEFAULT_LIFETIME: u32 = 600;
/// The longest lifetime of an allocation, in seconds.
pub const MAX_LIFETIME: u32 = 3600;
/// How long a permission lasts.
pub const PERMISSION_MS: u64 = 300_000;
/// How long a channel binding lasts.
pub const CHANNEL_MS: u64 = 600_000;
/// How long a channel number and its peer stay kept after the binding
/// ends.
pub const CHANNEL_COOL_MS: u64 = 300_000;
/// How long the server waits for [`TurnServer::allocated`].
pub const PENDING_MS: u64 = 5_000;
/// The most peer addresses with a permission on one allocation.
pub const MAX_PERMISSIONS: usize = 64;
/// The most channels on one allocation.
pub const MAX_CHANNELS: usize = 64;
/// The most own addresses the server learns. A node has a few; past this,
/// it learns no more (put the others in the policy's `own`).
pub const MAX_OWN: usize = 64;
// The most data one Data indication carries: the largest STUN message,
// less the header, XOR-PEER-ADDRESS (IPv6), the DATA header and
// FINGERPRINT.
const MAX_DATA: usize = codec::MAX_MESSAGE - codec::HEADER - 24 - 4 - 8;

/// The transport between a client and the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// UDP.
    Udp,
    /// TCP (or TLS, which the caller ends).
    Tcp,
}

/// The id of a relay socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketId(pub u64);

/// The 5-tuple of an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FiveTuple {
    /// The client's address.
    pub client: SocketAddr,
    /// The server's address the client sends to.
    pub server: SocketAddr,
    /// UDP or TCP.
    pub transport: Transport,
}

/// What the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TurnOut {
    /// Send bytes. To a client: `from` is the server's address and the
    /// transport is the client's (on TCP the bytes are already framed). To
    /// a peer: `from` is the relayed address of a relay socket, and the
    /// transport is UDP.
    Transmit {
        /// The local address to send from.
        from: SocketAddr,
        /// Where to send.
        to: SocketAddr,
        /// UDP, or the client's TCP connection.
        transport: Transport,
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// Open a UDP relay socket of this family, then call
    /// [`TurnServer::allocated`] with its public address.
    AllocateSocket {
        /// The id to give back.
        id: SocketId,
        /// IPv4 or IPv6.
        family: Family,
    },
    /// Close a relay socket.
    FreeSocket {
        /// The socket.
        id: SocketId,
    },
}

#[derive(Debug)]
struct Relay {
    id: SocketId,
    family: Family,
    addr: Option<SocketAddr>,
}

#[derive(Debug)]
struct Allocation {
    relays: Vec<Relay>,
    username: String,
    key: [u8; 16],
    family: u32,
    expires_ms: u64,
    permissions: BTreeMap<IpAddr, u64>,
    channels: BTreeMap<u16, (SocketAddr, u64)>,
    cooling: BTreeMap<u16, (SocketAddr, u64)>,
    allocate_tx: [u8; 12],
    lifetime: u32,
    // The success answer, kept for a retransmitted Allocate. None while
    // the relay sockets are not open yet.
    answer: Option<Vec<u8>>,
}

impl Allocation {
    fn ready(&self) -> bool {
        self.answer.is_some()
    }

    fn relay_for(&self, peer: IpAddr) -> Option<SocketAddr> {
        let family = Family::of(peer);
        self.relays
            .iter()
            .find(|r| r.family == family)
            .and_then(|r| r.addr)
    }

    fn permitted(&self, peer: IpAddr, now_ms: u64) -> bool {
        self.permissions
            .get(&canonical(peer))
            .is_some_and(|&until| until > now_ms)
    }

    fn channel_of(&self, peer: SocketAddr, now_ms: u64) -> Option<u16> {
        self.channels
            .iter()
            .find(|(_, (p, until))| *p == peer && *until > now_ms)
            .map(|(n, _)| *n)
    }
}

struct Auth {
    username: String,
    family: u32,
    key: [u8; 16],
}

/// The TURN server.
#[derive(Debug)]
pub struct TurnServer {
    secret: [u8; 32],
    realm: String,
    policy: RelayPolicy,
    nonces: Nonces,
    binding: BindingServer,
    allocations: BTreeMap<FiveTuple, Allocation>,
    sockets: BTreeMap<SocketId, FiveTuple>,
    quotas: Quotas,
    next_socket: u64,
    out: VecDeque<TurnOut>,
    tx_seed: Option<u64>,
    tx_count: u64,
    // The node's own addresses that the server has seen (see `own_key`).
    own: BTreeSet<IpAddr>,
    // The relay addresses that are open now, in canonical form.
    relay_addrs: BTreeSet<SocketAddr>,
}

fn canonical_addr(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical(a.ip()), a.port())
}

// The key of an own address: the IPv4 address, or the /64 of an IPv6
// address. The other hosts in the node's /64 are on its own network, and
// one host may have many addresses in its /64.
fn own_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        420 => "Unknown Attribute",
        437 => "Allocation Mismatch",
        438 => "Stale Nonce",
        440 => "Address Family not Supported",
        441 => "Wrong Credentials",
        442 => "Unsupported Transport Protocol",
        443 => "Peer Address Family Mismatch",
        486 => "Allocation Quota Reached",
        508 => "Insufficient Capacity",
        _ => "",
    }
}

fn error(m: &Message<'_>, code: u16, key: Option<&[u8]>, extra: &[Attr<'_>]) -> Vec<u8> {
    let mut w = Writer::new(m.method, Class::Error, m.transaction);
    w.add(&Attr::ErrorCode {
        code,
        reason: reason(code),
    });
    for a in extra {
        w.add(a);
    }
    w.finish(key, true)
}

fn lifetime(requested: Option<u32>) -> u32 {
    requested
        .unwrap_or(DEFAULT_LIFETIME)
        .clamp(DEFAULT_LIFETIME, MAX_LIFETIME)
}

impl TurnServer {
    /// A server with a REST secret (shared with the authority that mints
    /// credentials), a realm and a policy.
    pub fn new(secret: [u8; 32], realm: String, policy: RelayPolicy) -> TurnServer {
        TurnServer {
            nonces: Nonces::new(&secret),
            secret,
            realm,
            policy,
            binding: BindingServer::default(),
            allocations: BTreeMap::new(),
            sockets: BTreeMap::new(),
            quotas: Quotas::default(),
            next_socket: 1,
            out: VecDeque::new(),
            tx_seed: None,
            tx_count: 0,
            own: BTreeSet::new(),
            relay_addrs: BTreeSet::new(),
        }
    }

    fn learn_own(&mut self, ip: IpAddr) {
        if ip.is_unspecified() || self.own.len() >= MAX_OWN {
            return;
        }
        self.own.insert(own_key(ip));
    }

    /// Whether the relay may send to this peer, and take data from it.
    ///
    /// A relay address of this server that is open now (the exact address
    /// and port) is good when the policy's `refuse` lets its IP through:
    /// what is sent there goes only to that allocation, which checks its
    /// own permissions. So two clients of one server, both on relays (two
    /// devices on networks that stop UDP, or a browser and a node behind a
    /// hard NAT), reach each other, as on other TURN servers. Every other
    /// peer must pass the whole policy and must not be on one of the
    /// node's own addresses the server has seen, except on the policy's
    /// `own_ports`.
    pub fn may_send_to(&self, peer: SocketAddr) -> bool {
        let canon = canonical_addr(peer);
        if self.relay_addrs.contains(&canon) {
            return !(self.policy.refuse)(canon.ip());
        }
        if !self.policy.may_send_to(peer) {
            return false;
        }
        let peer = canon;
        if self.own.contains(&own_key(peer.ip())) {
            return self.policy.own_ports.contains(&peer.port());
        }
        true
    }

    fn may_answer(&mut self, now_ms: u64, tuple: FiveTuple) -> bool {
        tuple.transport == Transport::Tcp || self.binding.allow(now_ms, tuple.client.ip())
    }

    /// The realm.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The policy.
    pub fn policy(&self) -> &RelayPolicy {
        &self.policy
    }

    /// How many allocations there are (also those still waiting for
    /// their sockets).
    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    /// The next thing to do.
    pub fn poll(&mut self) -> Option<TurnOut> {
        self.out.pop_front()
    }

    fn transaction(&mut self) -> [u8; 12] {
        let seed = self.tx_seed.unwrap_or(0);
        self.tx_count += 1;
        let a = splitmix(seed ^ self.tx_count.wrapping_mul(2));
        let b = splitmix(seed ^ self.tx_count.wrapping_mul(2).wrapping_add(1));
        let mut t = [0u8; 12];
        t[..8].copy_from_slice(&a.to_be_bytes());
        t[8..].copy_from_slice(&b.to_be_bytes()[..4]);
        t
    }

    fn send_client(&mut self, tuple: FiveTuple, bytes: Vec<u8>) {
        self.out.push_back(TurnOut::Transmit {
            from: tuple.server,
            to: tuple.client,
            transport: tuple.transport,
            bytes,
        });
    }

    /// A message from a client. On UDP, `bytes` is one datagram; on TCP,
    /// it is one whole message from [`crate::tcp::Framer`]. `to` is the
    /// server's own address it came to.
    pub fn datagram(
        &mut self,
        now_ms: u64,
        from: SocketAddr,
        to: SocketAddr,
        transport: Transport,
        bytes: &[u8],
        rng: &mut dyn FnMut(&mut [u8]),
    ) {
        if self.tx_seed.is_none() {
            let mut s = [0u8; 8];
            rng(&mut s);
            self.tx_seed = Some(u64::from_be_bytes(s));
        }
        // TURN inside TURN: a packet that one of our own relays sent here.
        if self.relay_addrs.contains(&canonical_addr(from)) {
            return;
        }
        self.learn_own(to.ip());
        let Some(&first) = bytes.first() else {
            return;
        };
        let tuple = FiveTuple {
            client: from,
            server: to,
            transport,
        };
        match demux(first) {
            Kind::Stun => {
                if let Ok(m) = Message::parse(bytes) {
                    self.message(now_ms, tuple, &m);
                }
            }
            Kind::ChannelData => {
                if let Ok(cd) = ChannelData::parse(bytes) {
                    self.channel_data(now_ms, tuple, cd);
                }
            }
            Kind::Dtls | Kind::Other => {}
        }
    }

    fn message(&mut self, now_ms: u64, tuple: FiveTuple, m: &Message<'_>) {
        match (m.class, m.method) {
            (Class::Request, method::BINDING) => {
                let a = if tuple.transport == Transport::Tcp {
                    binding::answer_message(tuple.client, m)
                } else {
                    self.binding.answer_message(now_ms, tuple.client, m)
                };
                if let Some(a) = a {
                    self.send_client(tuple, a);
                }
            }
            (
                Class::Request,
                method::ALLOCATE
                | method::REFRESH
                | method::CREATE_PERMISSION
                | method::CHANNEL_BIND,
            ) => self.request(now_ms, tuple, m),
            (Class::Request, _) => {
                if self.may_answer(now_ms, tuple) {
                    let a = error(m, 400, None, &[]);
                    self.send_client(tuple, a);
                }
            }
            (Class::Indication, method::SEND) => self.send(now_ms, tuple, m),
            _ => {}
        }
    }

    // Long-term credentials (RFC 8489 section 9.2). On UDP, an answer that
    // is sent before the credentials are good counts against the source's
    // binding limit, so the server is a poor amplifier. On TCP it does not
    // (see the top of this file).
    fn authenticate(&mut self, now_ms: u64, tuple: FiveTuple, m: &Message<'_>) -> Option<Auth> {
        let challenge = |s: &mut TurnServer, code: u16| {
            if s.may_answer(now_ms, tuple) {
                let nonce = s.nonces.make(now_ms, tuple.client);
                let realm = s.realm.clone();
                let a = error(m, code, None, &[Attr::Nonce(&nonce), Attr::Realm(&realm)]);
                s.send_client(tuple, a);
            }
        };
        if !m.has_integrity() {
            challenge(self, 401);
            return None;
        }
        let (Some(username), Some(realm), Some(nonce)) = (m.username(), m.realm(), m.nonce())
        else {
            if self.may_answer(now_ms, tuple) {
                let a = error(m, 400, None, &[]);
                self.send_client(tuple, a);
            }
            return None;
        };
        if self.nonces.check(nonce, now_ms, tuple.client) == NonceCheck::Stale {
            challenge(self, 438);
            return None;
        }
        if realm != self.realm {
            challenge(self, 401);
            return None;
        }
        let Ok((parsed, password)) = creds::check(&self.secret, username, now_ms) else {
            challenge(self, 401);
            return None;
        };
        let key = codec::long_term_key(username, realm, &password);
        if !m.check_integrity(&key) {
            challenge(self, 401);
            return None;
        }
        Some(Auth {
            username: username.to_owned(),
            family: parsed.family,
            key,
        })
    }

    fn request(&mut self, now_ms: u64, tuple: FiveTuple, m: &Message<'_>) {
        // A retransmitted Allocate gets the same answer again.
        if m.method == method::ALLOCATE
            && let Some(a) = self.allocations.get(&tuple)
            && a.allocate_tx == m.transaction
        {
            if let Some(answer) = a.answer.clone() {
                self.send_client(tuple, answer);
            }
            return;
        }
        let Some(auth) = self.authenticate(now_ms, tuple, m) else {
            return;
        };
        let key = auth.key;
        let mut unknown = m.unknown_required();
        if m.method == method::ALLOCATE && m.get(kind::DONT_FRAGMENT).is_some() {
            unknown.push(kind::DONT_FRAGMENT);
        }
        if !unknown.is_empty() {
            let a = error(m, 420, Some(&key), &[Attr::UnknownAttributes(unknown)]);
            self.send_client(tuple, a);
            return;
        }
        let result = match m.method {
            method::ALLOCATE => self.allocate(now_ms, tuple, m, auth),
            method::REFRESH => self.refresh(now_ms, tuple, m, &auth),
            method::CREATE_PERMISSION => self.create_permission(now_ms, tuple, m, &auth),
            _ => self.channel_bind(now_ms, tuple, m, &auth),
        };
        match result {
            Ok(Some(answer)) => self.send_client(tuple, answer),
            Ok(None) => {}
            Err(code) => {
                let a = error(m, code, Some(&key), &[]);
                self.send_client(tuple, a);
            }
        }
    }

    fn allocate(
        &mut self,
        now_ms: u64,
        tuple: FiveTuple,
        m: &Message<'_>,
        auth: Auth,
    ) -> Result<Option<Vec<u8>>, u16> {
        if self.allocations.contains_key(&tuple) {
            return Err(437);
        }
        match m.get(kind::REQUESTED_TRANSPORT) {
            Some(Attr::RequestedTransport(UDP)) => {}
            Some(_) => return Err(442),
            None => return Err(400),
        }
        let requested = m.attrs.iter().find_map(|a| match a {
            Attr::RequestedAddressFamily(f) => Some(*f),
            _ => None,
        });
        let additional = m.attrs.iter().find_map(|a| match a {
            Attr::AdditionalAddressFamily(f) => Some(*f),
            _ => None,
        });
        let families = match (requested, additional) {
            (Some(_), Some(_)) | (None, Some(Family::V4)) => return Err(400),
            (None, Some(Family::V6)) => vec![Family::V4, Family::V6],
            (r, None) => vec![r.unwrap_or(Family::V4)],
        };
        if self
            .quotas
            .allocate(&self.policy, tuple.client.ip(), auth.family, now_ms)
            .is_err()
        {
            return Err(486);
        }
        let mut relays = Vec::new();
        for family in families {
            let id = SocketId(self.next_socket);
            self.next_socket += 1;
            self.sockets.insert(id, tuple);
            self.out.push_back(TurnOut::AllocateSocket { id, family });
            relays.push(Relay {
                id,
                family,
                addr: None,
            });
        }
        self.allocations.insert(
            tuple,
            Allocation {
                relays,
                username: auth.username,
                key: auth.key,
                family: auth.family,
                expires_ms: now_ms + PENDING_MS,
                permissions: BTreeMap::new(),
                channels: BTreeMap::new(),
                cooling: BTreeMap::new(),
                allocate_tx: m.transaction,
                lifetime: lifetime(m.lifetime()),
                answer: None,
            },
        );
        Ok(None)
    }

    /// The answer to [`TurnOut::AllocateSocket`]: the public address of
    /// the new relay socket, or `None` when it could not be opened.
    pub fn allocated(&mut self, now_ms: u64, id: SocketId, addr: Option<SocketAddr>) {
        let Some(&tuple) = self.sockets.get(&id) else {
            // Too late: the allocation is gone.
            if addr.is_some() {
                self.out.push_back(TurnOut::FreeSocket { id });
            }
            return;
        };
        let Some(a) = self.allocations.get_mut(&tuple) else {
            return;
        };
        let Some(relay) = a.relays.iter_mut().find(|r| r.id == id) else {
            return;
        };
        let good = addr.filter(|x| Family::of(x.ip()) == relay.family);
        if good.is_none() {
            if addr.is_some() {
                self.out.push_back(TurnOut::FreeSocket { id });
            }
            relay.addr = None;
            let answer = {
                let mut w = Writer::new(method::ALLOCATE, Class::Error, a.allocate_tx);
                w.add(&Attr::ErrorCode {
                    code: 508,
                    reason: reason(508),
                });
                w.finish(Some(&a.key), true)
            };
            // Forget this socket first, so that free() does not free it.
            self.sockets.remove(&id);
            if let Some(a) = self.allocations.get_mut(&tuple) {
                a.relays.retain(|r| r.id != id);
            }
            self.free(tuple);
            self.send_client(tuple, answer);
            return;
        }
        relay.addr = good;
        if let Some(x) = good {
            let x = canonical_addr(x);
            self.relay_addrs.insert(x);
            self.learn_own(x.ip());
        }
        let Some(a) = self.allocations.get_mut(&tuple) else {
            return;
        };
        if a.answer.is_some() || a.relays.iter().any(|r| r.addr.is_none()) {
            return;
        }
        let mut w = Writer::new(method::ALLOCATE, Class::Success, a.allocate_tx);
        for r in &a.relays {
            if let Some(x) = r.addr {
                w.add(&Attr::XorRelayedAddress(x));
            }
        }
        w.add(&Attr::XorMappedAddress(tuple.client))
            .add(&Attr::Lifetime(a.lifetime));
        let answer = w.finish(Some(&a.key), true);
        a.answer = Some(answer.clone());
        a.expires_ms = now_ms + u64::from(a.lifetime) * 1000;
        self.send_client(tuple, answer);
    }

    fn owned(&mut self, tuple: FiveTuple, auth: &Auth) -> Result<&mut Allocation, u16> {
        let a = self.allocations.get_mut(&tuple).ok_or(437u16)?;
        if !a.ready() {
            return Err(437);
        }
        if a.username != auth.username {
            return Err(441);
        }
        Ok(a)
    }

    fn success(m: &Message<'_>, key: &[u8], attrs: &[Attr<'_>]) -> Vec<u8> {
        let mut w = Writer::new(m.method, Class::Success, m.transaction);
        for a in attrs {
            w.add(a);
        }
        w.finish(Some(key), true)
    }

    fn refresh(
        &mut self,
        now_ms: u64,
        tuple: FiveTuple,
        m: &Message<'_>,
        auth: &Auth,
    ) -> Result<Option<Vec<u8>>, u16> {
        let a = self.owned(tuple, auth)?;
        if m.lifetime() == Some(0) {
            self.free(tuple);
            return Ok(Some(Self::success(m, &auth.key, &[Attr::Lifetime(0)])));
        }
        let life = lifetime(m.lifetime());
        a.expires_ms = now_ms + u64::from(life) * 1000;
        Ok(Some(Self::success(m, &auth.key, &[Attr::Lifetime(life)])))
    }

    // 403 for a peer the policy refuses, then 443 for a peer of a family
    // the allocation has no relay for. An IPv4-mapped IPv6 address is an
    // IPv4 peer written the wrong way: 443 too.
    fn check_peer(&self, a: &Allocation, peer: SocketAddr) -> Result<(), u16> {
        if !self.may_send_to(peer) {
            return Err(403);
        }
        if canonical(peer.ip()) != peer.ip() || a.relay_for(peer.ip()).is_none() {
            return Err(443);
        }
        Ok(())
    }

    fn create_permission(
        &mut self,
        now_ms: u64,
        tuple: FiveTuple,
        m: &Message<'_>,
        auth: &Auth,
    ) -> Result<Option<Vec<u8>>, u16> {
        let peers = m.peers();
        if peers.is_empty() {
            return Err(400);
        }
        self.owned(tuple, auth)?;
        let a = &self.allocations[&tuple];
        for p in &peers {
            self.check_peer(a, *p)?;
        }
        let new = peers
            .iter()
            .map(|p| canonical(p.ip()))
            .filter(|ip| !a.permissions.contains_key(ip))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if a.permissions.len() + new > MAX_PERMISSIONS {
            return Err(508);
        }
        let a = self.owned(tuple, auth)?;
        for p in peers {
            a.permissions
                .insert(canonical(p.ip()), now_ms + PERMISSION_MS);
        }
        Ok(Some(Self::success(m, &auth.key, &[])))
    }

    fn channel_bind(
        &mut self,
        now_ms: u64,
        tuple: FiveTuple,
        m: &Message<'_>,
        auth: &Auth,
    ) -> Result<Option<Vec<u8>>, u16> {
        let number = match m.get(kind::CHANNEL_NUMBER) {
            Some(Attr::ChannelNumber(n)) if (FIRST_CHANNEL..=LAST_CHANNEL).contains(n) => *n,
            _ => return Err(400),
        };
        let peers = m.peers();
        let [peer] = peers[..] else {
            return Err(400);
        };
        self.owned(tuple, auth)?;
        let a = &self.allocations[&tuple];
        self.check_peer(a, peer)?;
        let live = |&(p, until): &(SocketAddr, u64)| (p, until > now_ms);
        if let Some((p, true)) = a.channels.get(&number).map(live)
            && p != peer
        {
            return Err(400);
        }
        if let Some((p, true)) = a.cooling.get(&number).map(live)
            && p != peer
        {
            return Err(400);
        }
        let other = |map: &BTreeMap<u16, (SocketAddr, u64)>| {
            map.iter()
                .any(|(n, (p, until))| *n != number && *p == peer && *until > now_ms)
        };
        if other(&a.channels) || other(&a.cooling) {
            return Err(400);
        }
        if !a.channels.contains_key(&number) && a.channels.len() >= MAX_CHANNELS {
            return Err(508);
        }
        let ip = canonical(peer.ip());
        if !a.permissions.contains_key(&ip) && a.permissions.len() >= MAX_PERMISSIONS {
            return Err(508);
        }
        let a = self.owned(tuple, auth)?;
        a.cooling.remove(&number);
        a.channels.insert(number, (peer, now_ms + CHANNEL_MS));
        a.permissions.insert(ip, now_ms + PERMISSION_MS);
        Ok(Some(Self::success(m, &auth.key, &[])))
    }

    // To a peer, if the allocation has a permission for it, the policy
    // lets it, and the family is under its rate.
    fn send_peer(&mut self, now_ms: u64, tuple: FiveTuple, peer: SocketAddr, data: &[u8]) {
        let Some(a) = self.allocations.get(&tuple) else {
            return;
        };
        if !a.ready() || !a.permitted(peer.ip(), now_ms) || !self.may_send_to(peer) {
            return;
        }
        let Some(from) = a.relay_for(peer.ip()) else {
            return;
        };
        if !self.quotas.relay(a.family, data.len(), now_ms) {
            return;
        }
        self.out.push_back(TurnOut::Transmit {
            from,
            to: peer,
            transport: Transport::Udp,
            bytes: data.to_vec(),
        });
    }

    fn send(&mut self, now_ms: u64, tuple: FiveTuple, m: &Message<'_>) {
        if m.get(kind::DONT_FRAGMENT).is_some() || !m.unknown_required().is_empty() {
            return;
        }
        let (Some(peer), Some(data)) = (m.peers().first().copied(), m.data()) else {
            return;
        };
        self.send_peer(now_ms, tuple, peer, data);
    }

    fn channel_data(&mut self, now_ms: u64, tuple: FiveTuple, cd: ChannelData<'_>) {
        let Some(a) = self.allocations.get(&tuple) else {
            return;
        };
        let Some(&(peer, until)) = a.channels.get(&cd.number) else {
            return;
        };
        if until <= now_ms {
            return;
        }
        self.send_peer(now_ms, tuple, peer, cd.data);
    }

    /// A datagram from a peer on a relay socket.
    pub fn relayed(&mut self, socket: SocketId, peer: SocketAddr, bytes: &[u8], now_ms: u64) {
        let Some(&tuple) = self.sockets.get(&socket) else {
            return;
        };
        let Some(a) = self.allocations.get(&tuple) else {
            return;
        };
        if !a.ready()
            || !a.permitted(peer.ip(), now_ms)
            || !self.may_send_to(peer)
            || bytes.len() > MAX_DATA
        {
            return;
        }
        let channel = a.channel_of(peer, now_ms);
        if !self.quotas.relay(a.family, bytes.len(), now_ms) {
            return;
        }
        let out = if let Some(number) = channel {
            ChannelData {
                number,
                data: bytes,
            }
            .to_bytes(tuple.transport == Transport::Tcp)
        } else {
            let t = self.transaction();
            let mut w = Writer::new(method::DATA, Class::Indication, t);
            w.add(&Attr::XorPeerAddress(peer)).add(&Attr::Data(bytes));
            w.finish(None, true)
        };
        self.send_client(tuple, out);
    }

    /// A client's TCP connection has closed: its allocation goes.
    pub fn closed(&mut self, client: SocketAddr, server: SocketAddr) {
        self.free(FiveTuple {
            client,
            server,
            transport: Transport::Tcp,
        });
    }

    fn free(&mut self, tuple: FiveTuple) {
        let Some(a) = self.allocations.remove(&tuple) else {
            return;
        };
        self.quotas.free(tuple.client.ip(), a.family);
        for r in a.relays {
            if let Some(x) = r.addr {
                self.relay_addrs.remove(&canonical_addr(x));
            }
            if self.sockets.remove(&r.id).is_some() && r.addr.is_some() {
                self.out.push_back(TurnOut::FreeSocket { id: r.id });
            }
        }
    }

    /// Time has passed: allocations, permissions and channels end.
    pub fn timeout(&mut self, now_ms: u64) {
        let mut gone = Vec::new();
        for (tuple, a) in &mut self.allocations {
            if a.expires_ms <= now_ms {
                gone.push((*tuple, a.ready()));
                continue;
            }
            a.permissions.retain(|_, until| *until > now_ms);
            let ended: Vec<u16> = a
                .channels
                .iter()
                .filter(|(_, (_, until))| *until <= now_ms)
                .map(|(n, _)| *n)
                .collect();
            for n in ended {
                if let Some((peer, until)) = a.channels.remove(&n) {
                    a.cooling.insert(n, (peer, until + CHANNEL_COOL_MS));
                }
            }
            a.cooling.retain(|_, (_, until)| *until > now_ms);
        }
        for (tuple, ready) in gone {
            if !ready && let Some(a) = self.allocations.get(&tuple) {
                // The sockets never came: tell the client.
                let mut w = Writer::new(method::ALLOCATE, Class::Error, a.allocate_tx);
                w.add(&Attr::ErrorCode {
                    code: 508,
                    reason: reason(508),
                });
                let answer = w.finish(Some(&a.key), true);
                self.send_client(tuple, answer);
            }
            self.free(tuple);
        }
        self.quotas.sweep(now_ms);
        self.binding.sweep(now_ms);
    }

    /// When [`TurnServer::timeout`] has work next.
    pub fn poll_timeout(&self) -> Option<u64> {
        let mut next: Option<u64> = None;
        let mut see = |t: u64| next = Some(next.map_or(t, |n| n.min(t)));
        for a in self.allocations.values() {
            see(a.expires_ms);
            a.permissions.values().for_each(|t| see(*t));
            a.channels.values().for_each(|(_, t)| see(*t));
            a.cooling.values().for_each(|(_, t)| see(*t));
        }
        next
    }
}
