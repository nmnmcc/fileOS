// SPDX-License-Identifier: AGPL-3.0-only

//! The relay policy: whom a TURN server relays for, how much, and to
//! where. It is a plain value with a default, so a node can put in its
//! own.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// What a TURN server allows.
#[derive(Clone, Debug)]
pub struct RelayPolicy {
    /// The most allocations one family may have at a time.
    pub allocations_per_family: u32,
    /// The relayed bytes one family may send and get in a second (both
    /// ways together). Packets over this are dropped. The bucket holds
    /// one second of bytes.
    pub bytes_per_second: u64,
    /// The most allocations the server has at a time.
    pub allocations: u32,
    /// The most allocations one client address has at a time.
    pub allocations_per_client: u32,
    /// Peer addresses the relay never sends to. The default is
    /// [`special_use`].
    pub refuse: fn(IpAddr) -> bool,
    /// More of the node's own addresses. The relay never sends to them
    /// (also in their IPv4-mapped form), except to the ports in
    /// `own_ports`. The server itself learns the addresses clients send to
    /// and the addresses of its relays, and refuses them the same way (see
    /// [`crate::server`]); put here the node's other addresses, which it
    /// cannot see. Empty by default.
    pub own: Vec<IpAddr>,
    /// Ports on the node's own addresses that the relay may send to: the
    /// node's WebRTC socket, so that a browser on a network that stops UDP
    /// can reach the node that is its relay. Empty by default. Other ports
    /// on the addresses of the server's relays stay closed; a relay address
    /// that is open now (address and port) is always good, because it goes
    /// only to its allocation (see [`crate::server`]).
    pub own_ports: Vec<u16>,
}

impl Default for RelayPolicy {
    /// Limits for a friend's node or a small relay: 16 allocations for a
    /// family (a few devices, each with a v4 and a v6 path), 4 MiB/s (32
    /// Mbit/s) for a family, 1024 allocations in all and 16 for one
    /// client address, and no special-use peers.
    fn default() -> RelayPolicy {
        RelayPolicy {
            allocations_per_family: 16,
            bytes_per_second: 4 << 20,
            allocations: 1024,
            allocations_per_client: 16,
            refuse: special_use,
            own: Vec::new(),
            own_ports: Vec::new(),
        }
    }
}

impl RelayPolicy {
    /// The size of a family's byte bucket: one second of bytes, and at
    /// least one large packet.
    pub fn burst_bytes(&self) -> u64 {
        self.bytes_per_second.max(65_536)
    }

    /// Whether the relay may send to this peer address.
    pub fn may_send_to(&self, peer: SocketAddr) -> bool {
        let ip = canonical(peer.ip());
        if (self.refuse)(ip) {
            return false;
        }
        if self.own.iter().any(|own| canonical(*own) == ip) {
            return self.own_ports.contains(&peer.port());
        }
        true
    }
}

/// An IPv4-mapped IPv6 address as IPv4; others as they are.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn v4_special(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // "this network" and the unspecified address
        || a == 10 // RFC 1918
        || (a == 100 && (b & 0xC0) == 64) // CGNAT, 100.64.0.0/10
        || a == 127 // loopback
        || (a == 169 && b == 254) // link-local
        || (a == 172 && (b & 0xF0) == 16) // RFC 1918
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 88 && c == 99) // 6to4 relay anycast
        || (a == 192 && b == 168) // RFC 1918
        || (a == 198 && (b & 0xFE) == 18) // benchmarking, 198.18.0.0/15
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224 // multicast, reserved and broadcast
}

fn v6_special(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_special(v4);
    }
    s[0] == 0 // ::/16: unspecified, loopback, IPv4-compatible and more
        || (s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1)) // NAT64
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // discard, 100::/64
        || (s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments, 2001::/23
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || s[0] == 0x2002 // 6to4
        || (s[0] & 0xFFF0) == 0x3FF0 // documentation, 3fff::/20
        || (s[0] & 0xFE00) == 0xFC00 // ULA, fc00::/7
        || (s[0] & 0xFFC0) == 0xFE80 // link-local, fe80::/10
        || (s[0] & 0xFFC0) == 0xFEC0 // site-local (old), fec0::/10
        || (s[0] & 0xFF00) == 0xFF00 // multicast
}

/// The default `refuse`: special-use addresses that a relay must never
/// send to.
///
/// That is unspecified, loopback, private (RFC 1918), link-local, CGNAT
/// (`100.64.0.0/10`), ULA (`fc00::/7`), NAT64 (`64:ff9b::/96` and
/// `64:ff9b:1::/48`), multicast, broadcast, documentation, benchmarking,
/// 6to4 and IETF protocol ranges, and the IPv4-mapped forms of all the
/// IPv4 ones.
pub fn special_use(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_special(v4),
        IpAddr::V6(v6) => v6_special(v6),
    }
}

/// A `refuse` for tests and for a relay on a home network: only
/// unspecified, multicast and broadcast addresses.
pub fn only_unroutable(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}
