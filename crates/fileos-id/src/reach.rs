// SPDX-License-Identifier: AGPL-3.0-only

//! How to reach a node: ICE candidates, and reach strings.
//!
//! A [`Candidate`] is one address where a node may be reached with ICE: on
//! the home network (`host`), as a NAT shows it outside (`srflx` and
//! `prflx`), or through a TURN relay (`relay`). It goes in address records
//! and in signaling, as an SDP `candidate` line.
//!
//! A [`Reach`] is what people and lists write to name a node and where it
//! is, with no signaling:
//!
//! ```text
//! <ip:port>[,<ip:port>…]#<node key, base58>[~<DTLS fingerprint, 64 hex>]
//! 192.0.2.1:4001,[2001:db8::1]:4001#6MkS…Qw~a1b2…
//! ```
//!
//! With the fingerprint, a node or a browser can connect straight (as in
//! WebRTC-direct), and the node key signs nothing more: the DTLS handshake
//! checks the fingerprint. With no fingerprint, the other end proves it is
//! the node with a [`FingerprintProof`](crate::fingerprint::FingerprintProof).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use fileos_core::{Error, PublicKey};
use serde::{Deserialize, Serialize};

use crate::fingerprint::{hex, option_bytes32, read_hex32};

/// The most addresses in one reach string.
pub const MAX_REACH_ADDRS: usize = 8;

/// The most bytes of one reach string.
pub const MAX_REACH_BYTES: usize = 512;

/// The kind of an ICE candidate (RFC 8445).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CandidateKind {
    /// An address of the node itself.
    Host,
    /// The address a STUN server saw (server reflexive).
    Srflx,
    /// The address the other end saw (peer reflexive).
    Prflx,
    /// An address on a TURN relay.
    Relay,
}

impl CandidateKind {
    /// The name in SDP: `host`, `srflx`, `prflx` or `relay`.
    pub fn as_str(self) -> &'static str {
        match self {
            CandidateKind::Host => "host",
            CandidateKind::Srflx => "srflx",
            CandidateKind::Prflx => "prflx",
            CandidateKind::Relay => "relay",
        }
    }

    /// The type preference of RFC 8445, 5.1.2.2.
    fn preference(self) -> u32 {
        match self {
            CandidateKind::Host => 126,
            CandidateKind::Prflx => 110,
            CandidateKind::Srflx => 100,
            CandidateKind::Relay => 0,
        }
    }
}

impl FromStr for CandidateKind {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "host" => CandidateKind::Host,
            "srflx" => CandidateKind::Srflx,
            "prflx" => CandidateKind::Prflx,
            "relay" => CandidateKind::Relay,
            _ => {
                return Err(Error::invalid(format!(
                    "not a kind of ICE candidate: {:?}",
                    text.chars().take(40).collect::<String>()
                )));
            }
        })
    }
}

/// One ICE candidate of a node: an address for its first (and only)
/// component. A TCP candidate is passive: the node waits for connections on
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub addr: SocketAddr,
    /// TCP (RFC 6544) and not UDP.
    pub tcp: bool,
}

impl Candidate {
    /// The priority of RFC 8445, 5.1.2.1, for component 1. IPv6 comes a
    /// little before IPv4, and UDP before TCP.
    pub fn priority(&self) -> u32 {
        let mut local: u32 = if self.tcp { 0x7fff } else { 0xffff };
        if self.addr.is_ipv4() {
            local -= 1;
        }
        (self.kind.preference() << 24) | (local << 8) | (256 - 1)
    }

    /// The foundation: the same for candidates of the same kind, address
    /// and transport (RFC 8445, 5.1.1.3).
    fn foundation(&self) -> u32 {
        let text = format!("{} {} {}", self.kind.as_str(), self.addr.ip(), self.tcp);
        let hash = blake3::hash(text.as_bytes());
        u32::from_be_bytes([
            hash.as_bytes()[0],
            hash.as_bytes()[1],
            hash.as_bytes()[2],
            hash.as_bytes()[3],
        ])
    }

    /// The candidate as an SDP attribute value, as `RTCIceCandidate`
    /// gives it: `candidate:<foundation> 1 udp <priority> <ip> <port> typ
    /// <kind> …`. Candidates that are not `host` say `raddr 0.0.0.0 rport
    /// 0` (or `::`), as browsers do, to show no address of the home
    /// network.
    pub fn to_sdp(&self) -> String {
        let mut out = format!(
            "candidate:{} 1 {} {} {} {} typ {}",
            self.foundation(),
            if self.tcp { "tcp" } else { "udp" },
            self.priority(),
            self.addr.ip(),
            self.addr.port(),
            self.kind.as_str(),
        );
        if self.kind != CandidateKind::Host {
            out.push_str(if self.addr.is_ipv4() {
                " raddr 0.0.0.0 rport 0"
            } else {
                " raddr :: rport 0"
            });
        }
        if self.tcp {
            out.push_str(" tcptype passive");
        }
        out
    }

    /// Reads an SDP candidate: `candidate:…`, also with `a=` before it.
    /// The foundation and priority are not kept. Lines this type cannot
    /// hold are refused: other components than 1, addresses that are
    /// names (such as the `….local` names of browsers, for mDNS), port 0,
    /// and active TCP candidates, which wait for no connection.
    ///
    /// # Errors
    ///
    /// When the line is not a candidate this type can hold.
    pub fn from_sdp(line: &str) -> Result<Self, Error> {
        let bad = |why: &str| {
            Error::invalid(format!(
                "not an ICE candidate ({why}): {:?}",
                line.chars().take(200).collect::<String>()
            ))
        };
        let line = line.trim();
        let rest = line.strip_prefix("a=").unwrap_or(line);
        let rest = rest
            .strip_prefix("candidate:")
            .ok_or_else(|| bad("no candidate:"))?;
        let words: Vec<&str> = rest.split_ascii_whitespace().collect();
        let [
            _foundation,
            component,
            transport,
            priority,
            ip,
            port,
            typ,
            kind,
            extensions @ ..,
        ] = words.as_slice()
        else {
            return Err(bad("too few parts"));
        };
        if *component != "1" {
            return Err(bad("not component 1"));
        }
        let tcp = if transport.eq_ignore_ascii_case("udp") {
            false
        } else if transport.eq_ignore_ascii_case("tcp") {
            true
        } else {
            return Err(bad("not udp or tcp"));
        };
        priority
            .parse::<u32>()
            .map_err(|_not_a_number| bad("bad priority"))?;
        let ip: IpAddr = ip.parse().map_err(|_name| bad("not an IP address"))?;
        let port: u16 = port.parse().map_err(|_not_a_port| bad("bad port"))?;
        if port == 0 || ip.is_unspecified() {
            return Err(bad("an address no one can reach"));
        }
        if *typ != "typ" {
            return Err(bad("no typ"));
        }
        let kind: CandidateKind = kind.parse()?;
        if extensions.len() % 2 != 0 {
            return Err(bad("an extension with no value"));
        }
        let tcptype = extensions
            .as_chunks::<2>()
            .0
            .iter()
            .find(|[key, _]| *key == "tcptype")
            .map(|[_, value]| *value);
        if tcp {
            match tcptype {
                Some("passive" | "so") => {}
                Some("active") => return Err(bad("an active TCP candidate")),
                _ => return Err(bad("a TCP candidate with no good tcptype")),
            }
        }
        Ok(Self {
            kind,
            addr: SocketAddr::new(ip, port),
            tcp,
        })
    }
}

/// A node and where it is: what a reach string says. See the
/// [module](self) for the text form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Reach {
    pub node: PublicKey,
    /// At least one, at most [`MAX_REACH_ADDRS`], the best first.
    pub addrs: Vec<SocketAddr>,
    /// The SHA-256 fingerprint of the DTLS certificate of the node, when it
    /// is known.
    #[serde(with = "option_bytes32")]
    pub fingerprint: Option<[u8; 32]>,
}

impl Reach {
    /// Checks the limits: one to [`MAX_REACH_ADDRS`] addresses, none of
    /// them port 0 or `0.0.0.0` or `::`.
    ///
    /// # Errors
    ///
    /// When a limit is not kept.
    pub fn check(&self) -> Result<(), Error> {
        if self.addrs.is_empty() || self.addrs.len() > MAX_REACH_ADDRS {
            return Err(Error::invalid(format!(
                "a reach string has 1 to {MAX_REACH_ADDRS} addresses"
            )));
        }
        if let Some(addr) = self
            .addrs
            .iter()
            .find(|a| a.port() == 0 || a.ip().is_unspecified())
        {
            return Err(Error::invalid(format!(
                "an address no one can reach: {addr}"
            )));
        }
        Ok(())
    }
}

impl fmt::Display for Reach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, addr) in self.addrs.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{addr}")?;
        }
        write!(f, "#{}", bs58::encode(self.node.0).into_string())?;
        if let Some(fingerprint) = &self.fingerprint {
            write!(f, "~{}", hex(fingerprint))?;
        }
        Ok(())
    }
}

impl FromStr for Reach {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let bad = |why: &str| {
            Error::invalid(format!(
                "not a reach string <ip:port>[,<ip:port>]#<node>[~<fingerprint>] ({why}): {:?}",
                text.chars().take(120).collect::<String>()
            ))
        };
        if text.len() > MAX_REACH_BYTES {
            return Err(bad("too long"));
        }
        let (addrs, rest) = text.split_once('#').ok_or_else(|| bad("no #"))?;
        let (node, fingerprint) = match rest.split_once('~') {
            Some((node, fingerprint)) => (node, Some(fingerprint)),
            None => (rest, None),
        };
        let addrs = addrs
            .split(',')
            .map(|a| a.parse::<SocketAddr>().map_err(|_bad| bad("a bad address")))
            .collect::<Result<Vec<_>, _>>()?;
        let node = bs58::decode(node)
            .into_vec()
            .map_err(|_not_base58| bad("the node is not base58"))?;
        let node = PublicKey::try_from(node.as_slice())
            .map_err(|_wrong_length| bad("the node is not a key"))?;
        if node.x25519().is_none() {
            return Err(bad("the node is not a key"));
        }
        let fingerprint = fingerprint
            .map(|f| read_hex32(f).ok_or_else(|| bad("the fingerprint is not 64 hex characters")))
            .transpose()?;
        let reach = Self {
            node,
            addrs,
            fingerprint,
        };
        reach.check().map_err(|e| bad(&e.to_string()))?;
        Ok(reach)
    }
}

#[cfg(test)]
mod tests {
    use fileos_core::SecretKey;

    use super::*;

    #[test]
    fn reach_strings_round_trip_and_bad_ones_are_refused() {
        let node = SecretKey::from_seed(&[4; 32]).public();
        let b58 = bs58::encode(node.0).into_string();
        let fp = [0xab; 32];
        let reach = Reach {
            node,
            addrs: vec![
                "192.0.2.1:4001".parse().unwrap(),
                "[2001:db8::1]:4001".parse().unwrap(),
            ],
            fingerprint: Some(fp),
        };
        let text = reach.to_string();
        assert_eq!(
            text,
            format!(
                "192.0.2.1:4001,[2001:db8::1]:4001#{b58}~{}",
                "ab".repeat(32)
            )
        );
        assert_eq!(text.parse::<Reach>().unwrap(), reach);
        let back: Reach = fileos_core::decode(&fileos_core::encode(&reach)).unwrap();
        assert_eq!(back, reach);
        // With no fingerprint.
        let bare = Reach {
            fingerprint: None,
            addrs: vec!["192.0.2.1:4001".parse().unwrap()],
            ..reach.clone()
        };
        assert_eq!(bare.to_string(), format!("192.0.2.1:4001#{b58}"));
        assert_eq!(bare.to_string().parse::<Reach>().unwrap(), bare);
        let back: Reach = fileos_core::decode(&fileos_core::encode(&bare)).unwrap();
        assert_eq!(back, bare);
        // An upper-case fingerprint is read, and written in lower case.
        let upper = format!("192.0.2.1:4001#{b58}~{}", "AB".repeat(32));
        assert_eq!(upper.parse::<Reach>().unwrap().fingerprint, Some(fp));

        let many = ["192.0.2.1:1"; MAX_REACH_ADDRS + 1].join(",");
        for bad in [
            String::new(),
            format!("#{b58}"),
            "192.0.2.1:4001".into(),
            format!("192.0.2.1#{b58}"),
            format!("192.0.2.1:0#{b58}"),
            format!("0.0.0.0:4001#{b58}"),
            format!("example.com:4001#{b58}"),
            format!("192.0.2.1:4001,#{b58}"),
            format!("192.0.2.1:4001#{b58}x"),
            format!("192.0.2.1:4001#0{}", &b58[1..]),
            format!("192.0.2.1:4001#{}", bs58::encode([0u8; 33]).into_string()),
            format!("192.0.2.1:4001#{b58}~"),
            format!("192.0.2.1:4001#{b58}~{}", "ab".repeat(31)),
            format!("192.0.2.1:4001#{b58}~{}", "zz".repeat(32)),
            format!("192.0.2.1:4001#{b58}~{}~", "ab".repeat(32)),
            format!("{many}#{b58}"),
            format!("{}#{b58}", "1".repeat(MAX_REACH_BYTES)),
        ] {
            bad.parse::<Reach>().unwrap_err();
        }
        // A reach with no address is refused when it is checked.
        Reach {
            addrs: Vec::new(),
            ..bare
        }
        .check()
        .unwrap_err();
    }

    #[test]
    fn candidates_round_trip_with_sdp_lines() {
        let all = [
            ("192.168.1.5:50000", CandidateKind::Host, false),
            ("[fe80::1]:50000", CandidateKind::Host, false),
            ("203.0.113.7:61000", CandidateKind::Srflx, false),
            ("[2001:db8::7]:61000", CandidateKind::Prflx, false),
            ("198.51.100.2:3478", CandidateKind::Relay, false),
            ("192.168.1.5:443", CandidateKind::Host, true),
        ];
        for (addr, kind, tcp) in all {
            let candidate = Candidate {
                kind,
                addr: addr.parse().unwrap(),
                tcp,
            };
            let line = candidate.to_sdp();
            assert!(line.starts_with("candidate:"), "{line}");
            assert_eq!(Candidate::from_sdp(&line).unwrap(), candidate, "{line}");
            assert_eq!(
                Candidate::from_sdp(&format!("a={line}\r\n")).unwrap(),
                candidate
            );
            let back: Candidate = fileos_core::decode(&fileos_core::encode(&candidate)).unwrap();
            assert_eq!(back, candidate);
        }
        let host = Candidate {
            kind: CandidateKind::Host,
            addr: "192.0.2.1:9".parse().unwrap(),
            tcp: false,
        };
        let relay = Candidate {
            kind: CandidateKind::Relay,
            ..host
        };
        assert!(host.priority() > relay.priority());
        assert_eq!(host.priority() >> 24, 126);
        assert!(
            host.to_sdp()
                .starts_with(&format!("candidate:{} 1 udp ", host.foundation()))
        );
        assert!(relay.to_sdp().ends_with("typ relay raddr 0.0.0.0 rport 0"));

        // Lines as browsers give them.
        let chrome = "candidate:842163049 1 udp 1677729535 203.0.113.7 61000 typ srflx \
                      raddr 0.0.0.0 rport 0 generation 0 ufrag Xk3t network-cost 999";
        assert_eq!(
            Candidate::from_sdp(chrome).unwrap(),
            Candidate {
                kind: CandidateKind::Srflx,
                addr: "203.0.113.7:61000".parse().unwrap(),
                tcp: false,
            }
        );
        for bad in [
            "",
            "candidate:1 1 udp 2122260223 192.0.2.1 5000",
            "candidate:1 2 udp 2122260223 192.0.2.1 5000 typ host",
            "candidate:1 1 sctp 2122260223 192.0.2.1 5000 typ host",
            "candidate:1 1 udp x 192.0.2.1 5000 typ host",
            "candidate:1 1 udp 2122260223 4b6a9c1e-0d8a.local 5000 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.1 0 typ host",
            "candidate:1 1 udp 2122260223 0.0.0.0 5000 typ host",
            "candidate:1 1 udp 2122260223 192.0.2.1 5000 type host",
            "candidate:1 1 udp 2122260223 192.0.2.1 5000 typ other",
            "candidate:1 1 udp 2122260223 192.0.2.1 5000 typ host generation",
            "candidate:1 1 tcp 1518280447 192.0.2.1 9 typ host tcptype active",
            "candidate:1 1 tcp 1518280447 192.0.2.1 443 typ host",
            "1 1 udp 2122260223 192.0.2.1 5000 typ host",
        ] {
            Candidate::from_sdp(bad).unwrap_err();
        }
    }
}
