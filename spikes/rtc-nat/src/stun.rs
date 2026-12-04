// SPDX-License-Identifier: AGPL-3.0-only

//! The smallest STUN (RFC 8489): a Binding request with no attributes, and a
//! Binding success answer with XOR-MAPPED-ADDRESS. Enough to find the
//! address a NAT gives us (a "server reflexive" candidate). Browsers use the
//! same server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAGIC: u32 = 0x2112_A442;

pub fn request(tid: [u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend_from_slice(&0x0001u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(&tid);
    m
}

fn header(buf: &[u8]) -> Option<(u16, usize, [u8; 12])> {
    if buf.len() < 20
        || buf[0] & 0xc0 != 0
        || u32::from_be_bytes(buf[4..8].try_into().ok()?) != MAGIC
    {
        return None;
    }
    let ty = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + len {
        return None;
    }
    Some((ty, len, buf[8..20].try_into().ok()?))
}

/// A Binding request (from a node or a browser): the answer to send back.
/// Requests with attributes (USERNAME, MESSAGE-INTEGRITY) are still answered;
/// a STUN server only tells the address it saw.
pub fn answer(from: SocketAddr, buf: &[u8]) -> Option<Vec<u8>> {
    let (ty, _, tid) = header(buf)?;
    if ty != 0x0001 {
        return None;
    }
    let mut attr = Vec::new();
    let port = from.port() ^ (MAGIC >> 16) as u16;
    match from.ip() {
        IpAddr::V4(ip) => {
            attr.extend_from_slice(&[0, 1]);
            attr.extend_from_slice(&port.to_be_bytes());
            attr.extend_from_slice(&(u32::from(ip) ^ MAGIC).to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr.extend_from_slice(&[0, 2]);
            attr.extend_from_slice(&port.to_be_bytes());
            let mut key = MAGIC.to_be_bytes().to_vec();
            key.extend_from_slice(&tid);
            for (b, k) in ip.octets().iter().zip(key) {
                attr.push(b ^ k);
            }
        }
    }
    let mut m = Vec::new();
    m.extend_from_slice(&0x0101u16.to_be_bytes());
    m.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(&tid);
    m.extend_from_slice(&0x0020u16.to_be_bytes());
    m.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    m.extend_from_slice(&attr);
    Some(m)
}

/// A Binding success answer to OUR request `tid`: the address it carries.
pub fn mapped(buf: &[u8], tid: &[u8; 12]) -> Option<SocketAddr> {
    let (ty, len, t) = header(buf)?;
    if ty != 0x0101 || &t != tid {
        return None;
    }
    let mut a = &buf[20..20 + len];
    while a.len() >= 4 {
        let at = u16::from_be_bytes([a[0], a[1]]);
        let al = u16::from_be_bytes([a[2], a[3]]) as usize;
        let v = a.get(4..4 + al)?;
        if at == 0x0020 && al >= 8 {
            let port = u16::from_be_bytes([v[2], v[3]]) ^ (MAGIC >> 16) as u16;
            return match v[1] {
                1 => {
                    let ip = u32::from_be_bytes(v[4..8].try_into().ok()?) ^ MAGIC;
                    Some(SocketAddr::new(Ipv4Addr::from(ip).into(), port))
                }
                2 if al >= 20 => {
                    let mut key = MAGIC.to_be_bytes().to_vec();
                    key.extend_from_slice(tid);
                    let mut o = [0u8; 16];
                    for i in 0..16 {
                        o[i] = v[4 + i] ^ key[i];
                    }
                    Some(SocketAddr::new(Ipv6Addr::from(o).into(), port))
                }
                _ => None,
            };
        }
        a = &a[(4 + al).div_ceil(4) * 4..];
    }
    None
}

pub fn is_stun(buf: &[u8]) -> bool {
    header(buf).is_some()
}
