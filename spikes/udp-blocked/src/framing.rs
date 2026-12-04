// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 4571 framing for ICE-TCP: every packet has a 2-byte length before it.
//! str0m does not do this; the program that owns the TCP socket does.

/// Gets whole packets out of a TCP byte stream.
#[derive(Default)]
pub struct Deframer {
    buf: Vec<u8>,
}

impl Deframer {
    /// Adds bytes read from the socket.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Takes the next whole packet, if there is one. A length of 0 gives an
    /// empty packet; the caller drops it.
    pub fn next_packet(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 2 {
            return None;
        }
        let n = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + n {
            return None;
        }
        let p = self.buf[2..2 + n].to_vec();
        self.buf.drain(..2 + n);
        Some(p)
    }

    /// Bytes waiting for the rest of their packet (at most 65537).
    pub fn waiting(&self) -> usize {
        self.buf.len()
    }
}

/// Puts the 2-byte length before a packet. Packets over 65535 bytes cannot
/// be framed and give `None`.
pub fn frame(packet: &[u8]) -> Option<Vec<u8>> {
    let n = u16::try_from(packet.len()).ok()?;
    let mut v = Vec::with_capacity(2 + packet.len());
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(packet);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_split_and_joined_in_any_way_come_out_whole() {
        let a = frame(b"hello").unwrap();
        let b = frame(&[7u8; 300]).unwrap();
        let mut all = a.clone();
        all.extend_from_slice(&b);
        for cut in 0..all.len() {
            let mut d = Deframer::default();
            d.push(&all[..cut]);
            let mut got = Vec::new();
            while let Some(p) = d.next_packet() {
                got.push(p);
            }
            d.push(&all[cut..]);
            while let Some(p) = d.next_packet() {
                got.push(p);
            }
            assert_eq!(got, vec![b"hello".to_vec(), vec![7u8; 300]]);
            assert_eq!(d.waiting(), 0);
        }
    }
}
