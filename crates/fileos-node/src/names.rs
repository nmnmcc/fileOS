// SPDX-License-Identifier: AGPL-3.0-only

//! Domain names of identities: asks DNS and the web where a domain points.
//!
//! The messages and the rules are in [`fileos_id::name`]. This module only
//! sends and gets them: a DNS question over UDP to the DNS server of this
//! machine, and an HTTPS request with rustls.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use fileos_core::Error;
use fileos_id::name;

/// How long to wait for DNS or a web server.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The DNS servers of this machine, from `/etc/resolv.conf`.
fn dns_servers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|ip| ip.trim().split('%').next()?.parse().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// The TXT records of `name`.
///
/// # Errors
///
/// When no DNS server of this machine answers.
pub fn txt(name_: &str) -> Result<Vec<String>, Error> {
    let servers = dns_servers();
    if servers.is_empty() {
        return Err(Error::unavailable(
            "no DNS server in /etc/resolv.conf".into(),
        ));
    }
    let mut last = Error::unavailable("no DNS server answered".into());
    for server in servers {
        let seed = fileos_store::random_seed()?;
        let id = u16::from_le_bytes([seed[0], seed[1]]);
        let query = name::dns::query(id, name_)?;
        let ask = || -> Result<Vec<String>, Error> {
            let bind: SocketAddr = if server.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                ([0u16; 8], 0).into()
            };
            let socket = UdpSocket::bind(bind)?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            socket.connect(server)?;
            socket.send(&query)?;
            let mut buf = [0u8; 4096];
            loop {
                let n = socket.recv(&mut buf)?;
                // Answers to other questions are not for us.
                if n >= 2 && buf[..2] == id.to_be_bytes() {
                    return name::dns::txt_answer(&query, &buf[..n]);
                }
            }
        };
        match ask() {
            Ok(records) => return Ok(records),
            Err(e) => last = e.context(format_args!("DNS server {server}")),
        }
    }
    Err(last)
}

/// The body of `https://<domain><path>`, at most `max` bytes, when the
/// answer is `200 OK`.
///
/// # Errors
///
/// When the server cannot be reached, its certificate is not good, or it
/// gives another answer.
pub fn https_get(domain: &str, path: &str, max: usize) -> Result<Vec<u8>, Error> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = |e: rustls::Error| Error::unavailable(format!("https://{domain}: {e}"));
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(tls)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server = rustls::pki_types::ServerName::try_from(domain.to_string())
        .map_err(|e| Error::invalid(format!("{domain}: {e}")))?;
    let connection = rustls::ClientConnection::new(Arc::new(config), server).map_err(tls)?;
    let addr = (domain, 443)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| Error::unavailable(format!("{domain} has no address")))?;
    let socket = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut stream = rustls::StreamOwned::new(connection, socket);
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: fileos\r\nAccept: text/plain\r\n\
         Connection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    let limit = max + 16 * 1024;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                answer.extend_from_slice(&buf[..n]);
                if answer.len() > limit {
                    return Err(Error::invalid(format!("https://{domain}{path} is too big")));
                }
            }
            // Many servers close with no TLS close_notify.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    body(&answer, max)
        .ok_or_else(|| Error::not_found(format!("https://{domain}{path} gave no file")))
}

/// The body of an HTTP/1.1 answer, when its status is 200.
fn body(answer: &[u8], max: usize) -> Option<Vec<u8>> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let mut lines = head.split("\r\n");
    if lines.next()?.split_whitespace().nth(1)? != "200" {
        return None;
    }
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let mut rest = &answer[end + 4..];
    let out = if chunked {
        let mut out = Vec::new();
        loop {
            let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
            let size = std::str::from_utf8(&rest[..line_end]).ok()?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            if size == 0 {
                break;
            }
            let start = line_end + 2;
            let end = start.checked_add(size)?;
            out.extend_from_slice(rest.get(start..end)?);
            if out.len() > max {
                return None;
            }
            rest = rest.get(end.checked_add(2)?..)?;
        }
        out
    } else {
        rest.to_vec()
    };
    (out.len() <= max).then_some(out)
}

/// Where a domain points, by DNS and by the web.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameLookup {
    pub domain: String,
    /// The DID that the TXT record at `_fileos.<domain>` names.
    pub dns: Option<String>,
    /// The DID that `https://<domain>/.well-known/fileos-did` names.
    pub web: Option<String>,
    /// What went wrong, when one of them could not be asked.
    pub errors: Vec<String>,
}

impl NameLookup {
    /// The DID the domain points to. When DNS and the web name different
    /// DIDs, it points nowhere.
    pub fn did(&self) -> Option<&str> {
        match (&self.dns, &self.web) {
            (Some(a), Some(b)) if a != b => None,
            (Some(a), _) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

/// Asks DNS and the web where `domain` points.
///
/// # Errors
///
/// When it is not a domain name.
pub fn lookup(domain: &str) -> Result<NameLookup, Error> {
    let domain = name::domain(domain)?;
    let mut out = NameLookup {
        domain: domain.clone(),
        ..NameLookup::default()
    };
    match txt(&name::txt_name(&domain)) {
        Ok(records) => out.dns = name::did_from_txt(&records),
        Err(e) => out.errors.push(format!("DNS: {e}")),
    }
    match https_get(&domain, name::WELL_KNOWN, name::MAX_WELL_KNOWN) {
        Ok(body) => out.web = name::did_from_well_known(&body),
        Err(e) if e.is_not_found() => {}
        Err(e) => out.errors.push(format!("web: {e}")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_of_answers() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(body(plain, 10).unwrap(), b"abc");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n";
        assert_eq!(body(chunked, 10).unwrap(), b"abc");
        assert_eq!(body(b"HTTP/1.1 404 Not Found\r\n\r\nno", 10), None);
        assert_eq!(body(plain, 2), None);
        // A chunk size that would go past the end of memory.
        let huge = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n";
        assert_eq!(body(huge, 10), None);
    }

    #[test]
    fn a_name_points_to_one_did() {
        let mut n = NameLookup {
            dns: Some("did:fileos:a".into()),
            ..NameLookup::default()
        };
        assert_eq!(n.did(), Some("did:fileos:a"));
        n.web = Some("did:fileos:b".into());
        assert_eq!(n.did(), None);
    }
}
