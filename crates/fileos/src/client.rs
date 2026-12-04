// SPDX-License-Identifier: AGPL-3.0-only

//! What the command groups share: a small HTTP/1.1 client for the gateway
//! on this machine, and ways to put text in a URL and on standard output.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;

use fileos_core::Error;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

/// Text as one part of a URL, with every special sign encoded.
pub fn enc(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}

/// A node path in a URL: each part encoded, the slashes kept.
pub fn url_path(path: &str) -> String {
    path.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// Writes the answer of the node to standard output.
pub fn print(data: &[u8]) -> Result<(), Error> {
    std::io::stdout()
        .write_all(data)
        .map_err(|e| Error::invalid(e.to_string()))
}

/// A small HTTP/1.1 client for the gateway on this machine.
pub struct Client {
    pub addr: String,
    token: String,
}

impl Client {
    pub fn new(dir: &Path) -> Result<Self, Error> {
        let addr = std::fs::read_to_string(dir.join("gateway.addr")).map_err(|e| {
            Error::invalid(format!(
                "no node is running for {} ({e}): start it with `fileos node run`",
                dir.display()
            ))
        })?;
        Ok(Self {
            addr: addr.trim().to_string(),
            token: fileos_node::token(dir)?,
        })
    }

    pub fn call(&self, method: &str, target: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
        let mut response = Vec::new();
        self.call_into(method, target, body, &mut response)?;
        Ok(response)
    }

    pub fn call_into(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        out: &mut dyn std::io::Write,
    ) -> Result<(), Error> {
        let io = |e: std::io::Error| Error::from(e).context(format_args!("gateway {}", self.addr));
        let mut stream = TcpStream::connect(&self.addr).map_err(io)?;
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.token,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .map_err(io)?;
        let mut response = BufReader::new(stream);
        let mut line = String::new();
        response.read_line(&mut line).map_err(io)?;
        let broken = || Error::internal("a broken answer from the node".into());
        let status = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(broken)?;
        let mut length = None;
        loop {
            line.clear();
            if response.read_line(&mut line).map_err(io)? == 0 {
                return Err(broken());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|e| broken().with_source(e))?,
                );
            }
        }
        if status == 200 {
            let read = if let Some(length) = length {
                std::io::copy(&mut response.take(length), out).map_err(io)?
            } else {
                std::io::copy(&mut response, out).map_err(io)?
            };
            if length.is_some_and(|length| length != read) {
                return Err(broken());
            }
            Ok(())
        } else {
            let mut message = String::new();
            response.read_to_string(&mut message).map_err(io)?;
            Err(Error::invalid(message.trim().to_string()))
        }
    }
}
