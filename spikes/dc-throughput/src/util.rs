// SPDX-License-Identifier: AGPL-3.0-only

//! Small helpers: flags, sizes, CPU time and sockets.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

/// `--key value` flags. A flag with no value is "true".
pub struct Args(HashMap<String, String>);

impl Args {
    pub fn parse(list: &[String]) -> Args {
        let mut map = HashMap::new();
        let mut i = 0;
        while i < list.len() {
            let k = list[i].trim_start_matches("--").to_string();
            match list.get(i + 1) {
                Some(v) if !v.starts_with("--") => {
                    map.insert(k, v.clone());
                    i += 2;
                }
                _ => {
                    map.insert(k, "true".into());
                    i += 1;
                }
            }
        }
        Args(map)
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }

    pub fn str(&self, k: &str, default: &str) -> String {
        self.get(k).unwrap_or(default).to_string()
    }

    pub fn addr(&self, k: &str) -> SocketAddr {
        self.get(k)
            .unwrap_or_else(|| panic!("--{k} is needed"))
            .parse()
            .unwrap_or_else(|e| panic!("--{k}: {e}"))
    }

    pub fn size(&self, k: &str, default: usize) -> usize {
        self.get(k).map(parse_size).unwrap_or(default)
    }

    pub fn f64(&self, k: &str, default: f64) -> f64 {
        self.get(k)
            .map(|v| v.parse().expect("a number"))
            .unwrap_or(default)
    }

    pub fn flag(&self, k: &str) -> bool {
        self.get(k) == Some("true")
    }
}

/// "64KiB", "1MiB", "1GiB" or a plain byte count.
pub fn parse_size(s: &str) -> usize {
    let s = s.trim();
    for (end, mul) in [("GiB", 1usize << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
        if let Some(n) = s.strip_suffix(end) {
            return n.parse::<usize>().expect("a size") * mul;
        }
    }
    s.parse().expect("a size")
}

/// User + system CPU time of this process.
pub fn cpu_time() -> Duration {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `u` is a valid, writable rusage.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    tv(u.ru_utime) + tv(u.ru_stime)
}

/// A UDP socket with big kernel buffers, so the kernel does not drop
/// packets that our relay did not mean to drop.
pub fn udp(bind: SocketAddr) -> UdpSocket {
    let s = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    for size in [8 << 20, 4 << 20, 2 << 20, 1 << 20] {
        if s.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [8 << 20, 4 << 20, 2 << 20, 1 << 20] {
        if s.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    s.bind(&bind.into())
        .unwrap_or_else(|e| panic!("bind {bind}: {e}"));
    s.into()
}

pub fn mb_per_s(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / 1e6 / secs
}

/// One line on stdout that the bench runner reads.
pub fn emit(tag: &str, v: serde_json::Value) {
    use std::io::Write;
    let mut o = std::io::stdout().lock();
    writeln!(o, "{tag} {v}").unwrap();
    o.flush().unwrap();
}
