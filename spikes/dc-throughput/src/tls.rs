// SPDX-License-Identifier: AGPL-3.0-only

//! rustls (ring) over kernel TCP: the line to beat. TLS 1.3 with
//! AES-128-GCM, the same AEAD as the DTLS of the data channel.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Instant;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::json;

use crate::util::{Args, cpu_time, emit, mb_per_s};

#[allow(deprecated)] // ring has no post-quantum key exchange; not needed here.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    Arc::new(p)
}

/// The sender is the TLS server; it prints its certificate for the receiver.
pub fn send(a: &Args) {
    let total = a.size("total", 1 << 30);
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let l = TcpListener::bind(a.addr("bind")).unwrap();
    let mss = a.get("mss").map(|v| v.parse::<i32>().unwrap());
    if let Some(m) = mss {
        // On the listener, so the SYN-ACK already has it. Linux takes it
        // there; macOS says EINVAL, so there it is set after accept only.
        let _ = set_mss(l.as_raw_fd(), m);
    }
    emit(
        "CERT",
        json!({ "der": hex(&cert), "addr": l.local_addr().unwrap().to_string() }),
    );
    let (tcp, _) = l.accept().unwrap();
    tcp.set_nodelay(true).unwrap();
    if let Some(m) = mss {
        set_mss(tcp.as_raw_fd(), m).unwrap();
    }
    let mss_now = get_mss(tcp.as_raw_fd());
    let mut s = StreamOwned::new(ServerConnection::new(Arc::new(cfg)).unwrap(), tcp);
    let buf = vec![0x5au8; a.size("msg", 64 << 10)];
    let mut written = 0;
    let t = Instant::now();
    let c = cpu_time();
    while written < total {
        let n = buf.len().min(total - written);
        if s.write_all(&buf[..n]).is_err() {
            break;
        }
        written += n;
    }
    let _ = s.flush();
    let secs = t.elapsed().as_secs_f64();
    let cpu = (cpu_time() - c).as_secs_f64();
    s.conn.send_close_notify();
    let _ = s.flush();
    emit(
        "RESULT",
        json!({
            "side": "send", "written": written, "secs": secs, "cpu_s": cpu,
            "cpu_pct": 100.0 * cpu / secs, "mss": mss_now,
        }),
    );
}

pub fn recv(a: &Args) {
    let total = a.size("total", 1 << 30);
    let max_secs = a.f64("max-secs", 60.0);
    let der = unhex(&a.str("cert", ""));
    let mut roots = RootCertStore::empty();
    roots.add(der.into()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let t0 = Instant::now();
    let tcp = TcpStream::connect(a.addr("connect")).unwrap();
    if let Some(m) = a.get("mss") {
        set_mss(tcp.as_raw_fd(), m.parse().unwrap()).unwrap();
    }
    let conn =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s = StreamOwned::new(conn, tcp);
    // Finish the handshake before the clock starts, as the data channel
    // clock starts when the channels are open.
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).unwrap();
    }
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mut buf = vec![0u8; 256 << 10];
    let mut got = 0usize;
    let t = Instant::now();
    let c = cpu_time();
    while got < total && t.elapsed().as_secs_f64() < max_secs {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => {
                eprintln!("read: {e}");
                break;
            }
        }
    }
    let secs = t.elapsed().as_secs_f64();
    let cpu = (cpu_time() - c).as_secs_f64();
    emit(
        "RESULT",
        json!({
            "side": "recv", "bytes": got, "secs": secs, "mb_s": mb_per_s(got, secs), "cpu_s": cpu,
            "cpu_pct": 100.0 * cpu / secs, "connect_ms": connect_ms, "complete": got >= total,
        }),
    );
}

/// TCP_MAXSEG: the most data in one TCP segment. macOS `lo0` has an MTU
/// of 16384, so with no limit TCP sends 16 KB segments while the data
/// channel sends datagrams of about 1.2 KB. `--mss 1448` makes TCP send
/// segments of an Ethernet-sized packet, as on a real network.
fn set_mss(fd: RawFd, mss: i32) -> std::io::Result<()> {
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mss as *const i32).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn get_mss(fd: RawFd) -> i32 {
    let mut v = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mut v as *mut i32).cast(),
            &mut len,
        )
    };
    if r == 0 { v } else { -1 }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
