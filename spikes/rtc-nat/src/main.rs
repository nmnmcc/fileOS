// SPDX-License-Identifier: AGPL-3.0-only

//! `rtc-nat relay|stun|node|lite|key`. See RESULTS.md and run.py.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rtc_nat::{cert, lite, node, proof, seed_for, stun, ws};

fn main() {
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("rtc-nat relay|stun|node|lite|key [--name value ...]");
        std::process::exit(2);
    };
    let mut a: HashMap<String, String> = HashMap::new();
    let mut i = 1;
    while i < args.len() {
        let k = args[i].trim_start_matches("--").to_string();
        let v = args.get(i + 1).cloned().unwrap_or_default();
        a.insert(k, v);
        i += 2;
    }
    let get = |k: &str, d: &str| a.get(k).cloned().unwrap_or_else(|| d.to_string());
    let addr = |k: &str, d: &str| -> SocketAddr { get(k, d).parse().expect("an address") };
    let ms = |k: &str| Duration::from_millis(get(k, "0").parse().expect("ms"));
    let r = match cmd.as_str() {
        "relay" => {
            let tamper = match get("tamper", "none").as_str() {
                "offers" => ws::Tamper::Offers,
                "answers" => ws::Tamper::Answers,
                _ => ws::Tamper::None,
            };
            ws::relay(addr("listen", "127.0.0.1:8100"), tamper).map_err(|e| e.to_string())
        }
        "stun" => stun_server(addr("listen", "127.0.0.1:3478")),
        "key" => {
            let name = get("name", "node");
            let seed = seed_for(&name);
            let c = cert::dtls_cert(&seed);
            println!(
                "{}",
                serde_json::json!({"name": name,
                    "key": proof::hex(&SigningKey::from_bytes(&seed).verifying_key().to_bytes()),
                    "fingerprint": proof::colon_hex(&cert::fingerprint(&c))})
            );
            Ok(())
        }
        "node" => node::run(node::Opts {
            name: get("name", "node-a"),
            relay: get("relay", "ws://127.0.0.1:8100/"),
            stun: a.get("stun").map(|s| s.parse().expect("stun address")),
            nat: a
                .get("nat")
                .filter(|s| *s != "none")
                .map(|s| s.parse().expect("nat kind")),
            bind_ip: get("ip", "127.0.0.1").parse().expect("ip"),
            port: get("port", "0").parse().expect("port"),
            loss: get("loss", "0").parse().expect("loss"),
            delay: ms("delay-ms"),
            jitter: ms("jitter-ms"),
            impair_in: get("impair-in", "no") == "yes",
            call: a.get("call").cloned(),
            pings: get("pings", "20").parse().expect("pings"),
            give_up: Duration::from_secs(get("give-up", "20").parse().expect("seconds")),
        }),
        "lite" => lite::run(
            addr("listen", "127.0.0.1:9000"),
            &get("name", "lite"),
            get("loss", "0").parse().expect("loss"),
            ms("delay-ms"),
        ),
        _ => Err(format!("unknown command {cmd}")),
    };
    if let Err(e) = r {
        eprintln!("rtc-nat {cmd}: {e}");
        std::process::exit(1);
    }
}

fn stun_server(listen: SocketAddr) -> Result<(), String> {
    let s = UdpSocket::bind(listen).map_err(|e| e.to_string())?;
    eprintln!("stun on {}", s.local_addr().map_err(|e| e.to_string())?);
    let mut buf = [0u8; 2048];
    loop {
        let (n, from) = s.recv_from(&mut buf).map_err(|e| e.to_string())?;
        if let Some(r) = stun::answer(from, &buf[..n]) {
            let _ = s.send_to(&r, from);
        }
    }
}
