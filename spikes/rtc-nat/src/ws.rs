// SPDX-License-Identifier: AGPL-3.0-only

//! The spike's signaling: a tiny relay over WebSocket, and its client.
//!
//! Every peer says `{"hello": "<name>"}` first. After that, each message is a
//! JSON object with `"to"`; the relay sets `"from"` and passes it on. The
//! relay is not trusted: the SDP in it is signed (see `proof.rs`). With
//! `tamper`, the relay changes the DTLS fingerprint in SDPs, as a bad relay in
//! the middle would.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tungstenite::{Message, WebSocket};

use crate::io::Ev;

const POLL: Duration = Duration::from_millis(1);

/// One loop for a WebSocket: read with a short timeout, then write what is
/// waiting. `on_text` returns false to stop.
fn pump(
    ws: &mut WebSocket<TcpStream>,
    out: &Receiver<String>,
    mut on_text: impl FnMut(String) -> bool,
) -> String {
    loop {
        match ws.read() {
            Ok(Message::Text(t)) => {
                if !on_text(t.to_string()) {
                    return "stopped".into();
                }
            }
            Ok(Message::Close(_)) => return "closed".into(),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return e.to_string(),
        }
        while let Ok(m) = out.try_recv() {
            if let Err(e) = ws.send(Message::text(m)) {
                return e.to_string();
            }
        }
    }
}

/// Connect to the relay as `name`. Text from the relay comes to `tx` as
/// `Ev::Signal`; strings sent to the returned sender go to the relay.
pub fn connect(url: &str, name: &str, tx: Sender<Ev>) -> std::io::Result<Sender<String>> {
    let host = url
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let stream = TcpStream::connect(&host)?;
    stream.set_nodelay(true)?;
    let (mut ws, _) =
        tungstenite::client(url, stream).map_err(|e| std::io::Error::other(e.to_string()))?;
    ws.get_ref().set_read_timeout(Some(POLL))?;
    ws.send(Message::text(
        serde_json::json!({ "hello": name }).to_string(),
    ))
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let (out_tx, out_rx) = channel::<String>();
    std::thread::spawn(move || {
        let why = pump(&mut ws, &out_rx, |t| tx.send(Ev::Signal(t)).is_ok());
        let _ = tx.send(Ev::SignalClosed(why));
    });
    Ok(out_tx)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tamper {
    None,
    Offers,
    Answers,
}

type Peers = Arc<Mutex<HashMap<String, (u64, Sender<String>)>>>;

pub fn relay(listen: SocketAddr, tamper: Tamper) -> std::io::Result<()> {
    let l = TcpListener::bind(listen)?;
    eprintln!("relay on ws://{}", l.local_addr()?);
    let peers: Peers = Arc::default();
    let mut next_id = 0u64;
    for stream in l.incoming() {
        let Ok(stream) = stream else { continue };
        next_id += 1;
        let id = next_id;
        let peers = peers.clone();
        std::thread::spawn(move || {
            let _ = stream.set_nodelay(true);
            let Ok(mut ws) = tungstenite::accept(stream) else {
                return;
            };
            // The first message names the peer.
            let name = match ws.read() {
                Ok(Message::Text(t)) => serde_json::from_str::<Value>(&t)
                    .ok()
                    .and_then(|v| v["hello"].as_str().map(str::to_string)),
                _ => None,
            };
            let Some(name) = name else { return };
            let _ = ws.get_ref().set_read_timeout(Some(POLL));
            let (tx, rx) = channel::<String>();
            peers.lock().unwrap().insert(name.clone(), (id, tx.clone()));
            pump(&mut ws, &rx, |t| {
                let Ok(mut v) = serde_json::from_str::<Value>(&t) else {
                    return true;
                };
                v["from"] = Value::String(name.clone());
                let kind = v["kind"].as_str().unwrap_or_default().to_string();
                if ((tamper == Tamper::Offers && kind == "offer")
                    || (tamper == Tamper::Answers && kind == "answer"))
                    && let Some(sdp) = v["sdp"].as_str()
                {
                    v["sdp"] = Value::String(tamper_fingerprint(sdp));
                }
                let to = v["to"].as_str().unwrap_or_default().to_string();
                let target = peers.lock().unwrap().get(&to).map(|(_, s)| s.clone());
                match target {
                    Some(s) => {
                        let _ = s.send(v.to_string());
                    }
                    None => {
                        let e = serde_json::json!({"kind": "error", "why": format!("no peer {to}"), "sid": v["sid"]});
                        let _ = tx.send(e.to_string());
                    }
                }
                true
            });
            let mut p = peers.lock().unwrap();
            if p.get(&name).is_some_and(|(i, _)| *i == id) {
                p.remove(&name);
            }
        });
    }
    Ok(())
}

/// Change one digit of the fingerprint, as a relay in the middle would put
/// in the fingerprint of its own certificate.
pub fn tamper_fingerprint(sdp: &str) -> String {
    sdp.split_inclusive('\n')
        .map(|l| match l.find("a=fingerprint:sha-256 ") {
            Some(i) => {
                let at = i + "a=fingerprint:sha-256 ".len();
                let mut s = l.to_string();
                let c = if &s[at..at + 1] == "0" { "1" } else { "0" };
                s.replace_range(at..at + 1, c);
                s
            }
            None => l.to_string(),
        })
        .collect()
}
