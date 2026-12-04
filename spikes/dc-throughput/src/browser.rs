// SPDX-License-Identifier: AGPL-3.0-only

//! Browser to node: a tiny HTTP server gives the page and takes the SDP
//! offer; the node then writes `--total` bytes on the channels the browser
//! made. The page posts its own numbers to /result.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use serde_json::json;
use str0m::change::SdpOffer;

use crate::dc::{Peer, build_rtc, send_loop};
use crate::util::{Args, emit};

const PAGE: &str = include_str!("../web/bench.html");

type Offer = (String, mpsc::Sender<String>);

pub fn main(a: &Args) {
    let (offer_tx, offer_rx) = mpsc::channel::<Offer>();
    let (stop_tx, stop_rx) = mpsc::channel::<String>();
    let l = TcpListener::bind(a.addr("http")).unwrap();
    emit(
        "HTTP",
        json!({ "addr": l.local_addr().unwrap().to_string() }),
    );
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            if let Err(e) = handle(c, &offer_tx, &stop_tx) {
                eprintln!("http: {e}");
            }
        }
    });
    let (sdp, reply) = offer_rx.recv().unwrap();
    let mut peer = Peer::new(a, build_rtc(a));
    let t0 = Instant::now();
    let offer = SdpOffer::from_sdp_string(&sdp).unwrap();
    let answer = peer.rtc.sdp_api().accept_offer(offer).unwrap();
    reply.send(answer.to_sdp_string()).unwrap();
    send_loop(a, &mut peer, &stop_rx, t0, |_| {});
}

fn handle(
    c: TcpStream,
    offers: &mpsc::Sender<Offer>,
    stop: &mpsc::Sender<String>,
) -> std::io::Result<()> {
    let mut r = BufReader::new(c.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut len = 0;
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        if h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body).to_string();
    let path = path.split('?').next().unwrap_or("");
    let (ctype, out) = match (method, path) {
        ("GET", "/") => ("text/html", PAGE.to_string()),
        ("POST", "/offer") => {
            let (tx, rx) = mpsc::channel();
            offers.send((body, tx)).unwrap();
            ("application/sdp", rx.recv().unwrap())
        }
        ("POST", "/result") => {
            let v: serde_json::Value =
                serde_json::from_str(&body).unwrap_or(json!({ "raw": body }));
            emit("BROWSER", v);
            let _ = stop.send("STOP".into());
            ("text/plain", "ok".into())
        }
        ("POST", "/log") => {
            eprintln!("page: {body}");
            ("text/plain", "ok".into())
        }
        _ => ("text/plain", "not found".into()),
    };
    let mut c = c;
    write!(
        c,
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
        out.len()
    )
}
