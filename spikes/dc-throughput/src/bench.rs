// SPDX-License-Identifier: AGPL-3.0-only

//! One bench run: start the relay (if any), the receiver and the sender as
//! their own processes (so each has its own CPU time), do the signaling,
//! and print one `BENCH` line of JSON with everything.

use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::util::{Args, emit};

struct Proc {
    child: Child,
    stdin: Option<ChildStdin>,
    out: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Proc {
    fn start(args: &[String], pids: &Arc<Mutex<Vec<u32>>>) -> Proc {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        pids.lock().unwrap().push(child.id());
        let stdin = child.stdin.take();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        Proc { child, stdin, out }
    }

    /// The JSON after the next line that starts with `tag`.
    fn read(&mut self, tag: &str) -> Value {
        for l in self.out.by_ref() {
            let l = l.unwrap();
            if let Some(rest) = l.strip_prefix(tag) {
                return serde_json::from_str(rest.trim()).unwrap();
            }
            eprintln!("? {l}");
        }
        panic!("no {tag} line: the process ended");
    }

    fn send(&mut self, line: &str) {
        let s = self.stdin.as_mut().unwrap();
        writeln!(s, "{line}").unwrap();
        s.flush().unwrap();
    }

    fn close_and_wait(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn free_port(host: &str) -> String {
    let s = UdpSocket::bind(format!("{host}:0")).unwrap();
    s.local_addr().unwrap().to_string()
}

fn pass(a: &Args, keys: &[&str]) -> Vec<String> {
    let mut v = Vec::new();
    for k in keys {
        if let Some(x) = a.get(k) {
            v.push(format!("--{k}"));
            v.push(x.to_string());
        }
    }
    v
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

pub fn main(a: &Args) {
    let kind = a.str("kind", "dc");
    let host = a.str("host", "127.0.0.1");
    let relay = a.flag("relay");
    let max_secs = a.f64("max-secs", 60.0);
    let pids: Arc<Mutex<Vec<u32>>> = Default::default();
    {
        // A run that hangs (ICE fails, a deadlock) must not stop the matrix.
        let pids = pids.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs_f64(max_secs + 30.0));
            for p in pids.lock().unwrap().iter() {
                unsafe { libc::kill(*p as i32, libc::SIGKILL) };
            }
            eprintln!("bench: timed out");
            std::process::exit(2);
        });
    }
    let common = pass(a, &["total", "max-secs", "msg"]);
    let tcp_only = pass(a, &["mss"]);
    let (recv, send, relay_stats) = if kind == "dc" {
        let (p_recv, p_send) = (free_port(&host), free_port(&host));
        let (mut adv_recv, mut adv_send) = (p_recv.clone(), p_send.clone());
        let mut rl = None;
        if relay {
            // A faces the sender, B faces the receiver.
            let (ra, rb) = (free_port(&host), free_port(&host));
            let mut args = s(&[
                "relay", "--a", &ra, "--b", &rb, "--to-a", &p_send, "--to-b", &p_recv,
            ]);
            args.extend(pass(
                a,
                &["delay-ms", "loss", "rate-mbit", "queue-ms", "seed"],
            ));
            let mut p = Proc::start(&args, &pids);
            p.read("READY");
            rl = Some(p);
            adv_recv = ra;
            adv_send = rb;
        }
        let mut args = s(&["dc-recv", "--bind", &p_recv, "--advertise", &adv_recv]);
        args.extend(common.clone());
        args.extend(pass(a, &["channels", "max-msg", "ping-ms"]));
        if a.flag("progress") {
            args.push("--progress".into());
        }
        let mut r = Proc::start(&args, &pids);
        let offer = r.read("OFFER");
        let mut args = s(&["dc-send", "--bind", &p_send, "--advertise", &adv_send]);
        args.extend(common);
        args.extend(pass(a, &["buf", "ping-ms", "no-bulk"]));
        let mut sd = Proc::start(&args, &pids);
        sd.send(&format!("OFFER {offer}"));
        let answer = sd.read("ANSWER");
        r.send(&format!("ANSWER {answer}"));
        let recv = r.read("RESULT");
        sd.send("STOP");
        let send = sd.read("RESULT");
        r.close_and_wait();
        sd.close_and_wait();
        let rs = rl.map(|mut p| {
            drop(p.stdin.take());
            let v = p.read("RELAY");
            let _ = p.child.wait();
            v
        });
        (recv, send, rs)
    } else {
        let mut args = s(&["tls-send", "--bind", &format!("{host}:0")]);
        args.extend(common.clone());
        args.extend(tcp_only.clone());
        let mut sd = Proc::start(&args, &pids);
        let cert = sd.read("CERT");
        let mut args = s(&[
            "tls-recv",
            "--connect",
            cert["addr"].as_str().unwrap(),
            "--cert",
            cert["der"].as_str().unwrap(),
        ]);
        args.extend(common);
        args.extend(tcp_only);
        let mut r = Proc::start(&args, &pids);
        let recv = r.read("RESULT");
        r.close_and_wait();
        let send = sd.read("RESULT");
        sd.close_and_wait();
        (recv, send, None)
    };
    let mut params = serde_json::Map::new();
    for k in [
        "label",
        "kind",
        "ping-ms",
        "no-bulk",
        "delay-ms",
        "loss",
        "rate-mbit",
        "channels",
        "buf",
        "max-msg",
        "msg",
        "total",
        "max-secs",
        "mss",
    ] {
        if let Some(v) = a.get(k) {
            params.insert(k.into(), json!(v));
        }
    }
    params.insert("relay".into(), json!(relay));
    // Other work on the machine changes the numbers; keep the load with them.
    let mut load = [0f64; 3];
    unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    params.insert("load1".into(), json!(load[0]));
    params.insert("kind".into(), json!(kind));
    if kind == "dc" {
        params.insert("crypto".into(), json!(crate::dc::crypto_name()));
    }
    emit(
        "BENCH",
        json!({ "params": params, "recv": recv, "send": send, "relay": relay_stats }),
    );
}
