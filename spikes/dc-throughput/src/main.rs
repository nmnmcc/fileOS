// SPDX-License-Identifier: AGPL-3.0-only

//! Spike S2: data channel throughput. See RESULTS.md.

mod bench;
mod browser;
mod dc;
#[cfg(not(any(feature = "str0m-rust-crypto", feature = "aws-lc")))]
mod provider;
mod relay;
mod sim;
mod tls;
mod util;

use util::Args;

const HELP: &str = "dc-throughput <command> [--flag value]...

  bench     one run: --kind dc|tls [--relay --delay-ms D --loss P --rate-mbit R]
            [--channels N --buf SIZE --max-msg SIZE --msg SIZE --total SIZE --max-secs S]
  relay     --a ADDR --b ADDR [--to-a ADDR --to-b ADDR --delay-ms D --loss P]
  sim       both peers in one process on a made clock: --delay-ms D --loss P
            [--rate-mbit R --buf SIZE --max-msg SIZE --msg SIZE --total SIZE]
  serve     browser to node: --http ADDR --bind ADDR [--advertise ADDR --total SIZE --buf SIZE]
  dc-recv, dc-send, tls-send, tls-recv   used by bench

D is the delay of one way, in ms. P is the loss of one way, in percent.";

struct Logger;
static LOGGER: Logger = Logger;

impl log::Log for Logger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        eprintln!(
            "{:.3} {} {}: {}",
            t.as_secs_f64() % 1000.0,
            r.level(),
            r.target(),
            r.args()
        );
    }
    fn flush(&self) {}
}

fn main() {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = all.first() else {
        println!("{HELP}");
        return;
    };
    let a = Args::parse(&all[1..]);
    // S2_LOG=debug prints what sctp-proto and str0m log (to see RTOs).
    if let Ok(level) = std::env::var("S2_LOG") {
        log::set_logger(&LOGGER).unwrap();
        log::set_max_level(level.parse().unwrap_or(log::LevelFilter::Debug));
    }
    match cmd.as_str() {
        "bench" => bench::main(&a),
        "relay" => relay::main(&a),
        "serve" => browser::main(&a),
        "sim" => sim::main(&a),
        "dc-recv" => dc::main(
            &a,
            dc::Role::Recv {
                channels: a.size("channels", 1),
            },
        ),
        "dc-send" => dc::main(&a, dc::Role::Send),
        "tls-send" => tls::send(&a),
        "tls-recv" => tls::recv(&a),
        _ => println!("{HELP}"),
    }
}
