// SPDX-License-Identifier: AGPL-3.0-only

//! Runs one saved input through a fuzz body: s5repro <target> <file>.
//! Set S5_TRACE=1 to print each operation of the datagram target.

fn main() {
    let mut a = std::env::args().skip(1);
    let target = a.next().expect("target");
    let data = std::fs::read(a.next().expect("file")).unwrap();
    match target.as_str() {
        "datagram" => println!("{:?}", s5::fuzzing::datagram(&data)),
        "sdp_offer" => s5::fuzzing::sdp_offer(&data),
        "channel_data" => s5::fuzzing::channel_data(&data),
        _ => panic!("unknown target"),
    }
}
