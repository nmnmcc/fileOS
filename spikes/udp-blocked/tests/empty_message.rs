// SPDX-License-Identifier: AGPL-3.0-only

//! Found by the S5 random loop: after an empty message on a data channel,
//! no later message arrives. These tests show it with two str0m peers. The
//! two that fail are ignored: run them with `-- --ignored`.

use std::time::Duration;

use s5::pair::Pair;
use s5::peer::Out;
use s5::provider::provider;

/// Sends `first`, then "after", and gives back what B got (and if each
/// write was taken).
fn run(binary: bool, first: &[u8]) -> (Vec<Vec<u8>>, bool, bool) {
    let mut p = Pair::connect(provider(), provider()).expect("connect");
    let cid = p.cid_a;
    let w1 = p.a.send(cid, binary, first);
    let w2 = p.a.send(cid, binary, b"after");
    let mut got = Vec::new();
    for _ in 0..200 {
        // Pair::exchange counts bytes only; here we want the messages.
        loop {
            let mut moved = false;
            while let Some(o) = p.a.poll() {
                if let Out::Transmit {
                    proto,
                    from,
                    to,
                    bytes,
                } = o
                {
                    p.b.receive(p.now, proto, from, to, &bytes);
                    moved = true;
                }
            }
            while let Some(o) = p.b.poll() {
                match o {
                    Out::Transmit {
                        proto,
                        from,
                        to,
                        bytes,
                    } => {
                        p.a.receive(p.now, proto, from, to, &bytes);
                        moved = true;
                    }
                    Out::Data { data, .. } => got.push(data),
                    _ => {}
                }
            }
            if !moved {
                break;
            }
        }
        if got.iter().any(|m| m == b"after") {
            break;
        }
        p.tick(Duration::from_millis(50));
    }
    (got, w1, w2)
}

#[test]
fn a_message_after_a_non_empty_one_arrives() {
    let (got, _, _) = run(true, b"x");
    assert_eq!(got, vec![b"x".to_vec(), b"after".to_vec()]);
}

#[test]
#[ignore = "fails: the str0m/sctp-proto bug this spike found (see RESULTS.md)"]
fn a_message_after_an_empty_binary_one_arrives() {
    let (got, w1, w2) = run(true, b"");
    assert!(
        got.iter().any(|m| m == b"after"),
        "B got {got:?}; write of empty: {w1}, write of 'after': {w2}"
    );
}

#[test]
#[ignore = "fails: the str0m/sctp-proto bug this spike found (see RESULTS.md)"]
fn a_message_after_an_empty_text_one_arrives() {
    let (got, w1, w2) = run(false, b"");
    assert!(
        got.iter().any(|m| m == b"after"),
        "B got {got:?}; write of empty: {w1}, write of 'after': {w2}"
    );
}
