// SPDX-License-Identifier: AGPL-3.0-only

//! The ops of fileos-web, called as `fos_call` calls them, on the machine
//! itself. `web/test/wasm.test.ts` calls the same ops in the built module.

use fileos_core::{Bytes, SecretKey};
use fileos_id::NodeCert;
use fileos_id::address::AddressRecord;
use fileos_id::fingerprint::{FingerprintProof, to_sdp};
use fileos_id::rendezvous::{PERIOD, Record, SignalPayload, period};
use fileos_web::cbor::Value;
use fileos_web::{
    CONTROL_DECODE, CONTROL_ENCODE, HELLO_BYTES, PROOF_CHECK, RECORD_OPEN, WIRE_DECODE,
    WIRE_ENCODE, call,
};
use fileos_wire::{Control, Frame, Kind, Line, Proof};

const OPS: [u32; 7] = [
    WIRE_ENCODE,
    WIRE_DECODE,
    CONTROL_ENCODE,
    CONTROL_DECODE,
    HELLO_BYTES,
    PROOF_CHECK,
    RECORD_OPEN,
];

/// Calls `op`, and checks that the answer is CBOR with `ok` or `err`.
fn answer(op: u32, input: &Value) -> Result<Value, String> {
    answer_bytes(op, &input.encode())
}

fn answer_bytes(op: u32, input: &[u8]) -> Result<Value, String> {
    let bytes = call(op, input);
    let Value::Map(mut pairs) = Value::decode(&bytes).expect("the answer is CBOR") else {
        panic!("the answer is not a map");
    };
    assert_eq!(pairs.len(), 1, "the answer has one key");
    match pairs.pop().unwrap() {
        (key, value) if key == "ok" => Ok(value),
        (key, Value::Text(why)) if key == "err" => Err(why),
        other => panic!("the answer is not ok or err: {other:?}"),
    }
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

const NOW: u64 = 1_800_000_000_000;

fn sdp(sha256: &[u8; 32], ufrag: &str) -> String {
    format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
         m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
         a=ice-ufrag:{ufrag}\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n\
         a=fingerprint:{}\r\na=setup:passive\r\n",
        to_sdp(sha256)
    )
}

fn answer_payload(key: &SecretKey) -> Vec<u8> {
    let sha256 = [7; 32];
    let proof = FingerprintProof::sign(key, sha256, Some("abcd".into()), NOW + 60_000).unwrap();
    SignalPayload::Answer {
        sdp: sdp(&sha256, "abcd"),
        proof,
    }
    .to_bytes()
}

/// A record of a node of `did`, with the time and period to open it.
fn record(did: &str) -> (Record, SecretKey) {
    let identity = SecretKey::from_seed(&[1; 32]);
    let node = SecretKey::from_seed(&[2; 32]);
    let address = AddressRecord::sign(
        &node,
        vec!["/ip4/192.0.2.1/tcp/1".into()],
        3,
        NOW + PERIOD / 2,
    )
    .unwrap();
    let cert = NodeCert::sign(did, &identity, node.public()).to_bytes();
    let record = Record::seal(did, period(NOW), &node, &cert, &address, &[]).unwrap();
    (record, node)
}

/// A good input for every op.
fn good_inputs() -> Vec<(u32, Value)> {
    let did = "did:fileos:abc";
    let key = SecretKey::from_seed(&[4; 32]);
    let (record, _) = record(did);
    let frame = Value::map([("Body", b(b"hello"))]);
    vec![
        (WIRE_ENCODE, frame),
        (WIRE_DECODE, b(&[4])),
        (
            CONTROL_ENCODE,
            Value::map([(
                "Close",
                Value::map([
                    ("code", Value::Uint(0)),
                    ("reason", Value::Text("done".into())),
                ]),
            )]),
        ),
        (CONTROL_DECODE, b(&[3])),
        (
            HELLO_BYTES,
            Value::map([
                ("kind", Value::Uint(2)),
                ("local", b(&[1; 32])),
                ("remote", b(&[2; 32])),
                ("challenge", b(&[3; 32])),
            ]),
        ),
        (
            PROOF_CHECK,
            Value::map([
                ("payload", b(&answer_payload(&key))),
                ("now", Value::Uint(NOW)),
            ]),
        ),
        (
            RECORD_OPEN,
            Value::map([
                ("record", b(&record.to_bytes())),
                ("did", Value::Text(did.into())),
                ("period", Value::Uint(period(NOW))),
                ("now", Value::Uint(NOW)),
            ]),
        ),
    ]
}

#[test]
fn every_op_answers_cbor_and_a_bad_op_is_an_error() {
    let inputs = good_inputs();
    assert_eq!(
        inputs.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
        OPS,
        "a good input for every op"
    );
    for (op, input) in &inputs {
        answer(*op, input).unwrap_or_else(|why| panic!("op {op}: {why}"));
        // The same op with input of another form is an error, not a panic.
        for other in [
            Value::Null,
            Value::Uint(1),
            Value::Text("End".into()),
            Value::Array(vec![]),
            Value::map([]),
        ] {
            if (*op, &other) == (WIRE_ENCODE, &Value::Text("End".into())) {
                continue;
            }
            answer(*op, &other).expect_err(&format!("op {op} with {other:?}"));
        }
        answer_bytes(*op, &[]).expect_err("no input");
        answer_bytes(*op, &[0xff]).expect_err("input that is not CBOR");
    }
    for op in [0, 8, 9, 100, u32::MAX] {
        assert_eq!(
            answer(op, &Value::Null),
            Err(format!("no op has the number {op}"))
        );
    }
}

#[test]
fn frames_and_control_messages_go_both_ways() {
    let frame = Frame::Head {
        method: "GET".into(),
        target: "/photos?page=2".into(),
        service: Some("immich".into()),
        headers: vec![("Accept".into(), b"*/*".to_vec())],
    };
    let mut bytes = Vec::new();
    frame.encode(&mut bytes).unwrap();
    let value = answer(WIRE_DECODE, &b(&bytes)).unwrap();
    assert_eq!(
        value,
        Value::map([(
            "Head",
            Value::map([
                ("method", Value::Text("GET".into())),
                ("target", Value::Text("/photos?page=2".into())),
                ("service", Value::Text("immich".into())),
                (
                    "headers",
                    Value::Array(vec![Value::Array(vec![
                        Value::Text("Accept".into()),
                        b(b"*/*")
                    ])])
                ),
            ])
        )])
    );
    assert_eq!(answer(WIRE_ENCODE, &value).unwrap(), b(&bytes));
    // The rules of fileos-wire hold on the way in.
    let too_big = Value::map([("Body", Value::Bytes(vec![0; 16 * 1024 + 1]))]);
    assert_eq!(
        answer(WIRE_ENCODE, &too_big),
        Err("a body frame has 16385 bytes, but at most 16384 may be sent".into())
    );
    assert_eq!(
        answer(WIRE_DECODE, &b(&[0x7f])),
        Err("no kind of message has the number 127".into())
    );

    let key = SecretKey::from_seed(&[5; 32]);
    let line = Line {
        local: [1; 32],
        remote: [2; 32],
    };
    let message = Control::Hello(Some(Proof::node(&key, &line, &[3; 32])));
    let mut bytes = Vec::new();
    message.encode(&mut bytes).unwrap();
    let value = answer(CONTROL_DECODE, &b(&bytes)).unwrap();
    assert_eq!(answer(CONTROL_ENCODE, &value).unwrap(), b(&bytes));
    for message in [
        Value::map([("Hello", Value::Null)]),
        Value::Text("Welcome".into()),
        Value::map([("Challenge", b(&[9; 32]))]),
    ] {
        let bytes = answer(CONTROL_ENCODE, &message).unwrap();
        assert_eq!(answer(CONTROL_DECODE, &bytes).unwrap(), message);
    }
    // Only one form of each: no "End" as a map, no "Welcome" with a value.
    answer(WIRE_ENCODE, &Value::map([("End", Value::Null)])).unwrap_err();
    answer(CONTROL_ENCODE, &Value::map([("Welcome", Value::Null)])).unwrap_err();
    answer(CONTROL_ENCODE, &Value::Text("Hello".into())).unwrap_err();
}

#[test]
fn wasm_hello_bytes_match_the_rust_line() {
    let line = Line {
        local: [0x11; 32],
        remote: [0x22; 32],
    };
    let challenge = [0x33; 32];
    let device = SecretKey::from_seed(&[0x44; 32]);
    for (number, kind) in [(1, Kind::Node), (2, Kind::Device), (3, Kind::Session)] {
        let value = answer(
            HELLO_BYTES,
            &Value::map([
                ("kind", Value::Uint(number)),
                ("local", b(&line.local)),
                ("remote", b(&line.remote)),
                ("challenge", b(&challenge)),
            ]),
        )
        .unwrap();
        assert_eq!(
            value.get("to_sign"),
            Some(&b(&line.to_sign(kind, &challenge)))
        );
        assert_eq!(
            value.get("to_check"),
            Some(&b(&line.to_check(kind, &challenge)))
        );
        // A page that signs `to_sign` with its device key makes a hello that
        // the other end takes.
        if kind == Kind::Device {
            let Some(Value::Bytes(to_sign)) = value.get("to_sign") else {
                panic!("no bytes to sign");
            };
            let proof = Proof::Device {
                key: device.public(),
                sig: device.sign(to_sign),
            };
            let other = Line {
                local: line.remote,
                remote: line.local,
            };
            assert_eq!(
                proof.check_key(&other, &challenge).unwrap(),
                device.public()
            );
        }
    }
    for bad in [
        ("kind", Value::Uint(4)),
        ("kind", Value::Uint(0)),
        ("local", b(&[1; 31])),
        ("challenge", Value::Text("x".into())),
    ] {
        let mut pairs = vec![
            ("kind".to_owned(), Value::Uint(1)),
            ("local".to_owned(), b(&line.local)),
            ("remote".to_owned(), b(&line.remote)),
            ("challenge".to_owned(), b(&challenge)),
        ];
        for pair in &mut pairs {
            if pair.0 == bad.0 {
                pair.1 = bad.1.clone();
            }
        }
        answer(HELLO_BYTES, &Value::Map(pairs)).expect_err(&format!("{bad:?}"));
    }
}

#[test]
fn a_fingerprint_proof_is_checked_with_the_time_and_node_given() {
    let key = SecretKey::from_seed(&[6; 32]);
    let other = SecretKey::from_seed(&[7; 32]).public();
    let payload = answer_payload(&key);
    let input = |now: u64, node: Option<&[u8]>| {
        Value::map([
            ("payload", b(&payload)),
            ("now", Value::Uint(now)),
            ("node", node.map_or(Value::Null, b)),
        ])
    };
    let value = answer(PROOF_CHECK, &input(NOW, Some(&key.public().0))).unwrap();
    assert_eq!(value.get("node"), Some(&b(&key.public().0)));
    assert_eq!(value.get("kind"), Some(&Value::Text("Answer".into())));
    answer(PROOF_CHECK, &input(NOW, Some(&other.0))).unwrap_err();
    answer(PROOF_CHECK, &input(NOW + 60_000, None)).unwrap_err();

    // A proof by itself, with and without an SDP.
    let sha256 = [8; 32];
    let proof = FingerprintProof::sign(&key, sha256, None, NOW + 1000).unwrap();
    let alone = |node: &[u8], sdp: Value| {
        Value::map([
            ("proof", b(&fileos_core::encode(&proof))),
            ("node", b(node)),
            ("now", Value::Uint(NOW)),
            ("sdp", sdp),
        ])
    };
    let value = answer(PROOF_CHECK, &alone(&key.public().0, Value::Null)).unwrap();
    assert_eq!(value.get("sha256"), Some(&b(&sha256)));
    assert_eq!(value.get("ufrag"), Some(&Value::Null));
    answer(
        PROOF_CHECK,
        &alone(&key.public().0, Value::Text(sdp(&sha256, "wxyz"))),
    )
    .unwrap();
    answer(
        PROOF_CHECK,
        &alone(&key.public().0, Value::Text(sdp(&[9; 32], "wxyz"))),
    )
    .unwrap_err();
    answer(PROOF_CHECK, &alone(&other.0, Value::Null)).unwrap_err();
    // Not both, and not neither.
    answer(
        PROOF_CHECK,
        &Value::map([
            ("payload", b(&payload)),
            ("proof", b(&fileos_core::encode(&proof))),
            ("now", Value::Uint(NOW)),
        ]),
    )
    .unwrap_err();
    answer(PROOF_CHECK, &Value::map([("now", Value::Uint(NOW))])).unwrap_err();
    // An unknown field is an error, so a misspelled one is not lost.
    answer(
        PROOF_CHECK,
        &Value::map([
            ("payload", b(&payload)),
            ("now", Value::Uint(NOW)),
            ("nod", b(&other.0)),
        ]),
    )
    .unwrap_err();
}

#[test]
fn a_rendezvous_record_opens_with_its_did_and_period_only() {
    let did = "did:fileos:abc";
    let (record, node) = record(did);
    let input = |did: &str, p: u64, now: u64| {
        Value::map([
            ("record", b(&record.to_bytes())),
            ("did", Value::Text(did.into())),
            ("period", Value::Uint(p)),
            ("now", Value::Uint(now)),
        ])
    };
    let value = answer(RECORD_OPEN, &input(did, period(NOW), NOW)).unwrap();
    assert_eq!(value.get("did"), Some(&Value::Text(did.into())));
    assert_eq!(value.get("node"), Some(&b(&node.public().0)));
    assert_eq!(value.get("seq"), Some(&Value::Uint(3)));
    assert_eq!(
        value.get("addrs"),
        Some(&Value::Array(vec![Value::Text(
            "/ip4/192.0.2.1/tcp/1".into()
        )]))
    );
    assert_eq!(value.get("ops"), Some(&Value::Array(vec![])));
    answer(RECORD_OPEN, &input("did:fileos:abd", period(NOW), NOW)).unwrap_err();
    answer(RECORD_OPEN, &input(did, period(NOW) + 1, NOW)).unwrap_err();
    answer(RECORD_OPEN, &input(did, period(NOW), NOW + PERIOD)).unwrap_err();
    let mut broken = record.clone();
    broken.sealed = Bytes(vec![0; 40]);
    let value = Value::map([
        ("record", b(&broken.to_bytes())),
        ("did", Value::Text(did.into())),
        ("period", Value::Uint(period(NOW))),
        ("now", Value::Uint(NOW)),
    ]);
    answer(RECORD_OPEN, &value).unwrap_err();
}

/// A small random number maker with a fixed seed, so a failure can be run
/// again.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A random CBOR value, with forms and names the ops look for.
    fn value(&mut self, depth: usize) -> Value {
        const NAMES: [&str; 20] = [
            "Head",
            "Status",
            "Body",
            "End",
            "Abort",
            "Credit",
            "Challenge",
            "Hello",
            "Welcome",
            "Close",
            "Node",
            "Device",
            "Session",
            "kind",
            "now",
            "node",
            "payload",
            "proof",
            "record",
            "sdp",
        ];
        let leaf = depth > 3 || self.below(3) == 0;
        match self.below(if leaf { 6 } else { 8 }) {
            0 => Value::Uint(self.next() >> self.below(64)),
            1 => Value::Neg(self.next() >> self.below(64)),
            2 => Value::Bytes((0..self.below(70)).map(|_| self.next() as u8).collect()),
            3 => Value::Text(NAMES[self.below(NAMES.len())].into()),
            4 => Value::Null,
            5 => Value::Bool(self.below(2) == 0),
            6 => Value::Array((0..self.below(4)).map(|_| self.value(depth + 1)).collect()),
            _ => {
                let mut pairs: Vec<(String, Value)> = Vec::new();
                for _ in 0..self.below(4) {
                    let key = NAMES[self.below(NAMES.len())].to_owned();
                    if pairs.iter().all(|(k, _)| *k != key) {
                        pairs.push((key, self.value(depth + 1)));
                    }
                }
                Value::Map(pairs)
            }
        }
    }
}

#[test]
fn bad_input_never_panics() {
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let goods: Vec<Vec<u8>> = good_inputs().iter().map(|(_, v)| v.encode()).collect();
    for round in 0..30_000 {
        let input = match round % 3 {
            // A good input with bytes changed or cut.
            0 => {
                let mut bytes = goods[rng.below(goods.len())].clone();
                for _ in 0..=rng.below(3) {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
                let len = bytes.len();
                bytes.truncate(len - rng.below(len.min(8)));
                bytes
            }
            // Random bytes.
            1 => (0..rng.below(200)).map(|_| rng.next() as u8).collect(),
            // Good CBOR of random forms.
            _ => rng.value(0).encode(),
        };
        for op in 0..=8 {
            // `answer` checks that the answer is { ok } or { err }.
            let _ = answer_bytes(op, &input);
        }
    }
    // Deep, long and huge inputs.
    let deep = vec![0x81; 100_000];
    for op in OPS {
        answer_bytes(op, &deep).unwrap_err();
        answer_bytes(op, &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap_err();
        answer_bytes(op, &[0x5b, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap_err();
        answer(op, &Value::Bytes(vec![0x41; 1 << 20])).unwrap_err();
    }
}
