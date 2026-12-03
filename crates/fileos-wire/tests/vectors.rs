// SPDX-License-Identifier: AGPL-3.0-only

//! The bytes in `vectors.json`, which the TypeScript twin tests against.
//!
//! The file is made by `cargo test -p fileos-wire -- --ignored write_vectors`
//! and checked in. The other tests say if the code and the file are not the
//! same.

use std::fmt::Write as _;
use std::path::PathBuf;

use fileos_core::SecretKey;
use fileos_wire::{
    CONTENT, CONTROL, Control, FIRST_EXCHANGE, Frame, Join, Kind, LAST_CHANNEL, Line, MAX_CHUNK,
    MAX_FRAME, MAX_MESSAGE, Proof, SIGNAL, Split, TREE, abort, close,
};
use serde_json::{Value, json};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn frames() -> Vec<(&'static str, Frame)> {
    vec![
        (
            "head of a GET to the kernel",
            Frame::Head {
                method: "GET".into(),
                target: "/api/files?dir=home".into(),
                service: None,
                headers: vec![("Accept".into(), b"application/json".to_vec())],
            },
        ),
        (
            "head of a POST to an outside service",
            Frame::Head {
                method: "POST".into(),
                target: "/api/assets".into(),
                service: Some("immich".into()),
                headers: vec![
                    ("Content-Type".into(), b"image/jpeg".to_vec()),
                    ("Content-Length".into(), b"5".to_vec()),
                    ("X-Bytes".into(), vec![0x80, 0xff, b' ', b'\t']),
                ],
            },
        ),
        (
            "status with two cookies",
            Frame::Status {
                code: 200,
                reason: "OK".into(),
                headers: vec![
                    ("Set-Cookie".into(), b"a=1; Path=/".to_vec()),
                    ("Set-Cookie".into(), b"b=2; HttpOnly".to_vec()),
                ],
            },
        ),
        (
            "status with no headers",
            Frame::Status {
                code: 404,
                reason: String::new(),
                headers: vec![],
            },
        ),
        ("body", Frame::Body(b"hello".to_vec())),
        ("empty body", Frame::Body(vec![])),
        ("end", Frame::End),
        (
            "abort",
            Frame::Abort {
                code: abort::CANCELLED,
            },
        ),
        ("credit", Frame::Credit(1024 * 1024)),
    ]
}

fn frame_json(frame: &Frame) -> Value {
    let headers = |headers: &[(String, Vec<u8>)]| -> Value {
        headers
            .iter()
            .map(|(name, value)| json!([name, hex(value)]))
            .collect()
    };
    match frame {
        Frame::Head {
            method,
            target,
            service,
            headers: h,
        } => {
            json!({"Head": {"method": method, "target": target, "service": service, "headers": headers(h)}})
        }
        Frame::Status {
            code,
            reason,
            headers: h,
        } => json!({"Status": {"code": code, "reason": reason, "headers": headers(h)}}),
        Frame::Body(data) => json!({"Body": hex(data)}),
        Frame::End => json!("End"),
        Frame::Abort { code } => json!({"Abort": {"code": code}}),
        Frame::Credit(bytes) => json!({"Credit": bytes}),
        _ => unreachable!("a new frame needs a JSON form here"),
    }
}

/// The line, keys and challenge of the hello samples.
fn line() -> Line {
    Line {
        local: [0x11; 32],
        remote: [0x22; 32],
    }
}
const CHALLENGE: [u8; 32] = [0x33; 32];
const SEED: [u8; 32] = [0x44; 32];

fn controls() -> Vec<(&'static str, Control)> {
    let key = SecretKey::from_seed(&SEED);
    vec![
        ("challenge", Control::Challenge(CHALLENGE)),
        ("hello with no proof", Control::Hello(None)),
        (
            "hello of a node",
            Control::Hello(Some(Proof::node(&key, &line(), &CHALLENGE))),
        ),
        (
            "hello of a device",
            Control::Hello(Some(Proof::device(&key, &line(), &CHALLENGE))),
        ),
        (
            "hello of a session",
            Control::Hello(Some(Proof::Session {
                token: "eyJ0.c2ln".into(),
                jwk: r#"{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}"#.into(),
                sig: vec![0x55; 64],
            })),
        ),
        ("welcome", Control::Welcome),
        (
            "close",
            Control::Close {
                code: close::BAD_PROOF,
                reason: "the signature is not good".into(),
            },
        ),
    ]
}

fn control_json(message: &Control) -> Value {
    match message {
        Control::Challenge(nonce) => json!({"Challenge": hex(nonce)}),
        Control::Hello(None) => json!({"Hello": null}),
        Control::Hello(Some(Proof::Node { key, sig })) => {
            json!({"Hello": {"Node": {"key": hex(&key.0), "sig": hex(&sig.0)}}})
        }
        Control::Hello(Some(Proof::Device { key, sig })) => {
            json!({"Hello": {"Device": {"key": hex(&key.0), "sig": hex(&sig.0)}}})
        }
        Control::Hello(Some(Proof::Session { token, jwk, sig })) => {
            json!({"Hello": {"Session": {"token": token, "jwk": jwk, "sig": hex(sig)}}})
        }
        Control::Welcome => json!("Welcome"),
        Control::Close { code, reason } => json!({"Close": {"code": code, "reason": reason}}),
        _ => unreachable!("a new message needs a JSON form here"),
    }
}

fn split_samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", vec![]),
        ("small", b"tree".to_vec()),
        (
            "two pieces",
            (0..MAX_CHUNK + 3).map(|i| (i % 251) as u8).collect(),
        ),
    ]
}

/// Bytes that must be refused, with the channel they come on.
fn bad() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut long_body = vec![3];
    long_body.extend(vec![0; MAX_CHUNK + 1]);
    vec![
        ("no bytes", "exchange", vec![]),
        ("unknown kind", "exchange", vec![0x7f]),
        ("bytes after end", "exchange", vec![4, 0]),
        ("cut credit", "exchange", vec![6, 0, 0]),
        ("body over 16 KiB", "exchange", long_body),
        (
            "line break in a header value",
            "exchange",
            [&[2, 0, 200, 0, 0, 0, 1, 0, 1, b'X', 0, 3][..], b"a\nb"].concat(),
        ),
        (
            "status code under 100",
            "exchange",
            vec![2, 0, 99, 0, 0, 0, 0],
        ),
        ("cut challenge", "control", vec![1, 0]),
        ("unknown proof", "control", vec![2, 9]),
        ("empty piece with more", "piece", vec![1]),
        ("unknown piece flag", "piece", vec![2, 0]),
    ]
}

fn vectors() -> Value {
    let key = SecretKey::from_seed(&SEED);
    let encode_frame = |frame: &Frame| {
        let mut out = Vec::new();
        frame.encode(&mut out).unwrap();
        out
    };
    let encode_control = |message: &Control| {
        let mut out = Vec::new();
        message.encode(&mut out).unwrap();
        out
    };
    json!({
        "channels": {
            "CONTROL": CONTROL,
            "TREE": TREE,
            "CONTENT": CONTENT,
            "SIGNAL": SIGNAL,
            "FIRST_EXCHANGE": FIRST_EXCHANGE,
            "LAST_CHANNEL": LAST_CHANNEL,
        },
        "limits": {
            "MAX_FRAME": MAX_FRAME,
            "MAX_CHUNK": MAX_CHUNK,
            "MAX_MESSAGE": MAX_MESSAGE,
        },
        "frames": frames().iter().map(|(name, frame)| json!({
            "name": name,
            "frame": frame_json(frame),
            "hex": hex(&encode_frame(frame)),
        })).collect::<Vec<_>>(),
        "control": controls().iter().map(|(name, message)| json!({
            "name": name,
            "message": control_json(message),
            "hex": hex(&encode_control(message)),
        })).collect::<Vec<_>>(),
        "hello": {
            "local": hex(&line().local),
            "remote": hex(&line().remote),
            "challenge": hex(&CHALLENGE),
            "seed": hex(&SEED),
            "public": hex(&key.public().0),
            "to_sign": {
                "Node": hex(&line().to_sign(Kind::Node, &CHALLENGE)),
                "Device": hex(&line().to_sign(Kind::Device, &CHALLENGE)),
                "Session": hex(&line().to_sign(Kind::Session, &CHALLENGE)),
            },
        },
        "pieces": split_samples().iter().map(|(name, message)| json!({
            "name": name,
            "message": hex(message),
            "pieces": Split::new(message).unwrap().map(|p| hex(&p)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "bad": bad().iter().map(|(name, channel, bytes)| json!({
            "name": name,
            "channel": channel,
            "hex": hex(bytes),
        })).collect::<Vec<_>>(),
    })
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors.json")
}

#[test]
#[ignore = "writes vectors.json; run it after a change to the format"]
fn write_vectors() {
    let text = serde_json::to_string_pretty(&vectors()).unwrap();
    std::fs::write(path(), text + "\n").unwrap();
}

#[test]
fn every_frame_round_trips_and_matches_the_vectors() {
    for (name, frame) in frames() {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes).unwrap();
        assert_eq!(Frame::decode(&bytes).unwrap(), frame, "{name}");
    }
    for (name, message) in controls() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        assert_eq!(Control::decode(&bytes).unwrap(), message, "{name}");
    }

    let file: Value = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    assert!(
        file == vectors(),
        "vectors.json is not the same as the code. If the format changed on purpose, \
         run `cargo test -p fileos-wire -- --ignored write_vectors`"
    );

    // Read the file the way the twin does: from the bytes.
    for vector in file["frames"].as_array().unwrap() {
        let frame = Frame::decode(&unhex(vector["hex"].as_str().unwrap())).unwrap();
        assert_eq!(frame_json(&frame), vector["frame"]);
    }
    for vector in file["control"].as_array().unwrap() {
        let message = Control::decode(&unhex(vector["hex"].as_str().unwrap())).unwrap();
        assert_eq!(control_json(&message), vector["message"]);
    }
    let checker = Line {
        local: line().remote,
        remote: line().local,
    };
    for (_, message) in controls() {
        if let Control::Hello(Some(proof @ (Proof::Node { .. } | Proof::Device { .. }))) = message {
            proof.check_key(&checker, &CHALLENGE).unwrap();
        }
    }
    for vector in file["pieces"].as_array().unwrap() {
        let mut join = Join::default();
        let pieces = vector["pieces"].as_array().unwrap();
        let mut whole = None;
        for (i, piece) in pieces.iter().enumerate() {
            let out = join.push(&unhex(piece.as_str().unwrap())).unwrap();
            assert_eq!(out.is_some(), i + 1 == pieces.len());
            whole = whole.or(out);
        }
        assert_eq!(hex(&whole.unwrap()), vector["message"].as_str().unwrap());
    }
    for vector in file["bad"].as_array().unwrap() {
        let bytes = unhex(vector["hex"].as_str().unwrap());
        let refused = match vector["channel"].as_str().unwrap() {
            "exchange" => Frame::decode(&bytes).is_err(),
            "control" => Control::decode(&bytes).is_err(),
            "piece" => Join::default().push(&bytes).is_err(),
            other => panic!("no channel {other}"),
        };
        assert!(refused, "{} was taken", vector["name"]);
    }
}

#[test]
fn a_cut_frame_is_an_error_not_a_panic() {
    for (name, frame) in frames() {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes).unwrap();
        for len in 0..bytes.len() {
            let result = Frame::decode(&bytes[..len]);
            // A body is the rest of its frame, so a cut body is a shorter body.
            if matches!(frame, Frame::Body(_)) && len > 0 {
                assert!(result.is_ok(), "{name}, cut to {len}");
            } else {
                assert!(result.is_err(), "{name}, cut to {len}");
            }
        }
    }
    for (name, message) in controls() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        for len in 0..bytes.len() {
            assert!(
                Control::decode(&bytes[..len]).is_err(),
                "{name}, cut to {len}"
            );
        }
    }

    // Changed and random bytes: errors or other frames, never a panic.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut samples: Vec<Vec<u8>> = Vec::new();
    for (_, frame) in frames() {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes).unwrap();
        samples.push(bytes);
    }
    for (_, message) in controls() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        samples.push(bytes);
    }
    let mut join = Join::new(4 * MAX_CHUNK);
    for round in 0..20_000 {
        let mut bytes = if round % 2 == 0 {
            samples[(next() as usize) % samples.len()].clone()
        } else {
            (0..next() % 200).map(|_| next() as u8).collect()
        };
        if let Some(at) = (!bytes.is_empty()).then(|| (next() as usize) % bytes.len()) {
            bytes[at] = next() as u8;
        }
        let _ = Frame::decode(&bytes);
        let _ = Control::decode(&bytes);
        let _ = join.push(&bytes);
    }
}
