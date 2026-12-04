// SPDX-License-Identifier: AGPL-3.0-only

//! The ops: what `fos_call` can do. Each takes a CBOR value and gives one,
//! or an error as text.

use fileos_core::{PublicKey, Signature};
use fileos_id::fingerprint::FingerprintProof;
use fileos_id::rendezvous::{MAX_RECORD_BYTES, MAX_SIGNAL_BYTES, Record, SignalPayload};
use fileos_wire::{Control, Frame, Kind, Line, Proof};

use crate::cbor::Value;

/// A frame of an exchange to its bytes (`fileos_wire::Frame::encode`).
pub const WIRE_ENCODE: u32 = 1;
/// Bytes to a frame of an exchange (`fileos_wire::Frame::decode`).
pub const WIRE_DECODE: u32 = 2;
/// A message of channel 0 to its bytes (`fileos_wire::Control::encode`).
pub const CONTROL_ENCODE: u32 = 3;
/// Bytes to a message of channel 0 (`fileos_wire::Control::decode`).
pub const CONTROL_DECODE: u32 = 4;
/// The bytes a hello signs and checks (`fileos_wire::Line::to_sign` and
/// `to_check`), so the page signs its hello with its own `WebCrypto` key.
pub const HELLO_BYTES: u32 = 5;
/// Checks the fingerprint proof of a node: in a signal payload
/// (`SignalPayload::check`), or by itself (`FingerprintProof::check`).
pub const PROOF_CHECK: u32 = 6;
/// Opens a rendezvous record (`fileos_id::rendezvous::Record::open`).
pub const RECORD_OPEN: u32 = 7;

type Answer = Result<Value, String>;

/// Runs `op` with the CBOR `input`, and gives the CBOR answer:
/// `{ "ok": value }` or `{ "err": text }`. This is `fos_call` for Rust.
pub fn call(op: u32, input: &[u8]) -> Vec<u8> {
    match run(op, input) {
        Ok(value) => Value::map([("ok", value)]),
        Err(why) => Value::map([("err", Value::Text(why))]),
    }
    .encode()
}

fn run(op: u32, input: &[u8]) -> Answer {
    let op: fn(&Value) -> Answer = match op {
        WIRE_ENCODE => wire_encode,
        WIRE_DECODE => wire_decode,
        CONTROL_ENCODE => control_encode,
        CONTROL_DECODE => control_decode,
        HELLO_BYTES => hello_bytes,
        PROOF_CHECK => proof_check,
        RECORD_OPEN => record_open,
        _ => return Err(format!("no op has the number {op}")),
    };
    let input = Value::decode(input).map_err(|why| format!("the input is not good CBOR: {why}"))?;
    op(&input)
}

// Reading the input.

/// The fields of a map, when it has no other keys than `known`.
fn fields<'a>(
    value: &'a Value,
    what: &str,
    known: &[&str],
) -> Result<&'a [(String, Value)], String> {
    let Value::Map(pairs) = value else {
        return Err(format!("{what} is not a map"));
    };
    if let Some((key, _)) = pairs.iter().find(|(k, _)| !known.contains(&k.as_str())) {
        return Err(format!("{what} has a field {key:?} that is not known"));
    }
    Ok(pairs)
}

/// The value of `key`, with `null` as no value.
fn field<'a>(pairs: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .filter(|v| **v != Value::Null)
}

fn need<'a>(pairs: &'a [(String, Value)], key: &str, what: &str) -> Result<&'a Value, String> {
    field(pairs, key).ok_or_else(|| format!("{what} has no {key:?}"))
}

fn uint(value: &Value, what: &str) -> Result<u64, String> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => Err(format!("{what} is not a number from 0 up")),
    }
}

fn small<T: TryFrom<u64>>(value: &Value, what: &str) -> Result<T, String> {
    T::try_from(uint(value, what)?).map_err(|_too_big| format!("{what} is too big"))
}

fn text<'a>(value: &'a Value, what: &str) -> Result<&'a str, String> {
    match value {
        Value::Text(text) => Ok(text),
        _ => Err(format!("{what} is not text")),
    }
}

fn bytes<'a>(value: &'a Value, what: &str) -> Result<&'a [u8], String> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(format!("{what} is not a byte string")),
    }
}

fn array<const N: usize>(value: &Value, what: &str) -> Result<[u8; N], String> {
    bytes(value, what)?
        .try_into()
        .map_err(|_wrong_length| format!("{what} is not {N} bytes"))
}

/// A value of the form `{ "Name": inner }`, or a name as text for a kind
/// with nothing in it.
fn tagged<'a>(value: &'a Value, what: &str) -> Result<(&'a str, &'a Value), String> {
    match value {
        Value::Text(name) => Ok((name, &Value::Null)),
        Value::Map(pairs) if pairs.len() == 1 => Ok((&pairs[0].0, &pairs[0].1)),
        _ => Err(format!("{what} is not a map with one key, or a name")),
    }
}

fn opt_text(text: Option<&str>) -> Value {
    text.map_or(Value::Null, |t| Value::Text(t.to_owned()))
}

// Frames.

fn headers_value(headers: &[(String, Vec<u8>)]) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|(name, value)| {
                Value::Array(vec![Value::Text(name.clone()), Value::Bytes(value.clone())])
            })
            .collect(),
    )
}

fn headers_from(value: &Value) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Value::Array(items) = value else {
        return Err("the headers are not an array".into());
    };
    items
        .iter()
        .map(|item| match item {
            Value::Array(pair) if pair.len() == 2 => Ok((
                text(&pair[0], "a header name")?.to_owned(),
                bytes(&pair[1], "a header value")?.to_vec(),
            )),
            _ => Err("a header is not a pair of a name and a value".into()),
        })
        .collect()
}

fn frame_value(frame: &Frame) -> Answer {
    Ok(match frame {
        Frame::Head {
            method,
            target,
            service,
            headers,
        } => Value::map([(
            "Head",
            Value::map([
                ("method", Value::Text(method.clone())),
                ("target", Value::Text(target.clone())),
                ("service", opt_text(service.as_deref())),
                ("headers", headers_value(headers)),
            ]),
        )]),
        Frame::Status {
            code,
            reason,
            headers,
        } => Value::map([(
            "Status",
            Value::map([
                ("code", Value::Uint(u64::from(*code))),
                ("reason", Value::Text(reason.clone())),
                ("headers", headers_value(headers)),
            ]),
        )]),
        Frame::Body(data) => Value::map([("Body", Value::Bytes(data.clone()))]),
        Frame::End => Value::Text("End".into()),
        Frame::Abort { code } => Value::map([(
            "Abort",
            Value::map([("code", Value::Uint(u64::from(*code)))]),
        )]),
        Frame::Credit(bytes) => Value::map([("Credit", Value::Uint(u64::from(*bytes)))]),
        _ => return Err("a kind of frame that fileos-web does not know yet".into()),
    })
}

fn frame_from(value: &Value) -> Result<Frame, String> {
    let (kind, inner) = tagged(value, "the frame")?;
    Ok(match kind {
        "Head" => {
            let f = fields(inner, "a Head", &["method", "target", "service", "headers"])?;
            Frame::Head {
                method: text(need(f, "method", "a Head")?, "the method")?.to_owned(),
                target: text(need(f, "target", "a Head")?, "the target")?.to_owned(),
                service: field(f, "service")
                    .map(|s| text(s, "the service").map(str::to_owned))
                    .transpose()?,
                headers: headers_from(need(f, "headers", "a Head")?)?,
            }
        }
        "Status" => {
            let f = fields(inner, "a Status", &["code", "reason", "headers"])?;
            Frame::Status {
                code: small(need(f, "code", "a Status")?, "the status code")?,
                reason: text(need(f, "reason", "a Status")?, "the reason")?.to_owned(),
                headers: headers_from(need(f, "headers", "a Status")?)?,
            }
        }
        "Body" => Frame::Body(bytes(inner, "a Body")?.to_vec()),
        "End" if *inner == Value::Null && matches!(value, Value::Text(_)) => Frame::End,
        "Abort" => {
            let f = fields(inner, "an Abort", &["code"])?;
            Frame::Abort {
                code: small(need(f, "code", "an Abort")?, "the abort code")?,
            }
        }
        "Credit" => Frame::Credit(small(inner, "the credit")?),
        _ => return Err(format!("no frame is called {kind:?}")),
    })
}

fn wire_encode(input: &Value) -> Answer {
    let frame = frame_from(input)?;
    let mut out = Vec::new();
    frame.encode(&mut out).map_err(|e| e.to_string())?;
    Ok(Value::Bytes(out))
}

fn wire_decode(input: &Value) -> Answer {
    let frame = Frame::decode(bytes(input, "the input")?).map_err(|e| e.to_string())?;
    frame_value(&frame)
}

// Messages of channel 0.

fn key_proof(inner: &Value, what: &str) -> Result<(PublicKey, Signature), String> {
    let f = fields(inner, what, &["key", "sig"])?;
    Ok((
        PublicKey(array(need(f, "key", what)?, "the key")?),
        Signature(array(need(f, "sig", what)?, "the signature")?),
    ))
}

fn proof_value(proof: &Proof) -> Answer {
    let pair = |key: &PublicKey, sig: &Signature| {
        Value::map([
            ("key", Value::Bytes(key.0.to_vec())),
            ("sig", Value::Bytes(sig.0.to_vec())),
        ])
    };
    Ok(match proof {
        Proof::Node { key, sig } => Value::map([("Node", pair(key, sig))]),
        Proof::Device { key, sig } => Value::map([("Device", pair(key, sig))]),
        Proof::Session { token, jwk, sig } => Value::map([(
            "Session",
            Value::map([
                ("token", Value::Text(token.clone())),
                ("jwk", Value::Text(jwk.clone())),
                ("sig", Value::Bytes(sig.clone())),
            ]),
        )]),
        _ => return Err("a kind of proof that fileos-web does not know yet".into()),
    })
}

fn proof_from(value: &Value) -> Result<Proof, String> {
    let (kind, inner) = tagged(value, "the proof")?;
    Ok(match kind {
        "Node" => {
            let (key, sig) = key_proof(inner, "a Node proof")?;
            Proof::Node { key, sig }
        }
        "Device" => {
            let (key, sig) = key_proof(inner, "a Device proof")?;
            Proof::Device { key, sig }
        }
        "Session" => {
            let what = "a Session proof";
            let f = fields(inner, what, &["token", "jwk", "sig"])?;
            Proof::Session {
                token: text(need(f, "token", what)?, "the token")?.to_owned(),
                jwk: text(need(f, "jwk", what)?, "the JWK")?.to_owned(),
                sig: bytes(need(f, "sig", what)?, "the signature")?.to_vec(),
            }
        }
        _ => return Err(format!("no proof is called {kind:?}")),
    })
}

fn control_value(message: &Control) -> Answer {
    Ok(match message {
        Control::Challenge(nonce) => Value::map([("Challenge", Value::Bytes(nonce.to_vec()))]),
        Control::Hello(None) => Value::map([("Hello", Value::Null)]),
        Control::Hello(Some(proof)) => Value::map([("Hello", proof_value(proof)?)]),
        Control::Welcome => Value::Text("Welcome".into()),
        Control::Close { code, reason } => Value::map([(
            "Close",
            Value::map([
                ("code", Value::Uint(u64::from(*code))),
                ("reason", Value::Text(reason.clone())),
            ]),
        )]),
        _ => return Err("a kind of control message that fileos-web does not know yet".into()),
    })
}

fn control_from(value: &Value) -> Result<Control, String> {
    let (kind, inner) = tagged(value, "the message")?;
    Ok(match kind {
        "Challenge" => Control::Challenge(array(inner, "the challenge")?),
        "Hello" if matches!(value, Value::Map(_)) => match inner {
            Value::Null => Control::Hello(None),
            proof => Control::Hello(Some(proof_from(proof)?)),
        },
        "Welcome" if matches!(value, Value::Text(_)) => Control::Welcome,
        "Close" => {
            let f = fields(inner, "a Close", &["code", "reason"])?;
            Control::Close {
                code: small(need(f, "code", "a Close")?, "the close code")?,
                reason: text(need(f, "reason", "a Close")?, "the reason")?.to_owned(),
            }
        }
        _ => return Err(format!("no control message is called {kind:?}")),
    })
}

fn control_encode(input: &Value) -> Answer {
    let message = control_from(input)?;
    let mut out = Vec::new();
    message.encode(&mut out).map_err(|e| e.to_string())?;
    Ok(Value::Bytes(out))
}

fn control_decode(input: &Value) -> Answer {
    let message = Control::decode(bytes(input, "the input")?).map_err(|e| e.to_string())?;
    control_value(&message)
}

// The hello.

fn hello_bytes(input: &Value) -> Answer {
    let what = "the input";
    let f = fields(input, what, &["kind", "local", "remote", "challenge"])?;
    let kind = match uint(need(f, "kind", what)?, "the kind")? {
        1 => Kind::Node,
        2 => Kind::Device,
        3 => Kind::Session,
        n => return Err(format!("no kind of hello has the number {n}")),
    };
    let line = Line {
        local: array(need(f, "local", what)?, "the local fingerprint")?,
        remote: array(need(f, "remote", what)?, "the remote fingerprint")?,
    };
    let challenge = array(need(f, "challenge", what)?, "the challenge")?;
    Ok(Value::map([
        ("to_sign", Value::Bytes(line.to_sign(kind, &challenge))),
        ("to_check", Value::Bytes(line.to_check(kind, &challenge))),
    ]))
}

// Proofs and records of fileos-id.

fn proof_check(input: &Value) -> Answer {
    let what = "the input";
    let f = fields(input, what, &["payload", "proof", "now", "node", "sdp"])?;
    let now = uint(need(f, "now", what)?, "now")?;
    let node = field(f, "node")
        .map(|n| array(n, "the node").map(PublicKey))
        .transpose()?;
    match (field(f, "payload"), field(f, "proof")) {
        (Some(payload), None) => {
            if field(f, "sdp").is_some() {
                return Err("a payload has its own SDP: give no \"sdp\"".into());
            }
            let payload = SignalPayload::from_bytes(bytes(payload, "the payload")?)
                .map_err(|e| e.to_string())?;
            let proved = payload.check(now).map_err(|e| e.to_string())?;
            if node.is_some() && node != proved {
                return Err("the payload does not prove the node that was asked for".into());
            }
            let (kind, sdp) = match &payload {
                SignalPayload::Offer { sdp, .. } => ("Offer", Some(sdp.as_str())),
                SignalPayload::Answer { sdp, .. } => ("Answer", Some(sdp.as_str())),
                SignalPayload::Candidate(_) => ("Candidate", None),
                SignalPayload::Ice { .. } => ("Ice", None),
            };
            Ok(Value::map([
                (
                    "node",
                    proved.map_or(Value::Null, |n| Value::Bytes(n.0.to_vec())),
                ),
                ("kind", Value::Text(kind.into())),
                ("sdp", opt_text(sdp)),
            ]))
        }
        (None, Some(proof)) => {
            let node = node.ok_or("a proof is checked against a node: give \"node\"")?;
            let proof = bytes(proof, "the proof")?;
            if proof.len() > MAX_SIGNAL_BYTES {
                return Err(format!("a proof has at most {MAX_SIGNAL_BYTES} bytes"));
            }
            let proof: FingerprintProof = fileos_core::decode(proof).map_err(|e| e.to_string())?;
            proof.check(&node, now).map_err(|e| e.to_string())?;
            if let Some(sdp) = field(f, "sdp") {
                proof
                    .check_sdp(text(sdp, "the SDP")?)
                    .map_err(|e| e.to_string())?;
            }
            Ok(Value::map([
                ("node", Value::Bytes(proof.node.0.to_vec())),
                ("sha256", Value::Bytes(proof.sha256.to_vec())),
                ("ufrag", opt_text(proof.ufrag.as_deref())),
                ("expires", Value::Uint(proof.expires)),
            ]))
        }
        _ => Err("give \"payload\" or \"proof\", and not both".into()),
    }
}

fn record_open(input: &Value) -> Answer {
    let what = "the input";
    let f = fields(input, what, &["record", "did", "period", "now"])?;
    let record = bytes(need(f, "record", what)?, "the record")?;
    if record.len() > MAX_RECORD_BYTES {
        return Err(format!(
            "a rendezvous record has at most {MAX_RECORD_BYTES} bytes"
        ));
    }
    let record: Record = fileos_core::decode(record).map_err(|e| e.to_string())?;
    let did = text(need(f, "did", what)?, "the DID")?;
    let period = uint(need(f, "period", what)?, "the period")?;
    let now = uint(need(f, "now", what)?, "now")?;
    let opened = record.open(did, period, now).map_err(|e| e.to_string())?;
    Ok(Value::map([
        ("did", Value::Text(opened.cert.did.clone())),
        ("node", Value::Bytes(record.node.0.to_vec())),
        ("seq", Value::Uint(record.seq)),
        ("expires", Value::Uint(record.expires)),
        (
            "addrs",
            Value::Array(
                opened
                    .address
                    .addrs
                    .iter()
                    .map(|a| Value::Text(a.clone()))
                    .collect(),
            ),
        ),
        ("cert", Value::Bytes(opened.cert.to_bytes())),
        ("address", Value::Bytes(opened.address.to_bytes())),
        (
            "ops",
            Value::Array(
                opened
                    .ops
                    .iter()
                    .map(|op| Value::Bytes(op.to_bytes()))
                    .collect(),
            ),
        ),
    ]))
}
