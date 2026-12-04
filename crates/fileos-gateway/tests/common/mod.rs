// SPDX-License-Identifier: AGPL-3.0-only

//! What the tests of the gateway share: HTTP requests as a browser makes
//! them, and a sign-in with a passkey.

#![allow(dead_code, reason = "each test uses some of it")]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use fileos_auth::b64;
use fileos_auth::dpop::testing::Key;
use fileos_auth::webauthn::testing::Authenticator;

pub struct Answer {
    pub status: u16,
    pub headers: String,
    pub body: String,
}

/// One HTTP/1.1 request to the gateway.
pub fn http(
    port: u16,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Answer {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    // The bodies here are small; a chunked body has its sizes around it.
    Answer {
        status,
        headers: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

pub fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Adds a passkey with a setup code from the node token.
pub fn add_passkey(port: u16, token: &str, passkey: &mut Authenticator) {
    let kernel = format!("http://fileos.localhost:{port}");
    let a = http(
        port,
        "POST",
        "fileos.localhost",
        "/v0/auth/setup",
        &[("Authorization", &format!("Bearer {token}"))],
        "",
    );
    assert_eq!(a.status, 200);
    let code = a.body.trim().to_string();
    let c = json(
        &http(
            port,
            "POST",
            "fileos.localhost",
            "/setup/challenge",
            &[],
            "{}",
        )
        .body,
    );
    let challenge = c["challenge"].as_str().unwrap().to_string();
    let (client, att) = passkey.create(
        &b64::decode(&challenge).unwrap(),
        &kernel,
        "fileos.localhost",
    );
    let body = serde_json::json!({"code": code, "challenge": challenge, "client_data": b64::encode(&client), "attestation": b64::encode(&att)});
    let a = http(
        port,
        "POST",
        "fileos.localhost",
        "/setup/finish",
        &[],
        &body.to_string(),
    );
    assert_eq!(a.status, 200, "{}", a.body);
}

/// Signs in to `app` (an origin) with the passkey, with these extra
/// fields for `/authorize/finish`, and gives back the redirect URL.
pub fn authorize(
    port: u16,
    app: &str,
    passkey: &mut Authenticator,
    pkce: &str,
    extra: &serde_json::Value,
) -> String {
    let kernel = format!("http://fileos.localhost:{port}");
    let c = json(
        &http(
            port,
            "POST",
            "fileos.localhost",
            "/authorize/challenge",
            &[],
            "{}",
        )
        .body,
    );
    let challenge = c["challenge"].as_str().unwrap().to_string();
    let ans = passkey.get(
        &b64::decode(&challenge).unwrap(),
        &kernel,
        "fileos.localhost",
    );
    let mut body = serde_json::json!({
        "client_id": app, "redirect_uri": format!("{app}/callback"), "code_challenge": pkce, "state": "xyz",
        "challenge": challenge, "id": b64::encode(&passkey.id), "client_data": b64::encode(&ans.client_data),
        "auth_data": b64::encode(&ans.auth_data), "signature": b64::encode(&ans.signature),
    });
    for (k, v) in extra.as_object().into_iter().flatten() {
        body[k] = v.clone();
    }
    let a = http(
        port,
        "POST",
        "fileos.localhost",
        "/authorize/finish",
        &[],
        &body.to_string(),
    );
    assert_eq!(a.status, 200, "{}", a.body);
    json(&a.body)["redirect"].as_str().unwrap().to_string()
}

/// The code in a redirect URL.
pub fn code_of(redirect: &str) -> String {
    redirect
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string()
}

/// Changes a code for tokens at `/token`, from the app's origin, with a
/// `DPoP` proof of `browser`.
pub fn tokens(
    port: u16,
    app: &str,
    code: &str,
    verifier: &str,
    browser: &Key,
    jti: &str,
) -> Answer {
    let token_url = format!("http://fileos.localhost:{port}/token");
    let form = format!(
        "grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={app}&redirect_uri={app}/callback"
    );
    let proof = browser.proof("POST", &token_url, now(), jti, None);
    http(
        port,
        "POST",
        "fileos.localhost",
        "/token",
        &[
            ("Origin", app),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("DPoP", &proof),
        ],
        &form,
    )
}

/// The whole sign-in of `app` as OAuth 2.0: gives back the access token.
pub fn sign_in(port: u16, token: &str, app: &str, browser: &Key) -> String {
    let mut passkey = Authenticator::new();
    add_passkey(port, token, &mut passkey);
    let verifier = "v".repeat(50);
    let to = authorize(
        port,
        app,
        &mut passkey,
        &fileos_auth::pkce::challenge(&verifier),
        &serde_json::json!({}),
    );
    let a = tokens(port, app, &code_of(&to), &verifier, browser, "t1");
    assert_eq!(a.status, 200, "{}", a.body);
    json(&a.body)["access_token"].as_str().unwrap().to_string()
}
