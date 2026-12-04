// SPDX-License-Identifier: AGPL-3.0-only

//! The kernel as an OpenID Provider, end to end through the gateway: an app
//! reads the Discovery document and the JWK Set (other sites cannot), signs the person in with
//! the `openid` scope and a nonce, and checks the ID token as a Relying
//! Party does. Uses the chat app from `target/apps` (run `apps` first).

mod common;

use std::path::Path;

use common::{add_passkey, authorize, code_of, http, json, now, tokens};
use fileos_auth::dpop::testing::Key;
use fileos_auth::webauthn::testing::Authenticator;
use fileos_auth::{b64, jws};
use fileos_core::PublicKey;
use fileos_node::Node;

#[tokio::test(flavor = "multi_thread")]
async fn an_app_signs_in_with_openid_connect() {
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps");
    assert!(apps.join("Chat.app").exists(), "run `apps` first");
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    node.create("/chat").unwrap();
    let chat = node.install(&apps.join("Chat.app")).unwrap().id;
    let token = fileos_node::token(dir.path()).unwrap();
    let port = fileos_gateway::start(node.clone(), 0, token.clone())
        .await
        .unwrap();
    let kernel = format!("http://fileos.localhost:{port}");
    let app = format!("http://{chat}.localhost:{port}");
    let node_key = node.key();

    tokio::task::spawn_blocking(move || {
        // Discovery: the issuer and the endpoints, for any origin.
        let a = http(port, "GET", "fileos.localhost", "/.well-known/openid-configuration", &[("Origin", &app)], "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert!(a.headers.contains(&format!("access-control-allow-origin: {app}")));
        // Other sites cannot read Discovery or the keys: no node, port or
        // key for them to see.
        for path in ["/.well-known/openid-configuration", "/.well-known/jwks.json"] {
            let a = http(port, "GET", "fileos.localhost", path, &[("Origin", "https://tracker.example"), ("Sec-Fetch-Site", "cross-site")], "");
            assert!(!a.headers.contains("access-control-allow-origin"), "{path}: {}", a.headers);
        }
        let meta = json(&a.body);
        assert_eq!(meta["issuer"], kernel);
        assert_eq!(meta["authorization_endpoint"], format!("{kernel}/authorize"));
        assert_eq!(meta["token_endpoint"], format!("{kernel}/token"));
        assert_eq!(meta["userinfo_endpoint"], format!("{kernel}/userinfo"));
        assert_eq!(meta["id_token_signing_alg_values_supported"][0], "EdDSA");
        assert_eq!(meta["id_token_signing_alg_values_supported"][1], "ES256");
        assert_eq!(meta["response_types_supported"][0], "code");
        assert_eq!(meta["subject_types_supported"][0], "public");
        assert_eq!(meta["request_uri_parameter_supported"], false);

        // The JWK Set has the node key.
        let jwks_path = meta["jwks_uri"].as_str().unwrap().strip_prefix(&kernel).unwrap().to_string();
        let a = http(port, "GET", "fileos.localhost", &jwks_path, &[], "");
        assert_eq!(a.status, 200);
        assert!(a.headers.contains("content-type: application/jwk-set+json"));
        let keys: Vec<PublicKey> = json(&a.body)["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                assert_eq!((k["kty"].as_str(), k["crv"].as_str()), (Some("OKP"), Some("Ed25519")));
                PublicKey(b64::decode(k["x"].as_str().unwrap()).unwrap().try_into().unwrap())
            })
            .collect();
        assert_eq!(keys, [node_key]);

        let mut passkey = Authenticator::new();
        add_passkey(port, &token, &mut passkey);
        let browser = Key::new();
        let verifier = "w".repeat(50);
        let pkce = fileos_auth::pkce::challenge(&verifier);

        // prompt=none: a page the browser is sent to has no session of
        // fileos.app, so the app hears that the person must sign in.
        let q = format!("/authorize?response_type=code&scope=openid&client_id={app}&redirect_uri={app}/callback&code_challenge={pkce}&code_challenge_method=S256&state=s%201&prompt=none");
        let a = http(port, "GET", "fileos.localhost", &q, &[], "");
        assert_eq!(a.status, 303);
        assert!(a.headers.contains(&format!("location: {app}/callback?error=login_required&state=s%201")), "{}", a.headers);
        // With a nonce and no prompt: the page.
        let q = q.replace("&prompt=none", "&nonce=n-0S6_WzA2Mj");
        assert_eq!(http(port, "GET", "fileos.localhost", &q, &[], "").status, 200);

        // The person signs in; the app gets an ID token with the tokens.
        let before = now();
        let to = authorize(port, &app, &mut passkey, &pkce, &serde_json::json!({ "scope": "openid", "nonce": "n-0S6_WzA2Mj" }));
        let a = tokens(port, &app, &code_of(&to), &verifier, &browser, "t1");
        assert_eq!(a.status, 200, "{}", a.body);
        let t = json(&a.body);
        assert_eq!(t["scope"], "openid");
        let id_token = t["id_token"].as_str().unwrap();

        // The app checks it as OpenID Connect Core 1.0, section 3.1.3.7, says.
        let (claims, by): (serde_json::Value, _) = jws::verify(id_token, None, &keys).unwrap();
        assert_eq!(by, node_key);
        assert_eq!(claims["iss"], meta["issuer"]);
        assert_eq!(claims["aud"], app);
        assert_eq!(claims["nonce"], "n-0S6_WzA2Mj");
        let sub = claims["sub"].as_str().unwrap().to_string();
        assert!(sub.starts_with("did:key:"), "{sub}");
        let (iat, exp, auth_time) = (claims["iat"].as_u64().unwrap(), claims["exp"].as_u64().unwrap(), claims["auth_time"].as_u64().unwrap());
        assert!(iat >= before && iat <= now() && exp > now() && auth_time <= iat);
        // Another key did not sign it.
        let other = fileos_core::SecretKey::from_seed(&[7; 32]).public();
        jws::verify::<serde_json::Value>(id_token, None, &[other]).unwrap_err();

        // UserInfo gives the same person, with the token and a proof from
        // the app's origin.
        let access = t["access_token"].as_str().unwrap();
        let url = format!("{kernel}/userinfo");
        let proof = browser.proof("GET", &url, now(), "u1", Some(access));
        let a = http(port, "GET", "fileos.localhost", "/userinfo", &[("Origin", &app), ("Authorization", &format!("DPoP {access}")), ("DPoP", &proof)], "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert!(a.headers.contains(&format!("access-control-allow-origin: {app}")));
        assert_eq!(json(&a.body)["sub"], sub);
        // A thief's key: 401.
        let thief = Key::new().proof("GET", &url, now(), "u2", Some(access));
        let a = http(port, "GET", "fileos.localhost", "/userinfo", &[("Origin", &app), ("Authorization", &format!("DPoP {access}")), ("DPoP", &thief)], "");
        assert_eq!(a.status, 401);

        // A refresh gives a new ID token for the same person, with no nonce.
        let form = format!("grant_type=refresh_token&refresh_token={}&client_id={app}", t["refresh_token"].as_str().unwrap());
        let proof = browser.proof("POST", &format!("{kernel}/token"), now(), "t2", None);
        let a = http(port, "POST", "fileos.localhost", "/token", &[("Origin", &app), ("DPoP", &proof)], &form);
        assert_eq!(a.status, 200, "{}", a.body);
        let (claims, _): (serde_json::Value, _) = jws::verify(json(&a.body)["id_token"].as_str().unwrap(), None, &keys).unwrap();
        assert_eq!(claims["sub"], sub);
        assert_eq!(claims["auth_time"].as_u64().unwrap(), auth_time);
        assert!(claims.get("nonce").is_none());

        // With no openid scope: OAuth 2.0 as before, with no ID token, and
        // UserInfo says no.
        let to = authorize(port, &app, &mut passkey, &pkce, &serde_json::json!({}));
        let a = tokens(port, &app, &code_of(&to), &verifier, &browser, "t3");
        let t = json(&a.body);
        assert!(t.get("id_token").is_none() && t.get("scope").is_none(), "{t}");
        let access = t["access_token"].as_str().unwrap();
        let proof = browser.proof("GET", &url, now(), "u3", Some(access));
        let a = http(port, "GET", "fileos.localhost", "/userinfo", &[("Origin", &app), ("Authorization", &format!("DPoP {access}")), ("DPoP", &proof)], "");
        assert_eq!(a.status, 401);
    })
    .await
    .unwrap();
}

/// An outside service (its back end, with a secret) signs the person in
/// with OpenID Connect: no PKCE and no `DPoP`, `client_secret_basic` or
/// `client_secret_post`, and an ES256 ID token that the JWK Set checks.
#[tokio::test(flavor = "multi_thread")]
async fn an_es256_id_token_checks_with_the_jwks() {
    let dir = tempfile::tempdir().unwrap();
    Node::init(dir.path()).unwrap();
    let node = Node::open(dir.path()).unwrap();
    let token = fileos_node::token(dir.path()).unwrap();
    let port = fileos_gateway::start(node.clone(), 0, token.clone())
        .await
        .unwrap();
    let callback = "https://immich.home.example/auth/callback";
    node.add_client(fileos_auth::Client::service(
        "immich",
        "s3cret",
        vec![callback.into()],
        Vec::new(),
    ))
    .unwrap();
    let person = node.person();

    tokio::task::spawn_blocking(move || {
        let kernel = format!("http://fileos.localhost:{port}");
        let mut passkey = Authenticator::new();
        add_passkey(port, &token, &mut passkey);
        // The page takes the client and its redirect URI, exactly, and
        // no PKCE.
        let q = format!("/authorize?response_type=code&scope=openid&client_id=immich&redirect_uri={callback}&state=s");
        assert_eq!(http(port, "GET", "fileos.localhost", &q, &[], "").status, 200);
        let bad = q.replace("/callback", "/other");
        assert_eq!(http(port, "GET", "fileos.localhost", &bad, &[], "").status, 400);

        let sign_in = |passkey: &mut Authenticator| {
            let extra = serde_json::json!({ "client_id": "immich", "redirect_uri": callback, "code_challenge": "", "scope": "openid", "nonce": "n-1" });
            let to = authorize(port, "immich", passkey, "", &extra);
            assert!(to.starts_with(&format!("{callback}?code=")), "{to}");
            code_of(&to)
        };
        let form = |code: &str| format!("grant_type=authorization_code&code={code}&redirect_uri={callback}");
        let basic = |secret: &str| format!("Basic {}", b64_std(&format!("immich:{secret}")));

        // A wrong secret: invalid_client.
        let code = sign_in(&mut passkey);
        let a = http(port, "POST", "fileos.localhost", "/token", &[("Authorization", &basic("nope"))], &form(&code));
        assert_eq!(a.status, 400);
        assert_eq!(json(&a.body)["error"], "invalid_client");

        // client_secret_basic: bearer tokens and an ES256 ID token. Now that
        // a client uses ES256, the JWK Set has its key too.
        let code = sign_in(&mut passkey);
        let a = http(port, "POST", "fileos.localhost", "/token", &[("Authorization", &basic("s3cret"))], &form(&code));
        assert_eq!(a.status, 200, "{}", a.body);
        let t = json(&a.body);
        assert_eq!(t["token_type"], "Bearer");
        let id_token = t["id_token"].as_str().unwrap();
        let jwks = json(&http(port, "GET", "fileos.localhost", "/.well-known/jwks.json", &[], "").body)["keys"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(jwks.len(), 2);
        let (claims, kid) = fileos_auth::signer::verify(id_token, Some("JWT"), &jwks).unwrap();
        let key = jwks.iter().find(|k| k["kid"] == kid).unwrap();
        assert_eq!((key["kty"].as_str(), key["alg"].as_str()), (Some("EC"), Some("ES256")));
        assert_eq!(claims["iss"], kernel);
        assert_eq!(claims["aud"], "immich");
        assert_eq!(claims["sub"], person);
        assert_eq!(claims["nonce"], "n-1");
        // It is not an EdDSA token of the node key.
        jws::verify::<serde_json::Value>(id_token, None, &[node_key_of(&jwks)]).unwrap_err();

        // UserInfo with the bearer token, from the back end (no origin).
        let access = t["access_token"].as_str().unwrap();
        let a = http(port, "GET", "fileos.localhost", "/userinfo", &[("Authorization", &format!("Bearer {access}"))], "");
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(json(&a.body)["sub"], person);

        // client_secret_post, and the refresh token with it.
        let refresh = t["refresh_token"].as_str().unwrap();
        let a = http(port, "POST", "fileos.localhost", "/token", &[], &format!("grant_type=refresh_token&refresh_token={refresh}&client_id=immich&client_secret=s3cret"));
        assert_eq!(a.status, 200, "{}", a.body);
        let (claims, _) = fileos_auth::signer::verify(json(&a.body)["id_token"].as_str().unwrap(), None, &jwks).unwrap();
        assert_eq!(claims["sub"], person);
        // The back end takes it back.
        let refresh = json(&a.body)["refresh_token"].as_str().unwrap().to_string();
        let a = http(port, "POST", "fileos.localhost", "/revoke", &[("Authorization", &basic("s3cret"))], &format!("token={refresh}"));
        assert_eq!(a.status, 200);
        let a = http(port, "POST", "fileos.localhost", "/token", &[("Authorization", &basic("s3cret"))], &format!("grant_type=refresh_token&refresh_token={refresh}"));
        assert_eq!(json(&a.body)["error"], "invalid_grant");
    })
    .await
    .unwrap();
}

/// Standard base64, with padding, as HTTP Basic has it.
fn b64_std(text: &str) -> String {
    let mut out = b64::encode(text.as_bytes())
        .replace('-', "+")
        .replace('_', "/");
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// The Ed25519 key in a JWK Set.
fn node_key_of(jwks: &[serde_json::Value]) -> PublicKey {
    let k = jwks.iter().find(|k| k["kty"] == "OKP").unwrap();
    PublicKey(
        b64::decode(k["x"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
}
