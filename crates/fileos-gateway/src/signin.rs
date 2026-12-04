// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in at the kernel's origin, `fileos.localhost`.
//!
//! | Request                        | What it does                                        |
//! | ------------------------------ | --------------------------------------------------- |
//! | `GET /authorize?…`             | The page where the person lets an app act for them  |
//! | `POST /authorize/challenge`    | A challenge for a passkey, and the passkey IDs      |
//! | `POST /authorize/finish`       | The passkey answer; gives where the browser goes    |
//! | `GET /setup#<code>`            | The page that adds a passkey, with a pairing code   |
//! | `POST /setup/challenge`        | A challenge for a new passkey, and its account      |
//! | `POST /setup/finish`           | The new passkey                                     |
//! | `POST /token`                  | Codes and refresh tokens for tokens (with `DPoP`)   |
//! | `POST /revoke`                 | Takes back a sign-in (RFC 7009)                     |
//! | `GET /signin.js`               | The script of the two pages                         |
//! | `POST /links`                  | A signed URL for the app (with `DPoP`)              |
//! | `POST /links/revoke`           | Takes back a signed URL of the app (with `DPoP`)    |
//! | `GET /userinfo`                | The person, for OpenID Connect (`DPoP` or `Bearer`) |
//! | `GET /.well-known/openid-configuration` | OpenID Connect Discovery            |
//! | `GET /.well-known/jwks.json`   | The keys that sign ID tokens (a JWK Set)            |
//!
//! `/token`, `/revoke`, `/links`, `/userinfo`, Discovery and the JWK Set
//! take requests from the origins of the apps on this node only (CORS).
//! The pages and their requests are same-origin. The back ends of outside
//! services (clients with a secret) call `/token`, `/revoke` and
//! `/userinfo` with no origin.
//!
//! The accounts are the one account of the node ([`Node::sign_in_with`]),
//! until the authority has accounts.

use std::time::{SystemTime, UNIX_EPOCH};

use fileos_core::Error;
use fileos_node::Node;
use hyper::header::{self, HeaderValue};
use hyper::{Method, StatusCode};
use serde::Deserialize;

use super::{Reply, reply};

/// The paths of sign-in.
pub fn is_sign_in(path: &str) -> bool {
    matches!(
        path,
        "/authorize"
            | "/authorize/challenge"
            | "/authorize/finish"
            | "/setup"
            | "/setup/challenge"
            | "/setup/finish"
            | "/token"
            | "/revoke"
            | "/signin.js"
            | "/links"
            | "/links/revoke"
            | "/userinfo"
            | DISCOVERY
            | JWKS
    )
}

/// The paths that apps call from their own origins.
pub fn is_cross_origin(path: &str) -> bool {
    matches!(
        path,
        "/token" | "/revoke" | "/links" | "/links/revoke" | "/userinfo" | DISCOVERY | JWKS
    )
}

/// OpenID Connect Discovery 1.0.
const DISCOVERY: &str = "/.well-known/openid-configuration";
/// The JWK Set of the kernel.
const JWKS: &str = "/.well-known/jwks.json";

/// The ID of the app with this origin, if it is an app on this node.
fn app_of_origin(node: &Node, origin: &str, kernel_host: &str) -> Option<String> {
    node.http_apps()
        .into_iter()
        .find(|id| app_origin(id, kernel_host) == origin)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The origin of the app with this ID, from the host the request came to.
fn app_origin(id: &str, kernel_host: &str) -> String {
    let port = kernel_host.rsplit_once(':').map_or("", |(_, p)| p);
    if port.is_empty() {
        format!("http://{id}.localhost")
    } else {
        format!("http://{id}.localhost:{port}")
    }
}

/// Says if `origin` is the origin of an app on this node.
pub fn is_app_origin(node: &Node, origin: &str, kernel_host: &str) -> bool {
    node.http_apps()
        .iter()
        .any(|id| app_origin(id, kernel_host) == origin)
}

const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
                        style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

fn page(kind: &str) -> Reply {
    let (title, body) = match kind {
        "authorize" => (
            "Sign in",
            "<h1>Sign in</h1>\
             <p><b id=app></b> wants to act for you: to see your name, and to use what you \
             gave it.</p>\
             <p><button id=go>Sign in with a passkey</button> <a id=no href=#>No</a></p>",
        ),
        _ => (
            "Add a passkey",
            "<h1>Add a passkey</h1>\
             <p>A passkey signs you in to the apps on this node. It stays on your device.</p>\
             <p><button id=go>Add a passkey</button></p>",
        ),
    };
    let html = format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
         <title>{title}</title><body data-page={kind}>{body}<p id=error role=alert></p>\
         <script src=/signin.js></script>"
    );
    let mut answer = reply(StatusCode::OK, html);
    let h = answer.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(PAGE_CSP),
    );
    answer
}

const SCRIPT: &str = r#"// SPDX-License-Identifier: AGPL-3.0-only
"use strict";
const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const post = async (path, data) => {
  const r = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
};
const fail = (e) => { document.getElementById("error").textContent = String(e.message || e); };
const go = document.getElementById("go");
if (document.body.dataset.page === "authorize") {
  const q = new URLSearchParams(location.search);
  document.getElementById("app").textContent = q.get("client_id");
  document.getElementById("no").onclick = (ev) => {
    ev.preventDefault();
    const back = new URL(q.get("redirect_uri"));
    back.searchParams.set("error", "access_denied");
    back.searchParams.set("state", q.get("state") || "");
    location.href = back;
  };
  go.onclick = async () => {
    try {
      const { challenge, ids } = await post("/authorize/challenge", {});
      const cred = await navigator.credentials.get({ publicKey: {
        challenge: dec(challenge),
        rpId: "fileos.localhost",
        allowCredentials: ids.map((id) => ({ type: "public-key", id: dec(id) })),
        userVerification: "required",
      } });
      const r = cred.response;
      const { redirect } = await post("/authorize/finish", {
        client_id: q.get("client_id"),
        redirect_uri: q.get("redirect_uri"),
        code_challenge: q.get("code_challenge"),
        state: q.get("state") || "",
        scope: q.get("scope") || "",
        nonce: q.get("nonce") || "",
        dpop_jkt: q.get("dpop_jkt") || "",
        challenge,
        id: enc(cred.rawId),
        client_data: enc(r.clientDataJSON),
        auth_data: enc(r.authenticatorData),
        signature: enc(r.signature),
        user_handle: r.userHandle ? enc(r.userHandle) : "",
      });
      location.href = redirect;
    } catch (e) { fail(e); }
  };
} else {
  go.onclick = async () => {
    try {
      const code = location.hash.slice(1);
      const { challenge, handle, name } = await post("/setup/challenge", { code });
      const cred = await navigator.credentials.create({ publicKey: {
        challenge: dec(challenge),
        rp: { id: "fileos.localhost", name: "fileOS" },
        user: { id: dec(handle), name, displayName: name },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
      } });
      await post("/setup/finish", {
        code, challenge,
        client_data: enc(cred.response.clientDataJSON),
        attestation: enc(cred.response.attestationObject),
      });
      go.replaceWith("Done: you can sign in to the apps of this node now.");
    } catch (e) { fail(e); }
  };
}
"#;

fn json(status: StatusCode, value: &serde_json::Value) -> Reply {
    let mut answer = reply(status, value.to_string());
    answer.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    answer
}

/// An OAuth error (RFC 6749, section 5.2). The reason goes to the log, not
/// to the browser.
fn oauth_error(code: &str, why: &Error) -> Reply {
    tracing::info!("sign-in: {code}: {why}");
    json(
        StatusCode::BAD_REQUEST,
        &serde_json::json!({ "error": code }),
    )
}

fn field<'a>(form: &'a [(String, String)], name: &str) -> &'a str {
    form.iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let d = |s: &str| super::decode(&s.replace('+', " "));
            (d(k), d(v))
        })
        .collect()
}

fn b64(text: &str) -> Result<Vec<u8>, Error> {
    fileos_auth::b64::decode(text).ok_or_else(|| Error::invalid("not base64url".into()))
}

#[derive(Deserialize)]
struct Finish {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    nonce: Option<String>,
    challenge: String,
    id: String,
    client_data: String,
    auth_data: String,
    signature: String,
    #[serde(default)]
    user_handle: String,
    #[serde(default)]
    dpop_jkt: String,
}

#[derive(Deserialize)]
struct SetupChallenge {
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct Setup {
    code: String,
    challenge: String,
    client_data: String,
    attestation: String,
}

/// What a sign-in request needs from the HTTP request.
pub struct Request<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: &'a std::collections::BTreeMap<String, String>,
    pub host: &'a str,
    pub origin: Option<&'a str>,
    pub dpop: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub body: Vec<u8>,
}

/// Answers a sign-in request.
pub fn handle(node: &Node, req: &Request<'_>) -> Reply {
    let mut answer = match handle_inner(node, req) {
        Ok(answer) => answer,
        Err(e) => {
            tracing::info!("sign-in: {e}");
            reply(StatusCode::BAD_REQUEST, format!("{e}\n"))
        }
    };
    // Only the origins of the apps on this node. Discovery and the keys
    // too: other sites must not learn that a node is here, its port, or its
    // key, which would follow the person from site to site.
    if is_cross_origin(req.path)
        && let Some(origin) = req.origin
        && is_app_origin(node, origin, req.host)
        && let Ok(value) = HeaderValue::from_str(origin)
    {
        let h = answer.headers_mut();
        h.insert("access-control-allow-origin", value);
        h.insert("vary", HeaderValue::from_static("origin"));
        h.insert(
            "access-control-allow-headers",
            HeaderValue::from_static("authorization, content-type, dpop"),
        );
        h.insert(
            "access-control-allow-methods",
            HeaderValue::from_static("GET, POST"),
        );
    }
    answer
}

/// The `Authorize` request in a query.
fn authorize_query(query: &std::collections::BTreeMap<String, String>) -> fileos_auth::Authorize {
    let q = |k: &str| query.get(k).cloned().unwrap_or_default();
    fileos_auth::Authorize {
        client_id: q("client_id"),
        redirect_uri: q("redirect_uri"),
        code_challenge: q("code_challenge"),
        state: q("state"),
        scope: q("scope"),
        nonce: query.get("nonce").filter(|n| !n.is_empty()).cloned(),
        dpop_jkt: query.get("dpop_jkt").filter(|n| !n.is_empty()).cloned(),
    }
}

/// The account that a pairing code makes on this node: its one account.
fn the_account(node: &Node) -> fileos_auth::NewAccount {
    let person = node.person();
    fileos_auth::NewAccount {
        id: person.clone(),
        name: person,
    }
}

/// The client of a request to `/token` or `/revoke`: from the form or the
/// `Authorization: Basic` header (`client_secret_post` or
/// `client_secret_basic`), the origin, the `DPoP` proof, and the URL.
fn token_client<'a>(
    req: &'a Request<'_>,
    form: &'a [(String, String)],
    basic: Option<&'a (String, String)>,
    url: &'a str,
) -> fileos_auth::TokenClient<'a> {
    let posted = |name: &str| Some(field(form, name)).filter(|v| !v.is_empty());
    let client_id = match basic {
        Some((id, _)) => id.as_str(),
        // RFC 7009 has no client_id for a public client: its origin is it.
        None => posted("client_id").or(req.origin).unwrap_or_default(),
    };
    fileos_auth::TokenClient {
        client_id,
        secret: basic.map(|(_, s)| s.as_str()).or(posted("client_secret")),
        origin: req.origin,
        proof: req.dpop,
        url,
    }
}

fn handle_inner(node: &Node, req: &Request<'_>) -> Result<Reply, Error> {
    let now = now();
    let parse = |body: &[u8]| -> Result<serde_json::Value, Error> {
        serde_json::from_slice(body).map_err(|e| Error::invalid(format!("bad JSON: {e}")))
    };
    match (req.method, req.path) {
        (&Method::GET, "/signin.js") => {
            let mut answer = reply(StatusCode::OK, SCRIPT);
            answer.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/javascript; charset=utf-8"),
            );
            Ok(answer)
        }
        (&Method::GET, "/authorize") => {
            let q = |k: &str| req.query.get(k).map_or("", String::as_str);
            let request = authorize_query(req.query);
            let good = q("response_type") == "code"
                && (q("code_challenge_method") == "S256" || q("code_challenge").is_empty())
                && node
                    .sign_in_with(|a, accounts| a.check_authorize(accounts, &request))
                    .is_ok();
            if !good {
                return Ok(reply(
                    StatusCode::BAD_REQUEST,
                    "not a good sign-in request: it needs response_type=code, a PKCE \
                     challenge (S256), the origin of an app on this node as client_id, and \
                     a redirect_uri on that origin\n",
                ));
            }
            // A page that the browser is sent to carries no session of
            // fileos.app, so `prompt=none` gets `login_required` here
            // (OpenID Connect Core 1.0, section 3.1.2.1).
            if q("prompt").split(' ').any(|p| p == "none") {
                let to = node.sign_in_with(|a, accounts| {
                    a.authorize_silently(accounts, &request, None, now)
                })?;
                let mut answer = reply(StatusCode::SEE_OTHER, "");
                if let Ok(value) = HeaderValue::from_str(&to) {
                    answer.headers_mut().insert(header::LOCATION, value);
                }
                return Ok(answer);
            }
            Ok(page("authorize"))
        }
        (&Method::GET, DISCOVERY) => {
            let (issuer, algs) =
                node.sign_in(|a| Ok((a.issuer().to_string(), a.id_token_algs())))?;
            Ok(json(StatusCode::OK, &discovery(&issuer, &algs)))
        }
        (&Method::GET, JWKS) => {
            // Only this node makes ID tokens for the clients that sign in
            // here: the codes and refresh tokens are on this node. The key
            // of an algorithm is here when a client uses it: `EdDSA` for
            // the apps, `ES256` once an outside service is a client.
            let keys = node.sign_in(|a| {
                let used = |alg: &str| {
                    alg == fileos_auth::jws::ALG
                        || a.state().clients.iter().any(|c| c.id_token_alg == alg)
                };
                Ok(a.jwks()
                    .into_iter()
                    .filter(|k| k["alg"].as_str().is_some_and(used))
                    .collect::<Vec<_>>())
            })?;
            let mut answer = json(StatusCode::OK, &serde_json::json!({ "keys": keys }));
            answer.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/jwk-set+json"),
            );
            Ok(answer)
        }
        (&Method::OPTIONS, "/userinfo") => Ok(reply(StatusCode::NO_CONTENT, "")),
        (&Method::GET | &Method::POST, "/userinfo") => Ok(userinfo(node, req, now)),
        (&Method::GET, "/setup") => Ok(page("setup")),
        (&Method::POST, "/authorize/challenge") => {
            // The node has one account, so it gives the IDs of all its
            // passkeys: the passkeys it made before they were discoverable
            // are found too. The authority, which has many accounts, gives
            // none.
            let (challenge, ids) = node.sign_in(|a| {
                let ids = a.state().passkeys.iter();
                let ids: Vec<_> = ids.map(|k| fileos_auth::b64::encode(&k.id.0)).collect();
                Ok((a.challenge(now), ids))
            })?;
            if ids.is_empty() {
                return Err(Error::invalid(
                    "this node has no passkey yet: run `fileos identity passkey` and open the link"
                        .into(),
                ));
            }
            Ok(json(
                StatusCode::OK,
                &serde_json::json!({ "challenge": challenge, "ids": ids }),
            ))
        }
        (&Method::POST, "/setup/challenge") => {
            let s: SetupChallenge = serde_json::from_value(parse(&req.body)?)
                .map_err(|e| Error::invalid(format!("bad request: {e}")))?;
            let new = the_account(node);
            let (challenge, (user, name)) = node.sign_in_with(|a, accounts| {
                let account = if s.code.is_empty() {
                    (new.id.clone(), new.name.clone())
                } else {
                    a.register_account(accounts, &s.code, &new, now)?
                };
                Ok((a.challenge(now), account))
            })?;
            Ok(json(
                StatusCode::OK,
                &serde_json::json!({
                    "challenge": challenge,
                    "user": user,
                    "handle": fileos_auth::b64::encode(&fileos_auth::accounts::user_handle(&user)),
                    "name": name,
                }),
            ))
        }
        (&Method::POST, "/setup/finish") => {
            let s: Setup = serde_json::from_value(parse(&req.body)?)
                .map_err(|e| Error::invalid(format!("bad request: {e}")))?;
            let (client, att) = (b64(&s.client_data)?, b64(&s.attestation)?);
            let new = the_account(node);
            node.sign_in_with(|a, accounts| {
                a.register(accounts, &s.code, &new, &s.challenge, &client, &att, now)
            })?;
            Ok(json(StatusCode::OK, &serde_json::json!({})))
        }
        (&Method::POST, "/authorize/finish") => {
            let f: Finish = serde_json::from_value(parse(&req.body)?)
                .map_err(|e| Error::invalid(format!("bad request: {e}")))?;
            let request = fileos_auth::Authorize {
                client_id: f.client_id,
                redirect_uri: f.redirect_uri,
                code_challenge: f.code_challenge,
                state: f.state,
                scope: f.scope,
                nonce: f.nonce.filter(|n| !n.is_empty()),
                dpop_jkt: Some(f.dpop_jkt).filter(|j| !j.is_empty()),
            };
            let answer = fileos_auth::PasskeyAnswer {
                credential: b64(&f.id)?,
                client_data: b64(&f.client_data)?,
                auth_data: b64(&f.auth_data)?,
                signature: b64(&f.signature)?,
                user_handle: if f.user_handle.is_empty() {
                    None
                } else {
                    Some(b64(&f.user_handle)?)
                },
            };
            let redirect = node
                .sign_in_with(|a, accounts| {
                    a.authorize(accounts, &request, &answer, &f.challenge, now)
                })
                .map_err(|e| {
                    tracing::info!("sign-in: {e}");
                    Error::invalid("the sign-in did not work".into())
                })?;
            Ok(json(
                StatusCode::OK,
                &serde_json::json!({ "redirect": redirect }),
            ))
        }
        (&Method::OPTIONS, "/token" | "/revoke" | "/links" | "/links/revoke") => {
            Ok(reply(StatusCode::NO_CONTENT, ""))
        }
        (&Method::POST, "/links" | "/links/revoke") => links(node, req, now),
        (&Method::POST, "/token") => {
            let form = form(&req.body);
            let basic = req.authorization.and_then(fileos_auth::clients::basic);
            let url = format!("http://{}/token", req.host);
            let client = token_client(req, &form, basic.as_ref(), &url);
            let result = match field(&form, "grant_type") {
                "authorization_code" => node.sign_in_with(|a, accounts| {
                    a.token_from_code(
                        accounts,
                        &client,
                        field(&form, "code"),
                        field(&form, "code_verifier"),
                        field(&form, "redirect_uri"),
                        now,
                    )
                }),
                "refresh_token" => node.sign_in_with(|a, accounts| {
                    a.token_from_refresh(accounts, &client, field(&form, "refresh_token"), now)
                }),
                other => {
                    return Ok(oauth_error(
                        "unsupported_grant_type",
                        &Error::invalid(format!("grant type {other:?}")),
                    ));
                }
            };
            match result {
                Ok(tokens) => Ok(json(
                    StatusCode::OK,
                    &serde_json::to_value(&tokens).map_err(|e| Error::invalid(e.to_string()))?,
                )),
                Err(e) if e.is_denied() => Ok(oauth_error("invalid_client", &e)),
                Err(e) => Ok(oauth_error("invalid_grant", &e)),
            }
        }
        (&Method::POST, "/revoke") => {
            let form = form(&req.body);
            let basic = req.authorization.and_then(fileos_auth::clients::basic);
            let url = format!("http://{}/revoke", req.host);
            let client = token_client(req, &form, basic.as_ref(), &url);
            match node
                .sign_in_with(|a, accounts| a.revoke_as(accounts, &client, field(&form, "token")))
            {
                Ok(()) => Ok(reply(StatusCode::OK, "")),
                Err(e) => Ok(oauth_error("invalid_client", &e)),
            }
        }
        _ => Ok(reply(StatusCode::METHOD_NOT_ALLOWED, "")),
    }
}

/// The metadata of the OpenID Provider (OpenID Connect Discovery 1.0,
/// section 3).
fn discovery(issuer: &str, algs: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}{JWKS}"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": algs,
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce"],
        "prompt_values_supported": ["none", "login", "consent"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    })
}

/// The `UserInfo` endpoint: the person, for a client that signed in with
/// the `openid` scope: an app with its `DPoP` token and a proof, or the
/// back end of an outside service with its bearer token.
fn userinfo(node: &Node, req: &Request<'_>, now: u64) -> Reply {
    let url = format!("http://{}/userinfo", req.host);
    let token = req.authorization.and_then(|a| {
        a.strip_prefix("DPoP ")
            .map(|t| (t, req.dpop))
            .or_else(|| a.strip_prefix("Bearer ").map(|t| (t, None)))
    });
    let sub = token
        .ok_or_else(|| Error::invalid("a token is needed".into()))
        .and_then(|(token, proof)| {
            if proof.is_some() && req.origin.is_none() {
                return Err(Error::invalid("a DPoP token from an app is needed".into()));
            }
            node.sign_in_with(|a, accounts| {
                a.userinfo(
                    accounts,
                    token,
                    proof,
                    req.method.as_str(),
                    &url,
                    req.origin,
                    now,
                )
            })
        });
    match sub {
        Ok(sub) => json(StatusCode::OK, &serde_json::json!({ "sub": sub })),
        Err(e) => {
            tracing::info!("userinfo: {e}");
            let mut answer = reply(StatusCode::UNAUTHORIZED, "the sign-in is not good\n");
            answer.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("DPoP error=\"invalid_token\", algs=\"ES256 EdDSA\""),
            );
            answer
        }
    }
}

/// `POST /links` and `POST /links/revoke`: an app, signed in for the person
/// with a `DPoP` token, makes a signed URL on its own origin, or takes one
/// back.
fn links(node: &Node, req: &Request<'_>, now: u64) -> Result<Reply, Error> {
    let Some(origin) = req.origin else {
        return Ok(oauth_error(
            "invalid_client",
            &Error::invalid("no origin".into()),
        ));
    };
    let Some(app) = app_of_origin(node, origin, req.host) else {
        return Ok(oauth_error(
            "invalid_client",
            &Error::invalid("not an app of this node".into()),
        ));
    };
    let url = format!("http://{}{}", req.host, req.path);
    let checked = req
        .authorization
        .and_then(|a| a.strip_prefix("DPoP "))
        .ok_or_else(|| Error::invalid("a DPoP token is needed".into()))
        .and_then(|token| {
            node.sign_in_with(|a, accounts| {
                a.check(
                    accounts,
                    token,
                    req.dpop.unwrap_or_default(),
                    "POST",
                    &url,
                    origin,
                    now,
                )
            })
        });
    if let Err(e) = checked {
        tracing::info!("links: {e}");
        let mut answer = reply(StatusCode::UNAUTHORIZED, "the sign-in is not good\n");
        answer.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("DPoP error=\"invalid_token\", algs=\"ES256 EdDSA\""),
        );
        return Ok(answer);
    }
    let form = form(&req.body);
    if req.path == "/links/revoke" {
        let link = node.revoke_link(&app, origin, field(&form, "url"), now)?;
        return Ok(json(StatusCode::OK, &serde_json::json!({ "id": link.id })));
    }
    let path = field(&form, "path");
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(Error::invalid(
            "`path` must be a path, such as /a.jpg".into(),
        ));
    }
    let method = match field(&form, "method") {
        "" => "GET",
        m => m,
    };
    let expires_in = match field(&form, "expires_in") {
        "" => fileos_node::LINK_TTL,
        n => n
            .parse()
            .map_err(|_e| Error::invalid("`expires_in` is a number of seconds".into()))?,
    };
    let (url, link) = node.sign_link(&format!("{origin}{path}"), method, now, expires_in)?;
    Ok(json(
        StatusCode::OK,
        &serde_json::json!({ "url": url, "id": link.id, "expires_at": link.exp }),
    ))
}

/// Checks the sign-in of a request to an app. Gives back the person, or
/// `None` when the request has no `DPoP` token.
///
/// # Errors
///
/// When the request has a token that is not good.
pub fn person(
    node: &Node,
    authorization: Option<&str>,
    dpop: Option<&str>,
    method: &str,
    host: &str,
    path_and_query: &str,
) -> Result<Option<String>, Error> {
    let Some(token) = authorization.and_then(|a| a.strip_prefix("DPoP ")) else {
        return Ok(None);
    };
    let proof = dpop.ok_or_else(|| Error::invalid("a DPoP proof is needed".into()))?;
    let url = format!("http://{host}{path_and_query}");
    let origin = format!("http://{host}");
    node.sign_in_with(|a, accounts| a.check(accounts, token, proof, method, &url, &origin, now()))
        .map(Some)
}
