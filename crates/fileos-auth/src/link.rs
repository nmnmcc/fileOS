// SPDX-License-Identifier: AGPL-3.0-only

//! Signed URLs, with URI Signing (RFC 9246).
//!
//! `<img>`, `<video>` and download links cannot send an `Authorization`
//! header, so an app may ask the kernel for a signed URL. It is the URL with
//! one more query parameter, [`PARAM`], whose value is a JWT signed by a
//! node key ([`crate::jws`]). The claims are:
//!
//! - `iss`: the person (a DID). The key that signed it must be a key of one
//!   of the person's nodes, so every node of the person can check it.
//! - `cdniuc`: `hash:sha-256;<base64url>`, the URL Segment form (RFC 6920)
//!   of the URL before the parameter was put in. This binds the origin of
//!   the app, the path and the query.
//! - `fileos_method`: the method, named in `cdnicrit`, so that a checker
//!   that does not know it says no. `GET` is also good for `HEAD`.
//! - `exp`: when it ends, with no leeway; `iat`: when it was made;
//!   `cdniv`: 1.
//!
//! There is no `jti`: RFC 9246 says a JWT ID is good once, and an `<img>`
//! loads a URL many times. The ID that takes a link back is [`id`], the hash
//! of the signed part of the JWT.

use fileos_core::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::{Error, b64, jws, sha256};

/// The name of the URI Signing Package parameter (RFC 9246, section 4.4:
/// the default name).
pub const PARAM: &str = "URISigningPackage";

/// The one claim of ours, which the checker must understand.
const METHOD: &str = "fileos_method";

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    exp: u64,
    #[serde(default)]
    iat: Option<u64>,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    cdniv: Option<u64>,
    #[serde(default)]
    cdnicrit: Option<String>,
    cdniuc: String,
    #[serde(default)]
    fileos_method: Option<String>,
    // Claims of RFC 9246 that this checker does not do: a JWT that has one
    // is not taken (sections 2.1.2, 2.1.3, 2.1.7 and 2.1.10).
    #[serde(default)]
    sub: Option<serde_json::Value>,
    #[serde(default)]
    aud: Option<serde_json::Value>,
    #[serde(default)]
    jti: Option<serde_json::Value>,
    #[serde(default)]
    cdniip: Option<serde_json::Value>,
}

/// A good signed URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The ID that takes it back: see [`id`].
    pub id: String,
    /// The node that signed it.
    pub by: PublicKey,
    /// When it ends, in seconds since 1970.
    pub exp: u64,
}

/// The ID of a signed URL, from the signed part of its JWT.
///
/// It is base64url of the first 16 bytes of the SHA-256 of the header and
/// the claims, not the signature. Only the key can make another JWT with the
/// same claims, so a link that was taken back cannot come back with a new
/// ID.
pub fn id(jwt: &str) -> String {
    let signed = jwt.rsplit_once('.').map_or(jwt, |(signed, _)| signed);
    b64::encode(&sha256(signed.as_bytes())[..16])
}

/// Makes a signed URL for `method` on `url` (an absolute `http` or `https`
/// URL with no fragment), for the person `iss`, from `now` to `exp`.
///
/// # Errors
///
/// When `url` is not an absolute `http` or `https` URL, already has the parameter, or
/// `exp` is not after `now`.
pub fn issue(
    key: &SecretKey,
    iss: &str,
    url: &str,
    method: &str,
    now: u64,
    exp: u64,
) -> Result<(String, Link), Error> {
    if url.contains('#') || take(url)?.is_some() {
        return Err(Error::invalid(format!(
            "{url:?} has a fragment or is signed already"
        )));
    }
    if exp <= now {
        return Err(Error::invalid("a signed URL must end after now".into()));
    }
    let method = method.to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Error::invalid(format!("{method:?} is not a method")));
    }
    let claims = serde_json::json!({
        "iss": iss,
        "iat": now,
        "exp": exp,
        "cdniv": 1,
        "cdnicrit": METHOD,
        "cdniuc": container(url)?,
        METHOD: method,
    });
    let jwt = jws::sign(&claims, "JWT", key);
    let sep = if url.contains('?') { '&' } else { '?' };
    let link = Link {
        id: id(&jwt),
        by: key.public(),
        exp,
    };
    Ok((format!("{url}{sep}{PARAM}={jwt}"), link))
}

/// Checks a request for `method` on `url`, the full URL with its package.
///
/// `iss` is the person of this node and `keys` the keys of the person's
/// nodes. Gives back the link, so that the caller can see if it was taken
/// back.
///
/// # Errors
///
/// When the URL has no package, or it is not good: not signed by one of
/// `keys`, for another person, URL or method, or ended.
pub fn check(
    url: &str,
    method: &str,
    iss: &str,
    keys: &[PublicKey],
    now: u64,
) -> Result<Link, Error> {
    let (link, claims) = read_inner(url, iss, keys, now)?;
    let method = method.to_ascii_uppercase();
    let good_method = match claims.fileos_method.as_deref() {
        // With no method, as in RFC 9246, a link is for reading only.
        None | Some("GET") => method == "GET" || method == "HEAD",
        Some(m) => m == method,
    };
    if !good_method {
        return Err(Error::invalid(
            "the signed URL is not good: it is for another method".into(),
        ));
    }
    Ok(link)
}

/// Reads a signed URL as [`check`] does, for any method: to take it back.
///
/// # Errors
///
/// When the URL has no package, or it is not good or has ended.
pub fn read(url: &str, iss: &str, keys: &[PublicKey], now: u64) -> Result<Link, Error> {
    read_inner(url, iss, keys, now).map(|(link, _)| link)
}

fn read_inner(url: &str, iss: &str, keys: &[PublicKey], now: u64) -> Result<(Link, Claims), Error> {
    let bad = |why: &str| Error::invalid(format!("the signed URL is not good: {why}"));
    let (bare, jwt) = take(url)?.ok_or_else(|| bad("no signing package"))?;
    let (c, by): (Claims, _) = jws::verify(&jwt, None, keys)?;
    if c.iss != iss {
        return Err(bad("another person signed it"));
    }
    if c.cdniv.unwrap_or(1) != 1 {
        return Err(bad("the version"));
    }
    if c.sub.is_some() || c.aud.is_some() || c.jti.is_some() || c.cdniip.is_some() {
        return Err(bad("a claim that is not done here"));
    }
    let crit_ok = c
        .cdnicrit
        .as_deref()
        .is_none_or(|crit| !crit.is_empty() && crit.split(',').all(|name| name.trim() == METHOD));
    if !crit_ok {
        return Err(bad("a claim that must be understood"));
    }
    if c.exp <= now || c.nbf.is_some_and(|nbf| nbf > now) {
        return Err(bad("it has ended, or is not good yet"));
    }
    if c.cdniuc != container(&bare)? {
        return Err(bad("it is for another URL"));
    }
    let link = Link {
        id: id(&jwt),
        by,
        exp: c.exp,
    };
    Ok((link, c))
}

/// Takes the signing package out of a URL (RFC 9246, section 2.1.15), as
/// a query parameter (`?` or `&`) or a path parameter (`;`). Gives back the
/// URL with no package, and the JWT. `None` when there is none.
///
/// # Errors
///
/// When there is more than one package.
pub fn take(url: &str) -> Result<Option<(String, String)>, Error> {
    let found: Vec<usize> = url
        .match_indices(PARAM)
        .map(|(i, _)| i)
        .filter(|&i| {
            i > 0
                && matches!(url.as_bytes()[i - 1], b'?' | b'&' | b';')
                && url[i + PARAM.len()..].starts_with('=')
        })
        .collect();
    let start = match found.as_slice() {
        [] => return Ok(None),
        [one] => *one,
        _ => return Err(Error::invalid("more than one signing package".into())),
    };
    let value = start + PARAM.len() + 1;
    let end = url[value..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .map_or(url.len(), |n| value + n);
    let jwt = url[value..end].to_string();
    let next = url[end..].chars().next();
    let bare = match next {
        // Ended by a sub-delimiter: take out the name to the delimiter.
        Some(c) if "!$&'()*+,;=".contains(c) => format!("{}{}", &url[..start], &url[end + 1..]),
        // Otherwise: take out the reserved character before it, to the end
        // of the JWT.
        _ => format!("{}{}", &url[..start - 1], &url[end..]),
    };
    Ok(Some((bare, jwt)))
}

/// The URI container: `hash:` and the URL Segment form (RFC 6920) of the
/// SHA-256 of the normal form of the URL.
fn container(url: &str) -> Result<String, Error> {
    Ok(format!(
        "hash:sha-256;{}",
        b64::encode(&sha256(normal(url)?.as_bytes()))
    ))
}

/// The normal form of an `http` or `https` URL (RFC 3986, sections 6.2.2
/// and 6.2.3; RFC 9110, section 4.2.3): the scheme and host in small
/// letters, no default port (80 for `http`, 443 for `https`), `/` for an
/// empty path, `%XX` in capitals, and no `%XX` for the characters that need
/// none.
fn normal(url: &str) -> Result<String, Error> {
    let bad = || Error::invalid(format!("{url:?} is not an absolute http or https URL"));
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => ":80",
        "https" => ":443",
        _ => return Err(bad()),
    };
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    let mut authority = authority.to_ascii_lowercase();
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
    }
    if let Some(host) = authority.strip_suffix(default_port) {
        authority = host.to_string();
    }
    let tail = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    Ok(format!("{scheme}://{authority}{}", percent(&tail)))
}

fn percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(&h), Some(&l)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex(h), hex(l))
        {
            let b = (h * 16 + l) as u8;
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
            i += 3;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERSON: &str = "did:fileos:ming";
    const URL: &str = "http://photos.localhost:7341/photos/a.jpg?size=small";

    fn key() -> SecretKey {
        SecretKey::from_seed(&[5; 32])
    }

    #[test]
    fn the_hash_of_rfc_9246() {
        // RFC 9246, appendix A.1.
        assert_eq!(
            container("http://cdni.example/foo/bar").unwrap(),
            "hash:sha-256;2tderfWPa86Ku7YnzW51YUp7dGUjBS_3SW3ELx4hmWY"
        );
        // The same URL in another form has the same hash.
        assert_eq!(
            container("HTTP://CDNI.example:80/f%6Fo/bar").unwrap(),
            container("http://cdni.example/foo/bar").unwrap()
        );
        assert_eq!(
            normal("http://a.localhost?x=%2f").unwrap(),
            "http://a.localhost/?x=%2F"
        );
        // https too, with no port 443; the scheme is part of the hash.
        assert_eq!(
            normal("HTTPS://A.example:443/x").unwrap(),
            "https://a.example/x"
        );
        assert_eq!(
            normal("https://a.example:80/").unwrap(),
            "https://a.example:80/"
        );
        assert_ne!(
            container("https://a.example/x").unwrap(),
            container("http://a.example/x").unwrap()
        );
        normal("ftp://a.example/").unwrap_err();
        normal("http://user@a.localhost/").unwrap_err();
    }

    #[test]
    fn the_package_is_taken_out() {
        let t = |url: &str| take(url).unwrap().unwrap();
        assert_eq!(t("http://a/x?URISigningPackage=a.b.c").0, "http://a/x");
        assert_eq!(
            t("http://a/x?k=1&URISigningPackage=a.b.c").0,
            "http://a/x?k=1"
        );
        assert_eq!(
            t("http://a/x?URISigningPackage=a.b.c&k=1"),
            ("http://a/x?k=1".into(), "a.b.c".into())
        );
        assert_eq!(t("http://a/x;URISigningPackage=a.b.c/y").0, "http://a/x/y");
        assert_eq!(take("http://a/x?myURISigningPackage=1").unwrap(), None);
        take("http://a/?URISigningPackage=a&URISigningPackage=b").unwrap_err();
    }

    #[test]
    fn a_good_link() {
        let k = key();
        let (url, link) = issue(&k, PERSON, URL, "get", 100, 200).unwrap();
        assert!(url.starts_with(&format!("{URL}&{PARAM}=")));
        let keys = [SecretKey::from_seed(&[6; 32]).public(), k.public()];
        assert_eq!(check(&url, "GET", PERSON, &keys, 150).unwrap(), link);
        assert_eq!(
            check(&url, "HEAD", PERSON, &keys, 150).unwrap().by,
            k.public()
        );
        // The same URL with the host in capitals and the port 80 left out
        // is the same.
        let (url80, _) = issue(&k, PERSON, "http://photos.localhost/a", "GET", 100, 200).unwrap();
        let other_form = url80.replace("photos.localhost", "PHOTOS.localhost:80");
        check(&other_form, "GET", PERSON, &keys, 150).unwrap();
    }

    #[test]
    fn a_good_https_link() {
        let k = key();
        let url = "https://photos--ming.apps.example/a.jpg";
        let (signed, link) = issue(&k, PERSON, url, "GET", 100, 200).unwrap();
        assert_eq!(
            check(&signed, "GET", PERSON, &[k.public()], 150).unwrap(),
            link
        );
        // The same with the port 443, but not as http.
        let with_port = signed.replace(".example/", ".example:443/");
        check(&with_port, "GET", PERSON, &[k.public()], 150).unwrap();
        let as_http = signed.replace("https://", "http://");
        check(&as_http, "GET", PERSON, &[k.public()], 150).unwrap_err();
    }

    #[test]
    fn bad_links() {
        let k = key();
        let keys = [k.public()];
        let (url, _) = issue(&k, PERSON, URL, "GET", 100, 200).unwrap();
        // Ended: at the end time there is no leeway.
        check(&url, "GET", PERSON, &keys, 200).unwrap_err();
        // Another path, query, app or method.
        check(&url.replace("a.jpg", "b.jpg"), "GET", PERSON, &keys, 150).unwrap_err();
        check(&url.replace("small", "large"), "GET", PERSON, &keys, 150).unwrap_err();
        check(&url.replace("photos.", "chat."), "GET", PERSON, &keys, 150).unwrap_err();
        check(&url, "DELETE", PERSON, &keys, 150).unwrap_err();
        // Another person, or a key that is not of the person's nodes.
        check(&url, "GET", "did:fileos:other", &keys, 150).unwrap_err();
        check(
            &url,
            "GET",
            PERSON,
            &[SecretKey::from_seed(&[6; 32]).public()],
            150,
        )
        .unwrap_err();
        // No package, or a changed one.
        check(URL, "GET", PERSON, &keys, 150).unwrap_err();
        let mut changed = url.clone();
        changed.pop();
        check(&changed, "GET", PERSON, &keys, 150).unwrap_err();
        // Another last character that gives the same signature bytes is not
        // taken, so a link cannot get a new ID.
        let last = url.chars().last().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let at = alphabet.find(last).unwrap();
        for (i, c) in alphabet.chars().enumerate() {
            if i != at && i >> 4 == at >> 4 {
                let other = format!("{}{c}", &url[..url.len() - 1]);
                check(&other, "GET", PERSON, &keys, 150).unwrap_err();
            }
        }
        // A link for DELETE is not good for GET, but can be read to take it
        // back.
        let (url, link) = issue(&k, PERSON, URL, "DELETE", 100, 200).unwrap();
        assert_eq!(read(&url, PERSON, &keys, 150).unwrap(), link);
        read(&url, PERSON, &keys, 200).unwrap_err();
        check(&url, "DELETE", PERSON, &keys, 150).unwrap();
        check(&url, "GET", PERSON, &keys, 150).unwrap_err();
        // Bad requests to make one.
        issue(&k, PERSON, URL, "GET", 100, 100).unwrap_err();
        issue(&k, PERSON, "http://a/#x", "GET", 100, 200).unwrap_err();
        issue(&k, PERSON, URL, "G T", 100, 200).unwrap_err();
    }

    #[test]
    fn claims_that_are_not_done_here_are_not_taken() {
        let k = key();
        let bare = "http://photos.localhost/a";
        for extra in [
            serde_json::json!({ "jti": "1" }),
            serde_json::json!({ "sub": "x" }),
            serde_json::json!({ "cdniv": 2 }),
            serde_json::json!({ "cdnicrit": "other", "other": 1 }),
            serde_json::json!({ "nbf": 180 }),
        ] {
            let mut claims = serde_json::json!({
                "iss": PERSON, "exp": 200, "cdniuc": container(bare).unwrap(),
            });
            for (name, value) in extra.as_object().unwrap() {
                claims[name] = value.clone();
            }
            let url = format!("{bare}?{PARAM}={}", jws::sign(&claims, "JWT", &k));
            check(&url, "GET", PERSON, &[k.public()], 150).unwrap_err();
        }
        // With none of them, and no method, it is good for GET.
        let claims = serde_json::json!({
            "iss": PERSON, "exp": 200, "cdniuc": container(bare).unwrap(),
        });
        let url = format!("{bare}?{PARAM}={}", jws::sign(&claims, "JWT", &k));
        check(&url, "GET", PERSON, &[k.public()], 150).unwrap();
        check(&url, "POST", PERSON, &[k.public()], 150).unwrap_err();
    }
}
