// SPDX-License-Identifier: AGPL-3.0-only

//! The WebSocket switch: the only change the proxy ever makes to a page.
//!
//! A Service Worker does not see WebSocket. For a service with
//! `websocket_shim` on, the proxy puts one fixed inline script
//! (`shim/ws.js`) first in the `<head>` of every HTML answer to a
//! navigation, and puts the sha256 of the script in the CSP, so the
//! script may run. Nothing else in the page or its headers changes. It is
//! done here, on the authority, in one place and streamed, so the Service
//! Worker stays a plain pipe.
//!
//! - **Which answers:** the request is a navigation (`Sec-Fetch-Dest` is
//!   `document`, `iframe` or `frame`), the answer is `text/html` with no
//!   `Content-Encoding`, and it has a body (not 204, 206 or 304, not an
//!   answer to HEAD). The proxy asks the service for such pages with
//!   `Accept-Encoding: identity`, so it can read them.
//! - **Where the script goes:** after a BOM, comments, the doctype and the
//!   `<html>` tag, and right after the `<head>` tag. When there is no
//!   `<head>` tag, it goes before the first other tag or text, and the
//!   HTML parser then puts it in the `<head>` it makes. It never goes
//!   before the doctype, so the page does not go into quirks mode. The
//!   proxy holds back at most [`LOOKAHEAD`] bytes while it looks.
//! - **The CSP:** in every `Content-Security-Policy` header that limits
//!   scripts, the hash goes into `script-src` and `script-src-elem` (or
//!   into `default-src` when neither is there). Where only
//!   `'unsafe-inline'` lets scripts run, nothing is added, because a hash
//!   would turn `'unsafe-inline'` off. `Content-Length` is dropped, since
//!   the body is longer.
//! - **The line:** the page is in a same-origin iframe of the top page
//!   of its origin, a small fileOS page that holds the WebRTC line. The
//!   script posts a control `MessagePort` to that top page, only to its
//!   own origin, and sends the frames over it (the messages are written at
//!   the top of `shim/ws.js`). It makes no frame and has no address in it.
//! - **Known limits:** a `<meta>` CSP in the page that stops inline
//!   scripts also stops the script, because pages are not rewritten.
//!   Workers are not covered: the script goes only into pages, so a worker
//!   has the browser's own WebSocket. A page with no fileOS top page gets
//!   no line, and its sockets close with 1006.
//!
//! The hash is made from the bytes of the script when the program starts
//! (ring SHA-256), never written by hand.

use std::collections::VecDeque;
use std::sync::OnceLock;

use bytes::Bytes;
use hyper::http::header::{self, HeaderMap, HeaderValue};
use hyper::http::{Method, StatusCode, response};

use crate::service::Service;

/// The script, as it goes in the page.
pub const SCRIPT: &str = include_str!("../shim/ws.js");

/// The most bytes held back while looking for the place of the script.
pub const LOOKAHEAD: usize = 64 * 1024;

/// The CSP source of the script: `'sha256-<base64>'`.
pub fn hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        let digest = ring::digest::digest(&ring::digest::SHA256, SCRIPT.as_bytes());
        format!("'sha256-{}'", base64(digest.as_ref()))
    })
}

/// `<script>`, the script and `</script>`.
pub fn tag() -> Bytes {
    static TAG: OnceLock<Bytes> = OnceLock::new();
    TAG.get_or_init(|| Bytes::from(format!("<script>{SCRIPT}</script>")))
        .clone()
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Whether a request is a navigation of a page or a frame.
pub fn is_navigation(request: &HeaderMap) -> bool {
    request
        .get("sec-fetch-dest")
        .is_some_and(|v| matches!(v.as_bytes(), b"document" | b"iframe" | b"frame"))
}

/// Changes the head of an answer for the switch.
///
/// It does so when the switch is on and the answer is a page. Gives `true` when the script must go in the body
/// (with an [`Inserter`]). When it gives `false`, nothing was changed, but
/// for the CSP of a HEAD or 304 answer to a navigation (the browser keeps
/// those headers for the page it has).
pub fn prepare(
    svc: &Service,
    method: &Method,
    request: &HeaderMap,
    answer: &mut response::Parts,
) -> bool {
    if !svc.websocket_shim || !is_navigation(request) {
        return false;
    }
    let h = &answer.headers;
    let html = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"));
    let plain = h.get_all(header::CONTENT_ENCODING).iter().all(|v| {
        v.to_str().is_ok_and(|v| {
            v.split(',')
                .all(|e| e.trim().eq_ignore_ascii_case("identity"))
        })
    });
    let status = answer.status;
    let body = method != Method::HEAD
        && !matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        )
        && !status.is_informational();
    let insert = html && plain && body;
    let keep_csp = status == StatusCode::NOT_MODIFIED || method == Method::HEAD && html && plain;
    if insert || keep_csp {
        patch_csp_headers(&mut answer.headers);
    }
    if insert {
        answer.headers.remove(header::CONTENT_LENGTH);
    }
    insert
}

fn patch_csp_headers(headers: &mut HeaderMap) {
    let mut changed = Vec::new();
    for (i, value) in headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .enumerate()
    {
        if let Ok(text) = value.to_str()
            && let Some(new) = patch_csp(text, hash())
            && let Ok(v) = HeaderValue::from_str(&new)
        {
            changed.push((i, v));
        }
    }
    if changed.is_empty() {
        return;
    }
    if let header::Entry::Occupied(mut entry) = headers.entry(header::CONTENT_SECURITY_POLICY) {
        for (i, value) in entry.iter_mut().enumerate() {
            if let Some((_, v)) = changed.iter().find(|(j, _)| *j == i) {
                *value = v.clone();
            }
        }
    }
}

/// Adds `hash` to the policies in one CSP header value that limit
/// scripts. Gives `None` when nothing changes. Only the directive that
/// gets the hash changes; every other byte stays as it was.
pub fn patch_csp(value: &str, hash: &str) -> Option<String> {
    let mut changed = false;
    let policies: Vec<String> = value
        .split(',')
        .map(|policy| {
            let mut directives: Vec<String> = policy.split(';').map(str::to_owned).collect();
            let name_of = |d: &str| {
                d.split_ascii_whitespace()
                    .next()
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default()
            };
            // Only the first directive of a name counts.
            let first = |name: &str| directives.iter().position(|d| name_of(d) == name);
            let mut targets: Vec<usize> = ["script-src", "script-src-elem"]
                .iter()
                .filter_map(|n| first(n))
                .collect();
            if targets.is_empty()
                && let Some(i) = first("default-src")
            {
                targets.push(i);
            }
            for i in targets {
                if let Some(new) = add_source(&directives[i], hash) {
                    directives[i] = new;
                    changed = true;
                }
            }
            directives.join(";")
        })
        .collect();
    changed.then(|| policies.join(","))
}

/// Adds the hash to one directive, unless only `'unsafe-inline'` lets
/// inline scripts run there (a hash would turn it off). `'none'` is taken
/// out, as it means nothing next to another source.
fn add_source(directive: &str, hash: &str) -> Option<String> {
    let sources: Vec<&str> = directive.split_ascii_whitespace().skip(1).collect();
    let is = |s: &str, w: &str| s.eq_ignore_ascii_case(w);
    let strict = sources.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        s.starts_with("'nonce-") || s.starts_with("'sha") || s == "'strict-dynamic'"
    });
    let unsafe_inline = sources.iter().any(|s| is(s, "'unsafe-inline'"));
    if unsafe_inline && !strict || sources.contains(&hash) {
        return None;
    }
    let start = directive.len() - directive.trim_start_matches(is_space).len();
    let end = directive.trim_end_matches(is_space).len();
    let body = &directive[start..end];
    let body = if sources.iter().any(|s| is(s, "'none'")) {
        body.split_ascii_whitespace()
            .filter(|s| !is(s, "'none'"))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        body.to_owned()
    };
    Some(format!(
        "{}{body} {hash}{}",
        &directive[..start],
        &directive[end..]
    ))
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0c' | '\r')
}

/// Puts the script in a streamed page, holding back at most
/// [`LOOKAHEAD`] bytes.
#[derive(Debug, Default)]
pub struct Inserter {
    held: Vec<u8>,
    lead: Lead,
    done: bool,
}

impl Inserter {
    /// A new inserter for one page.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the next piece of the page; puts what may go on now in `out`.
    pub fn push(&mut self, piece: Bytes, out: &mut VecDeque<Bytes>) {
        if self.done {
            out.push_back(piece);
            return;
        }
        self.held.extend_from_slice(&piece);
        match scan(&self.held, &mut self.lead) {
            Step::At(at) => self.insert(at, out),
            Step::More if self.held.len() >= LOOKAHEAD => self.insert(self.lead.pos, out),
            Step::More => {}
        }
    }

    /// The page has ended; puts the rest in `out`.
    pub fn finish(&mut self, out: &mut VecDeque<Bytes>) {
        if !self.done {
            self.insert(self.lead.pos.min(self.held.len()), out);
        }
    }

    fn insert(&mut self, at: usize, out: &mut VecDeque<Bytes>) {
        let held = Bytes::from(std::mem::take(&mut self.held));
        if at > 0 {
            out.push_back(held.slice(..at));
        }
        out.push_back(tag());
        if at < held.len() {
            out.push_back(held.slice(at..));
        }
        self.done = true;
    }
}

/// How far the start of a page has been read.
#[derive(Clone, Copy, Debug, Default)]
struct Lead {
    /// The end of the last whole part (BOM, whitespace, comment or tag).
    pos: usize,
    /// 0: the BOM, 1: the doctype, 2: `<html>`, 3: `<head>`.
    stage: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// The script goes here.
    At(usize),
    /// More bytes are needed to know.
    More,
}

/// How a part of the page matched.
enum Part {
    /// It is there and ends after this many bytes.
    Done(usize),
    /// It may be there, but has not ended yet.
    Open,
    /// It is not there.
    No,
}

/// Finds the place of the script, going on from `lead`.
fn scan(buf: &[u8], lead: &mut Lead) -> Step {
    const BOM: &[u8] = b"\xef\xbb\xbf";
    if lead.stage == 0 {
        if buf.len() < BOM.len() && BOM.starts_with(buf) {
            return Step::More;
        }
        if buf.starts_with(BOM) {
            lead.pos = BOM.len();
        }
        lead.stage = 1;
    }
    while lead.stage <= 3 {
        loop {
            match buf.get(lead.pos) {
                None => return Step::More,
                Some(&b) if is_html_space(b) => lead.pos += 1,
                Some(b'<') => match comment(&buf[lead.pos..]) {
                    Part::Done(n) => lead.pos += n,
                    Part::Open => return Step::More,
                    Part::No => break,
                },
                Some(_) => break,
            }
        }
        let word: &[u8] = [&b"<!doctype"[..], b"<html", b"<head"][lead.stage - 1];
        match start_tag(&buf[lead.pos..], word) {
            Part::Done(n) => {
                lead.pos += n;
                if lead.stage == 3 {
                    return Step::At(lead.pos);
                }
            }
            Part::Open => return Step::More,
            Part::No => {}
        }
        lead.stage += 1;
    }
    Step::At(lead.pos)
}

fn is_html_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

/// A comment: `<!-- ... -->`, or the short `<!-->` and `<!--->`.
fn comment(rest: &[u8]) -> Part {
    const OPEN: &[u8] = b"<!--";
    if rest.len() < OPEN.len() {
        return if OPEN.starts_with(rest) {
            Part::Open
        } else {
            Part::No
        };
    }
    if !rest.starts_with(OPEN) {
        return Part::No;
    }
    let after = &rest[OPEN.len()..];
    if after.starts_with(b">") {
        return Part::Done(OPEN.len() + 1);
    }
    if after.starts_with(b"->") {
        return Part::Done(OPEN.len() + 2);
    }
    match after.windows(3).position(|w| w == b"-->") {
        Some(i) => Part::Done(OPEN.len() + i + 3),
        None => Part::Open,
    }
}

/// A start tag (or the doctype) that begins with `word`, in any case,
/// followed by whitespace, `/` or `>`. A `>` in quotes does not end it.
fn start_tag(rest: &[u8], word: &[u8]) -> Part {
    if rest.len() <= word.len() {
        return if rest.eq_ignore_ascii_case(&word[..rest.len()]) {
            Part::Open
        } else {
            Part::No
        };
    }
    if !rest[..word.len()].eq_ignore_ascii_case(word) {
        return Part::No;
    }
    let next = rest[word.len()];
    if !(is_html_space(next) || next == b'/' || next == b'>') {
        return Part::No;
    }
    let mut quote = None;
    for (i, &b) in rest.iter().enumerate().skip(word.len()) {
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Part::Done(i + 1),
            Some(_) | None => {}
        }
    }
    Part::Open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_has_no_address_and_makes_no_frame() {
        // The line comes from the top page of the page's own origin.
        assert!(!SCRIPT.contains("://"), "a fixed address in the script");
        assert!(
            !SCRIPT.contains("createElement"),
            "the script makes an element"
        );
        assert!(SCRIPT.contains("G.top.postMessage(HELLO, location.origin,"));
        assert!(SCRIPT.len() < 9 * 1024, "{} bytes", SCRIPT.len());
    }

    fn insert_all(pieces: &[&[u8]]) -> Vec<u8> {
        let mut ins = Inserter::new();
        let mut out = VecDeque::new();
        for p in pieces {
            ins.push(Bytes::copy_from_slice(p), &mut out);
        }
        ins.finish(&mut out);
        out.iter().flat_map(|b| b.iter().copied()).collect()
    }

    fn with_tag(before: &str, after: &str) -> Vec<u8> {
        [before.as_bytes(), &tag(), after.as_bytes()].concat()
    }

    #[test]
    fn base64_is_right() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xff, 0xfe, 0xfd, 0xfc]), "//79/A==");
    }

    #[test]
    fn the_place_of_the_script() {
        for (page, at) in [
            (
                "<!doctype html><html><head><title>x",
                "<!doctype html><html><head>",
            ),
            (
                "\u{feff}<!-- a --> <!DOCTYPE html>\n<HTML lang=en>\n<Head data-x=\"a>b\">x",
                "\u{feff}<!-- a --> <!DOCTYPE html>\n<HTML lang=en>\n<Head data-x=\"a>b\">",
            ),
            ("<!doctype html><title>x</title>", "<!doctype html>"),
            ("<!doctype html><header>x", "<!doctype html>"),
            ("<html><body>x", "<html>"),
            ("hello", ""),
            ("<!-->x", "<!-->"),
            (
                "<!doctype html><html><!-- c --><head>",
                "<!doctype html><html><!-- c --><head>",
            ),
            ("<!doctype html>", "<!doctype html>"),
            ("", ""),
        ] {
            let rest = &page[at.len()..];
            assert_eq!(insert_all(&[page.as_bytes()]), with_tag(at, rest), "{page}");
        }
    }

    #[test]
    fn the_place_is_the_same_at_every_split() {
        let page = "\u{feff}<!-- a -- b --><!doctype html>\n<html lang='x>y'>\n<head>\n<meta charset=utf-8>";
        let want = insert_all(&[page.as_bytes()]);
        let bytes = page.as_bytes();
        for i in 0..=bytes.len() {
            for j in i..=bytes.len() {
                assert_eq!(
                    insert_all(&[&bytes[..i], &bytes[i..j], &bytes[j..]]),
                    want,
                    "{i} {j}"
                );
            }
        }
    }

    #[test]
    fn no_more_than_the_lookahead_is_held() {
        let mut ins = Inserter::new();
        let mut out = VecDeque::new();
        ins.push(Bytes::from_static(b"<!-- "), &mut out);
        for _ in 0..(LOOKAHEAD / 1024) {
            assert!(out.is_empty());
            ins.push(Bytes::from(vec![b'x'; 1024]), &mut out);
        }
        assert!(!out.is_empty());
        assert_eq!(out[0], tag());
    }

    #[test]
    fn csp_gets_the_hash_where_scripts_are_limited() {
        let h = "'sha256-H'";
        for (csp, want) in [
            (
                "default-src 'self'; script-src 'nonce-x' 'strict-dynamic'",
                Some("default-src 'self'; script-src 'nonce-x' 'strict-dynamic' 'sha256-H'"),
            ),
            ("default-src 'self'", Some("default-src 'self' 'sha256-H'")),
            ("default-src 'self' 'unsafe-inline'", None),
            (
                "script-src 'unsafe-inline' 'nonce-a'",
                Some("script-src 'unsafe-inline' 'nonce-a' 'sha256-H'"),
            ),
            (
                "default-src 'none'; script-src 'none'",
                Some("default-src 'none'; script-src 'sha256-H'"),
            ),
            ("frame-ancestors 'self'", None),
            (
                "img-src *, script-src 'self' ;x",
                Some("img-src *, script-src 'self' 'sha256-H' ;x"),
            ),
            (
                "script-src-elem 'self'; script-src 'self'; script-src 'none'",
                Some(
                    "script-src-elem 'self' 'sha256-H'; script-src 'self' 'sha256-H'; script-src 'none'",
                ),
            ),
            ("script-src 'self' 'sha256-H'", None),
        ] {
            assert_eq!(patch_csp(csp, h).as_deref(), want, "{csp}");
        }
    }
}
