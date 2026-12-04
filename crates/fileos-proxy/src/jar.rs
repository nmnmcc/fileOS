// SPDX-License-Identifier: AGPL-3.0-only

//! The cookie jars of outside services, kept on the authority.
//!
//! An answer that a Service Worker makes cannot set cookies in the
//! browser, so the authority keeps them: one jar for each browser session
//! family and service. `Set-Cookie` from a service goes into its jar, and
//! the `Cookie` header to the service comes only from the jar. Cookies
//! that page scripts may read (not `HttpOnly`) are also given to the
//! Service Worker, which puts them in the browser with the Cookie Store
//! API ([`Jars::visible`]).
//!
//! The rules are those of RFC 6265bis for a browser, with one change:
//! **every service is its own host.** A cookie with a `Domain` attribute
//! (the app domain, or another service) is kept as a host-only cookie of
//! the service that set it, and is never sent to another service. Path,
//! `Expires` and `Max-Age` (no more than 400 days), `Secure`, `HttpOnly`,
//! `SameSite`, the `__Host-` and `__Secure-` prefixes and `Partitioned`
//! are kept as browsers keep them. Every service origin is `https`, so
//! `Secure` cookies are always taken and sent.
//!
//! `SameSite` uses [`Context`]: in fileOS each service is its own site, so
//! a request from another service of the same app domain is cross-site
//! here, even though the browser takes it as same-site.
//!
//! This module is sans-IO: the time comes from the caller, in seconds since
//! 1970 (`now`).
//!
//! # Owner, time kept and limits
//!
//! - **Owner:** the authority, for one session family (the sign-ins of one
//!   browser) and one service. The family takes the jars with it: when a
//!   session is taken back, [`Jars::drop_family`] drops its jars.
//! - **Time kept:** until the cookie's end time (at most 400 days), until
//!   the service deletes it, or until the authority stops. Jars are in
//!   memory only.
//! - **Limits** ([`Caps`]): 64 cookies and 16 KiB in one jar, and 4096
//!   jars. When a jar is full, the cookies used least lately are dropped
//!   first; when there are too many jars, the jar used least lately is
//!   dropped. At the default caps, all jars together are at most 64 MiB.

use std::collections::HashMap;

/// A session family: the sign-ins of one browser, as the authority names
/// them.
pub type Family = [u8; 32];

/// The most seconds a cookie is kept (400 days, as RFC 6265bis says).
pub const MAX_AGE: u64 = 400 * 24 * 60 * 60;

/// The limits of the jars.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Cookies in one jar.
    pub per_service: usize,
    /// Bytes of names, values and paths in one jar.
    pub bytes: usize,
    /// Jars in all.
    pub sessions: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            per_service: 64,
            bytes: 16 * 1024,
            sessions: 4096,
        }
    }
}

/// The `SameSite` attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    /// Sent only from the service's own origin.
    Strict,
    /// Also sent with a top-level navigation from another site that does
    /// not change anything (GET or HEAD). This is the default, as in
    /// Chromium.
    Lax,
    /// Sent with every request.
    None,
}

/// Where a request comes from, for `SameSite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// From the service's own origin, or typed by the person.
    SameOrigin,
    /// A top-level navigation from another site, with GET or HEAD.
    CrossSiteNavigation,
    /// Any other request from another site, other services included.
    CrossSite,
}

/// A cookie that page scripts may read, for the Cookie Store API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptCookie {
    /// The name.
    pub name: String,
    /// The value.
    pub value: String,
    /// The path.
    pub path: String,
    /// The end time in seconds since 1970, or `None` for a session cookie.
    pub expires: Option<u64>,
    /// The `SameSite` attribute.
    pub same_site: SameSite,
}

/// A change to the cookies page scripts may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieChange {
    /// The browser keeps this cookie, in the place of one with the same
    /// name and path.
    Set(ScriptCookie),
    /// The browser drops the cookie with this name and path.
    Removed {
        /// The name.
        name: String,
        /// The path.
        path: String,
    },
}

#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    path: String,
    expires: Option<u64>,
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    partitioned: bool,
    /// When it was first made, as a number from `Jars::seq`.
    created: u64,
    /// When it was last set or sent, as a number from `Jars::seq`.
    used: u64,
}

impl Cookie {
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + self.path.len()
    }

    fn live(&self, now: u64) -> bool {
        self.expires.is_none_or(|e| e > now)
    }

    fn script(&self) -> ScriptCookie {
        ScriptCookie {
            name: self.name.clone(),
            value: self.value.clone(),
            path: self.path.clone(),
            expires: self.expires,
            same_site: self.same_site,
        }
    }

    fn removed(&self) -> CookieChange {
        CookieChange::Removed {
            name: self.name.clone(),
            path: self.path.clone(),
        }
    }
}

#[derive(Debug, Default)]
struct Jar {
    cookies: Vec<Cookie>,
    used: u64,
}

/// Every cookie jar on the authority: one for each session family and
/// service.
#[derive(Debug, Default)]
pub struct Jars {
    jars: HashMap<(Family, String), Jar>,
    caps: Caps,
    seq: u64,
}

impl Jars {
    /// No jars yet, with these limits.
    pub fn new(caps: Caps) -> Self {
        Self {
            jars: HashMap::new(),
            caps,
            seq: 0,
        }
    }

    /// How many jars there are.
    pub fn len(&self) -> usize {
        self.jars.len()
    }

    /// Whether there are no jars.
    pub fn is_empty(&self) -> bool {
        self.jars.is_empty()
    }

    fn next(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Takes one `Set-Cookie` value from an answer of `service` to a
    /// request for `request_path`. Gives back what changes for page
    /// scripts: nothing for an `HttpOnly` cookie, or a cookie that is not
    /// taken. A cookie that is not taken (bad, or against a prefix rule)
    /// changes nothing.
    pub fn store(
        &mut self,
        family: &Family,
        service: &str,
        set_cookie: &[u8],
        request_path: &str,
        now: u64,
    ) -> Vec<CookieChange> {
        let Some(parsed) = parse(set_cookie, request_path, now) else {
            return Vec::new();
        };
        let seq = self.next();
        let caps = self.caps;
        let key = (*family, service.to_owned());
        let new_jar = !self.jars.contains_key(&key);
        let jar = self.jars.entry(key).or_default();
        jar.used = seq;
        let mut changes = Vec::new();
        let mut created = seq;
        if let Some(i) = jar
            .cookies
            .iter()
            .position(|c| c.name == parsed.name && c.path == parsed.path)
        {
            let old = jar.cookies.remove(i);
            created = old.created;
            if !old.http_only && parsed.http_only {
                changes.push(old.removed());
            }
        }
        let cookie = Cookie {
            name: parsed.name,
            value: parsed.value,
            path: parsed.path,
            expires: parsed.expires,
            secure: parsed.secure,
            http_only: parsed.http_only,
            same_site: parsed.same_site,
            partitioned: parsed.partitioned,
            created,
            used: seq,
        };
        if cookie.live(now) {
            if !cookie.http_only {
                changes.push(CookieChange::Set(cookie.script()));
            }
            jar.cookies.push(cookie);
        } else if !cookie.http_only {
            changes.push(cookie.removed());
        }
        // Over the limits: drop cookies that have ended, then the ones used
        // least lately.
        jar.cookies.retain(|c| {
            let keep = c.live(now);
            if !keep && !c.http_only {
                changes.push(c.removed());
            }
            keep
        });
        while jar.cookies.len() > caps.per_service
            || jar.cookies.iter().map(Cookie::size).sum::<usize>() > caps.bytes
        {
            let Some(i) = (0..jar.cookies.len()).min_by_key(|&i| jar.cookies[i].used) else {
                break;
            };
            let old = jar.cookies.remove(i);
            if !old.http_only {
                changes.push(old.removed());
            }
        }
        if new_jar {
            while self.jars.len() > caps.sessions {
                let Some(oldest) = self
                    .jars
                    .iter()
                    .min_by_key(|(_, j)| j.used)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.jars.remove(&oldest);
            }
        }
        changes
    }

    /// The value of the `Cookie` header for a request of `service` for
    /// `request_path`, or `None` when no cookie goes with it. Longer paths
    /// come first, then older cookies, as in browsers.
    pub fn cookie_header(
        &mut self,
        family: &Family,
        service: &str,
        request_path: &str,
        context: Context,
        now: u64,
    ) -> Option<String> {
        let seq = self.next();
        let jar = self.jars.get_mut(&(*family, service.to_owned()))?;
        jar.used = seq;
        jar.cookies.retain(|c| c.live(now));
        let mut sent: Vec<&mut Cookie> = jar
            .cookies
            .iter_mut()
            .filter(|c| path_matches(&c.path, request_path))
            .filter(|c| match c.same_site {
                SameSite::Strict => context == Context::SameOrigin,
                SameSite::Lax => context != Context::CrossSite,
                SameSite::None => true,
            })
            .collect();
        if sent.is_empty() {
            return None;
        }
        sent.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created.cmp(&b.created))
        });
        let mut header = String::new();
        for c in sent {
            c.used = seq;
            if !header.is_empty() {
                header.push_str("; ");
            }
            if !c.name.is_empty() {
                header.push_str(&c.name);
                header.push('=');
            }
            header.push_str(&c.value);
        }
        Some(header)
    }

    /// The cookies of `service` that page scripts may read (not
    /// `HttpOnly`), for the Cookie Store API.
    pub fn visible(&self, family: &Family, service: &str, now: u64) -> Vec<ScriptCookie> {
        self.jars
            .get(&(*family, service.to_owned()))
            .map(|j| {
                j.cookies
                    .iter()
                    .filter(|c| !c.http_only && c.live(now))
                    .map(Cookie::script)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drops every jar of a session family, when the session is taken back.
    pub fn drop_family(&mut self, family: &Family) {
        self.jars.retain(|(f, _), _| f != family);
    }

    /// Whether a jar has a cookie with this name that is `Secure` and
    /// `Partitioned`. For tests of the attributes.
    #[doc(hidden)]
    pub fn flags(&self, family: &Family, service: &str, name: &str) -> Option<(bool, bool)> {
        self.jars
            .get(&(*family, service.to_owned()))?
            .cookies
            .iter()
            .find(|c| c.name == name)
            .map(|c| (c.secure, c.partitioned))
    }
}

struct Parsed {
    name: String,
    value: String,
    path: String,
    expires: Option<u64>,
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    partitioned: bool,
}

/// Parses a `Set-Cookie` value as RFC 6265bis says (section 5.6), and
/// checks the rules for storing it (section 5.7). `None` when the cookie
/// is not taken.
fn parse(set_cookie: &[u8], request_path: &str, now: u64) -> Option<Parsed> {
    if set_cookie
        .iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0a..=0x1f | 0x7f))
    {
        return None;
    }
    let text = std::str::from_utf8(set_cookie).ok()?;
    let (pair, attributes) = text.split_once(';').unwrap_or((text, ""));
    let (name, value) = pair.split_once('=').unwrap_or(("", pair));
    let (name, value) = (trim(name), trim(value));
    if name.is_empty() && value.is_empty() || name.len() + value.len() > 4096 {
        return None;
    }
    let mut max_age: Option<i64> = None;
    let mut expires: Option<u64> = None;
    let mut has_domain = false;
    let mut path: Option<String> = None;
    let (mut secure, mut http_only, mut partitioned) = (false, false, false);
    let mut same_site = SameSite::Lax;
    for attribute in attributes.split(';') {
        let (key, val) = attribute.split_once('=').unwrap_or((attribute, ""));
        let (key, val) = (trim(key), trim(val));
        if val.len() > 1024 {
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "expires" => {
                if let Some(t) = cookie_date(val) {
                    expires = Some(t);
                }
            }
            "max-age" => {
                let digits = val.strip_prefix('-').unwrap_or(val);
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    max_age = Some(if val.starts_with('-') {
                        -1
                    } else {
                        digits.parse::<i64>().unwrap_or(i64::MAX)
                    });
                }
            }
            "domain" => has_domain = !val.is_empty(),
            "path" => {
                path = Some(if val.starts_with('/') {
                    val.to_owned()
                } else {
                    default_path(request_path)
                });
            }
            "secure" => secure = true,
            "httponly" => http_only = true,
            "partitioned" => partitioned = true,
            "samesite" => {
                same_site = match val.to_ascii_lowercase().as_str() {
                    "strict" => SameSite::Strict,
                    "none" => SameSite::None,
                    _ => SameSite::Lax,
                };
            }
            _ => {}
        }
    }
    let last = now.saturating_add(MAX_AGE);
    let expires = match max_age {
        Some(age) if age <= 0 => Some(0),
        Some(age) => Some(now.saturating_add(age as u64).min(last)),
        None => expires.map(|e| e.min(last)),
    };
    let path_given = path.is_some();
    let path = path.unwrap_or_else(|| default_path(request_path));
    let lower = name.to_ascii_lowercase();
    if name.is_empty() {
        let v = value.to_ascii_lowercase();
        if v.starts_with("__secure-") || v.starts_with("__host-") {
            return None;
        }
    }
    if lower.starts_with("__secure-") && !secure {
        return None;
    }
    if lower.starts_with("__host-") && !(secure && !has_domain && path_given && path == "/") {
        return None;
    }
    if !secure && (same_site == SameSite::None || partitioned) {
        return None;
    }
    Some(Parsed {
        name: name.to_owned(),
        value: value.to_owned(),
        path,
        expires,
        secure,
        http_only,
        same_site,
        partitioned,
    })
}

fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// The default path of a cookie (RFC 6265bis, section 5.1.4).
fn default_path(request_path: &str) -> String {
    let path = request_path.split('?').next().unwrap_or("");
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(_) if !path.starts_with('/') => "/".to_owned(),
        Some(i) => path[..i].to_owned(),
    }
}

/// Whether a request path matches a cookie path (RFC 6265bis, section
/// 5.1.4).
fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    let request_path = request_path.split('?').next().unwrap_or("");
    request_path == cookie_path
        || request_path.starts_with(cookie_path)
            && (cookie_path.ends_with('/')
                || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
}

/// Parses a cookie date (RFC 6265bis, section 5.1.1) into seconds since
/// 1970. A date before 1970 gives 0.
fn cookie_date(text: &str) -> Option<u64> {
    let delimiter = |c: char| matches!(c, '\t' | '\x20'..='\x2f' | '\x3b'..='\x40' | '\x5b'..='\x60' | '\x7b'..='\x7e');
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in text.split(delimiter).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(t) = hms(token)
        {
            time = Some(t);
        } else if day.is_none()
            && let Some(d) = digits(token, 1, 2)
        {
            day = Some(d);
        } else if month.is_none()
            && let Some(m) = month_of(token)
        {
            month = Some(m);
        } else if year.is_none()
            && let Some(y) = digits(token, 2, 4)
        {
            year = Some(y);
        }
    }
    let (h, mi, s) = time?;
    let (day, month, mut year) = (day?, month?, year?);
    if (70..=99).contains(&year) {
        year += 1900;
    } else if year <= 69 {
        year += 2000;
    }
    if !(1..=31).contains(&day) || year < 1601 || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day > days_in_month[month as usize - 1] {
        return None;
    }
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let secs = days * 86_400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s);
    Some(secs.max(0) as u64)
}

/// `1*2DIGIT ":" 1*2DIGIT ":" 1*2DIGIT`, then anything that does not start
/// with a digit.
fn hms(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.splitn(3, ':');
    let h = digits_exact(parts.next()?, 1, 2)?;
    let m = digits_exact(parts.next()?, 1, 2)?;
    let s = digits(parts.next()?, 1, 2)?;
    Some((h, m, s))
}

/// `min*max DIGIT`, then anything that does not start with a digit.
fn digits(token: &str, min: usize, max: usize) -> Option<u32> {
    let n = token.bytes().take_while(u8::is_ascii_digit).count();
    if n < min || n > max {
        return None;
    }
    token[..n].parse().ok()
}

fn digits_exact(token: &str, min: usize, max: usize) -> Option<u32> {
    if token.len() < min || token.len() > max || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

fn month_of(token: &str) -> Option<u32> {
    let head = token.get(..3)?.to_ascii_lowercase();
    let months = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    months.iter().position(|m| *m == head).map(|i| i as u32 + 1)
}

/// Days from 1970-01-01 (the algorithm of Howard Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: Family = [1; 32];
    const NOW: u64 = 1_800_000_000;

    fn header(j: &mut Jars, path: &str) -> String {
        j.cookie_header(&F, "s", path, Context::SameOrigin, NOW)
            .unwrap_or_default()
    }

    #[test]
    fn dates_parse_as_browsers_do() {
        assert_eq!(cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            cookie_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(
            cookie_date("Wednesday, 21-Oct-15 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(cookie_date("Wed Oct 21 07:28:00 2015"), Some(1_445_412_480));
        assert_eq!(
            cookie_date("Sat, 29 Feb 2020 00:00:00 GMT"),
            Some(1_582_934_400)
        );
        assert_eq!(cookie_date("Sat, 30 Feb 2020 00:00:00 GMT"), None);
        assert_eq!(cookie_date("Sat, 01 Jan 1600 00:00:00 GMT"), None);
        assert_eq!(cookie_date("01 Jan 1900 00:00:00"), Some(0));
        assert_eq!(cookie_date("not a date"), None);
    }

    #[test]
    fn paths_match_as_in_the_rfc() {
        assert_eq!(default_path("/"), "/");
        assert_eq!(default_path("/a"), "/");
        assert_eq!(default_path("/a/b?x=/y"), "/a");
        assert_eq!(default_path("a/b"), "/");
        assert!(path_matches("/api", "/api"));
        assert!(path_matches("/api", "/api/x"));
        assert!(path_matches("/api/", "/api/x"));
        assert!(!path_matches("/api", "/apix"));
        assert!(!path_matches("/api", "/"));
    }

    #[test]
    fn max_age_wins_and_deletes() {
        let mut j = Jars::default();
        j.store(
            &F,
            "s",
            b"a=1; Max-Age=100; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "/",
            NOW,
        );
        assert_eq!(header(&mut j, "/"), "a=1");
        assert_eq!(j.visible(&F, "s", NOW)[0].expires, Some(NOW + 100));
        assert_eq!(j.visible(&F, "s", NOW + 100), vec![]);
        assert_eq!(header(&mut j, "/"), "a=1");
        assert_eq!(
            j.store(&F, "s", b"a=; Max-Age=0", "/", NOW),
            vec![CookieChange::Removed {
                name: "a".into(),
                path: "/".into()
            }]
        );
        assert_eq!(header(&mut j, "/"), "");
        j.store(&F, "s", b"b=1; Max-Age=999999999", "/", NOW);
        assert_eq!(j.visible(&F, "s", NOW)[0].expires, Some(NOW + MAX_AGE));
    }

    #[test]
    fn prefixes_and_secure_rules_are_kept() {
        let mut j = Jars::default();
        for bad in [
            &b"__Secure-a=1"[..],
            b"__Host-a=1; Secure",
            b"__Host-a=1; Secure; Path=/; Domain=example.com",
            b"__host-a=1; Path=/",
            b"=__Host-a",
            b"n=1; SameSite=None",
            b"p=1; Partitioned",
            b"c=a\x01b",
        ] {
            assert_eq!(j.store(&F, "s", bad, "/", NOW), vec![]);
        }
        assert_eq!(header(&mut j, "/"), "");
        j.store(&F, "s", b"__Secure-a=1; Secure", "/", NOW);
        j.store(&F, "s", b"__Host-b=2; Secure; Path=/", "/", NOW);
        j.store(
            &F,
            "s",
            b"n=3; SameSite=None; Secure; Partitioned",
            "/",
            NOW,
        );
        assert_eq!(header(&mut j, "/"), "__Secure-a=1; __Host-b=2; n=3");
        assert_eq!(j.flags(&F, "s", "n"), Some((true, true)));
    }

    #[test]
    fn same_site_follows_the_context() {
        let mut j = Jars::default();
        j.store(&F, "s", b"strict=1; SameSite=Strict", "/", NOW);
        j.store(&F, "s", b"lax=1", "/", NOW);
        j.store(&F, "s", b"none=1; SameSite=None; Secure", "/", NOW);
        let h = |j: &mut Jars, c| j.cookie_header(&F, "s", "/", c, NOW).unwrap_or_default();
        assert_eq!(h(&mut j, Context::SameOrigin), "strict=1; lax=1; none=1");
        assert_eq!(h(&mut j, Context::CrossSiteNavigation), "lax=1; none=1");
        assert_eq!(h(&mut j, Context::CrossSite), "none=1");
    }

    #[test]
    fn longer_paths_come_first_and_a_new_value_keeps_its_place() {
        let mut j = Jars::default();
        j.store(&F, "s", b"a=1; Path=/", "/", NOW);
        j.store(&F, "s", b"b=1; Path=/api", "/", NOW);
        j.store(&F, "s", b"c=1", "/", NOW);
        j.store(&F, "s", b"a=2; Path=/", "/", NOW);
        assert_eq!(header(&mut j, "/api/x"), "b=1; a=2; c=1");
        assert_eq!(header(&mut j, "/"), "a=2; c=1");
    }
}
