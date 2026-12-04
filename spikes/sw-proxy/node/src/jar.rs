// SPDX-License-Identifier: AGPL-3.0-only

//! The cookie jar on the node: one for every browser session and service.
//!
//! A Service Worker answer cannot set cookies, so the node keeps them. Each
//! service has its own origin (one host), so the jar keeps only name, path,
//! end time and HttpOnly. Cookies that page scripts can read (not HttpOnly)
//! are also sent to the Service Worker, which puts them in the browser with
//! the Cookie Store API.

use std::time::{Duration, SystemTime};

use serde::Serialize;

#[derive(Clone, Debug)]
struct Stored {
    name: String,
    value: String,
    path: String,
    expires: Option<SystemTime>,
    http_only: bool,
}

#[derive(Default)]
pub struct Jar {
    cookies: Vec<Stored>,
}

/// A cookie for the browser to keep, sent to the Service Worker.
#[derive(Serialize, Clone, Debug)]
pub struct Mirror {
    pub name: String,
    pub value: String,
    pub path: String,
    /// Milliseconds since 1970, or `None` for a session cookie.
    pub expires: Option<u64>,
    /// True when the cookie is to be taken away.
    pub delete: bool,
}

fn default_path(req_path: &str) -> String {
    match req_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => req_path[..i].to_string(),
    }
}

fn path_matches(cookie_path: &str, req_path: &str) -> bool {
    req_path == cookie_path
        || (req_path.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || req_path[cookie_path.len()..].starts_with('/')))
}

impl Jar {
    /// Keeps a `Set-Cookie` value. Gives back what the browser must keep,
    /// for a cookie page scripts can read.
    pub fn store(&mut self, set_cookie: &str, req_path: &str) -> Option<Mirror> {
        let c = cookie::Cookie::parse(set_cookie.to_string()).ok()?;
        let path = c
            .path()
            .filter(|p| p.starts_with('/'))
            .map(str::to_string)
            .unwrap_or_else(|| default_path(req_path));
        let now = SystemTime::now();
        let expires = if let Some(age) = c.max_age() {
            let secs = age.whole_seconds();
            Some(if secs <= 0 {
                SystemTime::UNIX_EPOCH
            } else {
                now + Duration::from_secs(secs as u64)
            })
        } else {
            c.expires_datetime().map(|t| {
                SystemTime::UNIX_EPOCH + Duration::from_secs(t.unix_timestamp().max(0) as u64)
            })
        };
        let http_only = c.http_only().unwrap_or(false);
        let name = c.name().to_string();
        self.cookies.retain(|s| !(s.name == name && s.path == path));
        let delete = expires.is_some_and(|e| e <= now);
        if !delete {
            self.cookies.push(Stored {
                name: name.clone(),
                value: c.value().to_string(),
                path: path.clone(),
                expires,
                http_only,
            });
        }
        if http_only {
            return None;
        }
        Some(Mirror {
            name,
            value: c.value().to_string(),
            path,
            expires: expires
                .and_then(|e| e.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64),
            delete,
        })
    }

    /// The `Cookie` header for a request. When the browser sent the cookies
    /// scripts can read (`browser` is `Some`), the browser is right for
    /// those, and the jar gives only HttpOnly cookies. Without the Cookie
    /// Store API the jar gives all.
    pub fn request_header(
        &mut self,
        req_path: &str,
        browser: Option<&[(String, String)]>,
    ) -> String {
        let now = SystemTime::now();
        self.cookies.retain(|c| c.expires.is_none_or(|e| e > now));
        let mut matching: Vec<&Stored> = self
            .cookies
            .iter()
            .filter(|c| path_matches(&c.path, req_path))
            .filter(|c| browser.is_none() || c.http_only)
            .collect();
        // Longer paths first, as browsers do.
        matching.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
        let mut parts: Vec<String> = matching
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if let Some(b) = browser {
            for (n, v) in b {
                parts.push(format!("{n}={v}"));
            }
        }
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_only_stays_on_the_node_and_the_rest_is_mirrored() {
        let mut j = Jar::default();
        assert!(j.store("sid=secret; HttpOnly; Path=/", "/login").is_none());
        let m = j.store("ui=1; Path=/", "/login").expect("mirror");
        assert_eq!(m.name, "ui");
        assert_eq!(j.request_header("/x", None), "sid=secret; ui=1");
        let browser = vec![("ui".to_string(), "2".to_string())];
        assert_eq!(j.request_header("/x", Some(&browser)), "sid=secret; ui=2");
    }

    #[test]
    fn max_age_zero_deletes() {
        let mut j = Jar::default();
        j.store("sid=a; HttpOnly; Path=/", "/");
        j.store("sid=; HttpOnly; Path=/; Max-Age=0", "/");
        assert_eq!(j.request_header("/", None), "");
        let m = j.store("ui=; Path=/; Max-Age=0", "/").expect("mirror");
        assert!(m.delete);
    }

    #[test]
    fn paths_match_like_browsers() {
        let mut j = Jar::default();
        j.store("a=1; Path=/api", "/");
        assert_eq!(j.request_header("/api/x", None), "a=1");
        assert_eq!(j.request_header("/apix", None), "");
        assert_eq!(j.request_header("/", None), "");
    }
}
