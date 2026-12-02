// SPDX-License-Identifier: AGPL-3.0-only

//! Named watches: changes in batches, with their metadata or content, from
//! where the app last got to.
//!
//! A [`Watch`] with a `name` does not call `on-change`. The kernel keeps, for
//! each named watch, the versions of the files that the app last heard of: its
//! **position**. When files change, the kernel compares the files there now
//! with the position, and sends what is different to the app's own
//! `wasi:http` handler:
//!
//! ```text
//! POST /.well-known/fileos/watch/<name>
//! fileos-event: watch
//! fileos-position: <the position after these changes>
//! content-type: multipart/mixed; boundary=<boundary>
//! ```
//!
//! The body has one part for each change (RFC 2046), with these headers:
//!
//! | Header           | What it is                                                  |
//! | ---------------- | ----------------------------------------------------------- |
//! | `fileos-path`    | The path in the app's view, with `%` escapes                |
//! | `fileos-change`  | `made`, `changed` or `deleted`                              |
//! | `fileos-size`    | With `meta` or `content`: the size in bytes                 |
//! | `fileos-version` | With `meta` or `content`: the ID of the version             |
//! | `fileos-author`  | With `meta` or `content`: the key that wrote it             |
//! | `fileos-time`    | With `meta` or `content`: when, in milliseconds since 1970  |
//! | `fileos-content` | With `content`: `yes`, or `too-large` when over the limit   |
//!
//! A part with `content` and no `fileos-content` is of a file that the app
//! may see and not read.
//!
//! With `fileos-content: yes`, the body of the part is the content of the
//! file. When the app answers with a status below 400, the position moves
//! on. When it does not, the same changes come again later: each change comes
//! at least once. Requests from outside never reach paths under
//! `/.well-known/fileos/`.
//!
//! Because the kernel compares files and not events, changes made while the
//! app or the node was not running are not lost (`since = "last"`), and many
//! changes to one file in a short time come as one.

use std::time::Duration;

use fileos_core::{Error, Hash};
use serde::Deserialize;

use crate::{ChangeKind, Meta, Watch};

/// Where the kernel sends the changes of a named watch:
/// `POST /.well-known/fileos/watch/<name>`, with `fileos-event: watch`.
pub const WATCH_PATH: &str = "/.well-known/fileos/watch/";

/// The most content sent with one change when the watch gives no `limit`.
pub const DEFAULT_LIMIT: u64 = 1 << 20;

/// The most content that a watch may ask for with one change.
pub const MAX_LIMIT: u64 = 16 << 20;

/// The most changes that a watch may ask for in one call.
pub const MAX_CHANGES: usize = 1000;

/// The most content in the body of one call, all changes together. A
/// change whose content does not fit comes in the next call; one change
/// always fits, as [`MAX_LIMIT`] is less.
pub const MAX_BODY: u64 = 64 << 20;

/// What comes with each change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Include {
    /// Only the path and the kind of change.
    #[default]
    None,
    /// Also the size, the version, the author and the time.
    Meta,
    /// Also the content, up to the limit.
    Content,
}

/// How changes are put together into one call.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Batch {
    /// The most changes in one call. 100 when not given.
    #[serde(default)]
    pub changes: Option<usize>,
    /// How long to wait after a change, for more changes, before the call:
    /// a number and `ms`, `s` or `m`, at most 10 minutes. No wait when not
    /// given.
    #[serde(default)]
    pub wait: Option<String>,
}

/// Where a named watch starts when the app starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Since {
    /// Go on from the position the app last got to, also over restarts. The
    /// first time, every file that is there comes as `made`.
    #[default]
    Last,
    /// Only changes made after the app starts on this node.
    Now,
}

/// Reads a time such as `500ms`, `2s` or `1m`.
///
/// # Errors
///
/// When it is not a number and a unit.
pub fn duration(text: &str) -> Result<Duration, Error> {
    let bad = || Error::invalid(format!("not a time: {text:?}"));
    let (number, unit) = text
        .find(|c: char| !c.is_ascii_digit())
        .map(|i| text.split_at(i))
        .ok_or_else(bad)?;
    let n: u64 = number.parse().map_err(|_e| bad())?;
    match unit {
        "ms" => Ok(Duration::from_millis(n)),
        "s" => Ok(Duration::from_secs(n)),
        "m" => Ok(Duration::from_secs(n.saturating_mul(60))),
        _ => Err(bad()),
    }
}

impl Watch {
    /// What comes with each change.
    pub fn include(&self) -> Include {
        self.include.unwrap_or_default()
    }

    /// The most bytes of content sent with one change.
    pub fn limit(&self) -> u64 {
        self.limit.unwrap_or(DEFAULT_LIMIT)
    }

    /// The most changes in one call.
    pub fn batch_changes(&self) -> usize {
        self.batch.as_ref().and_then(|b| b.changes).unwrap_or(100)
    }

    /// How long to wait for more changes before a call.
    pub fn batch_wait(&self) -> Duration {
        self.batch
            .as_ref()
            .and_then(|b| b.wait.as_deref())
            .and_then(|w| duration(w).ok())
            .unwrap_or_default()
    }

    /// Where the watch starts when the app starts.
    pub fn since(&self) -> Since {
        self.since.unwrap_or_default()
    }

    /// Checks the options of the watch.
    ///
    /// # Errors
    ///
    /// When an option is not valid, or needs a name and the watch has none.
    pub fn check(&self) -> Result<(), Error> {
        let Some(name) = &self.name else {
            if self.include.is_some()
                || self.limit.is_some()
                || self.batch.is_some()
                || self.since.is_some()
            {
                return Err(Error::invalid(format!(
                    "the watch of {} needs a name for include, limit, batch or since",
                    self.path
                )));
            }
            return Ok(());
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(Error::invalid(format!(
                "a watch name has letters, digits, - and _: {name:?}"
            )));
        }
        if self.limit.is_some_and(|l| l > MAX_LIMIT) {
            return Err(Error::invalid(format!(
                "the limit of the watch {name} is more than {MAX_LIMIT} bytes"
            )));
        }
        if let Some(batch) = &self.batch {
            if batch.changes == Some(0) {
                return Err(Error::invalid(format!(
                    "the watch {name} sends at least one change at a time"
                )));
            }
            if batch.changes.is_some_and(|n| n > MAX_CHANGES) {
                return Err(Error::invalid(format!(
                    "the watch {name} sends at most {MAX_CHANGES} changes at a time"
                )));
            }
            if let Some(wait) = &batch.wait
                && duration(wait)? > Duration::from_secs(600)
            {
                return Err(Error::invalid(format!(
                    "the watch {name} waits at most 10 minutes"
                )));
            }
        }
        Ok(())
    }
}

/// One change, as a named watch sends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The path in the app's view.
    pub path: String,
    pub kind: ChangeKind,
    /// With `meta` or `content`, when the file is there.
    pub meta: Option<Meta>,
    /// With `content`: the bytes, or `None` when the file is larger than the
    /// limit or deleted.
    pub content: Option<Vec<u8>>,
}

fn kind_name(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Made => "made",
        ChangeKind::Changed => "changed",
        ChangeKind::Deleted => "deleted",
    }
}

/// `%` escapes for a path in a header: all but letters, digits and `-._~/`.
fn escape(path: &str) -> String {
    path.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The body of a call for these changes, and its content type. `limit` is
/// the most content of one change.
pub fn encode(changes: &[Change], include: Include, limit: u64) -> (String, Vec<u8>) {
    let mut parts = Vec::new();
    for c in changes {
        let mut head = format!(
            "fileos-path: {}\r\nfileos-change: {}\r\n",
            escape(&c.path),
            kind_name(c.kind)
        );
        if let (Some(meta), Include::Meta | Include::Content) = (&c.meta, include) {
            head += &format!(
                "fileos-size: {}\r\nfileos-version: {}\r\nfileos-author: {}\r\nfileos-time: {}\r\n",
                meta.size, meta.version, meta.author, meta.time
            );
        }
        let mut body = Vec::new();
        if include == Include::Content && c.kind != ChangeKind::Deleted {
            match &c.content {
                Some(bytes) => {
                    head += &format!("fileos-content: yes\r\ncontent-length: {}\r\n", bytes.len());
                    body.clone_from(bytes);
                }
                None if c.meta.as_ref().is_some_and(|m| m.size > limit) => {
                    head += "fileos-content: too-large\r\n";
                }
                None => {}
            }
        }
        parts.push((head, body));
    }
    // A boundary that is in no part.
    let mut seed = Hash::of_value(&changes.iter().map(|c| &c.path).collect::<Vec<_>>());
    let boundary = loop {
        let b = format!("fileos-{}", &seed.to_string()[..24]);
        let found = parts
            .iter()
            .any(|(h, body)| h.contains(&b) || body.windows(b.len()).any(|w| w == b.as_bytes()));
        if !found {
            break b;
        }
        seed = Hash::of(&seed.0);
    };
    let mut out = Vec::new();
    for (head, body) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n{head}\r\n").as_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/mixed; boundary={boundary}"), out)
}

#[cfg(test)]
mod tests {
    use super::{Change, Include, duration, encode};
    use crate::{ChangeKind, Meta};

    #[test]
    fn options_need_a_name() {
        use super::{Batch, Since};
        use crate::Watch;
        let named = |name: &str| Watch {
            path: "/photos".into(),
            name: Some(name.into()),
            include: Some(Include::Content),
            batch: Some(Batch {
                changes: Some(10),
                wait: Some("200ms".into()),
            }),
            since: Some(Since::Now),
            ..Watch::default()
        };
        named("photos").check().unwrap();
        assert_eq!(named("photos").batch_wait().as_millis(), 200);
        assert_eq!(named("photos").limit(), super::DEFAULT_LIMIT);
        named("a b").check().unwrap_err();
        Watch {
            name: None,
            ..named("photos")
        }
        .check()
        .unwrap_err();
        Watch {
            limit: Some(super::MAX_LIMIT + 1),
            ..named("photos")
        }
        .check()
        .unwrap_err();
        for changes in [0, super::MAX_CHANGES + 1] {
            Watch {
                batch: Some(Batch {
                    changes: Some(changes),
                    wait: None,
                }),
                ..named("photos")
            }
            .check()
            .unwrap_err();
        }
        Watch::default().check().unwrap();
    }

    #[test]
    fn times_are_read() {
        assert_eq!(duration("500ms").unwrap().as_millis(), 500);
        assert_eq!(duration("2s").unwrap().as_secs(), 2);
        assert_eq!(duration("3m").unwrap().as_secs(), 180);
        duration("2h").unwrap_err();
        duration("s").unwrap_err();
    }

    #[test]
    fn changes_go_in_one_multipart_body() {
        let changes = [
            Change {
                path: "/photos/a b.png".into(),
                kind: ChangeKind::Made,
                meta: Some(Meta {
                    size: 3,
                    version: "v1".into(),
                    author: "k".into(),
                    time: 7,
                }),
                content: Some(b"abc".to_vec()),
            },
            Change {
                path: "/photos/old.png".into(),
                kind: ChangeKind::Deleted,
                meta: None,
                content: None,
            },
        ];
        let (kind, body) = encode(&changes, Include::Content, 10);
        let boundary = kind.strip_prefix("multipart/mixed; boundary=").unwrap();
        let text = String::from_utf8(body).unwrap();
        assert_eq!(
            text,
            format!(
                "--{boundary}\r\nfileos-path: /photos/a%20b.png\r\nfileos-change: made\r\n\
                 fileos-size: 3\r\nfileos-version: v1\r\nfileos-author: k\r\nfileos-time: 7\r\n\
                 fileos-content: yes\r\ncontent-length: 3\r\n\r\nabc\r\n\
                 --{boundary}\r\nfileos-path: /photos/old.png\r\nfileos-change: deleted\r\n\r\n\r\n\
                 --{boundary}--\r\n"
            )
        );
        let (_, body) = encode(&changes, Include::None, 10);
        assert!(!String::from_utf8(body).unwrap().contains("fileos-size"));
    }
}
