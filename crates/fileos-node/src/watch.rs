// SPDX-License-Identifier: AGPL-3.0-only

//! Named watches of apps: changes in batches, with their metadata or
//! content, from the position the app last got to (see
//! `fileos_runtime::watch`).
//!
//! The kernel keeps the position of each named watch: the version of each
//! file that the app last heard of. To send changes, it compares the files
//! that the watch sees now with the position. So changes made while the app
//! or the node was not running are found, and many changes to one file come
//! as one. Only one call for a watch runs at a time, so changes come in
//! order. When the app fails, the same changes come again after a short time.
//! Only the node whose turn it is for `change` events of the app sends.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use fileos_core::{Error, Hash};
use fileos_runtime::watch::{Change, Include, Since, WATCH_PATH, encode};
use fileos_runtime::{ChangeKind, FsError, Meta, Watch};
use fileos_space::Permission;
use fileos_space::work::{self, Kind as EventKind};

use super::{Inner, Node, Shared, ViewMount, grant_text, lock, newest_version};

/// How long to wait before the same changes come again, after the app
/// failed.
const RETRY: Duration = Duration::from_secs(10);

/// A named watch of an app, and its state on this node.
pub(super) struct NamedWatch {
    /// The ID of the app's origin, for its `wasi:http` handler.
    http: String,
    watch: Watch,
    /// The position: the version of each file the app last heard of. `None`
    /// until it is read from the store.
    position: Option<BTreeMap<String, String>>,
    /// True while a task sends the changes.
    running: bool,
    /// True when more changes came while the task ran.
    again: bool,
}

/// Named watches, by the ID in the app's manifest and the name of the watch.
pub(super) type NamedWatches = BTreeMap<(String, String), NamedWatch>;

impl Node {
    /// Starts to send the changes of named watches, from where each one got
    /// to. Call it once, inside a Tokio runtime. Changes found before this
    /// wait until then, unless a change is seen inside a Tokio runtime
    /// first: that also starts them.
    pub fn start_watches(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *lock(&self.shared.tokio) = Some(handle);
        }
        let all: Vec<(String, String)> = lock(&self.shared.named).keys().cloned().collect();
        for key in all {
            trigger(&self.shared, key);
        }
    }

    /// Keeps the named watches of an app that starts.
    pub(super) fn add_named_watches(&self, app: &str, http: &str, watches: &[Watch]) {
        for watch in watches {
            let Some(name) = watch.name.clone() else {
                continue;
            };
            // With `since = "now"`, the position is what is there now.
            let position = (watch.since() == Since::Now).then(|| {
                self.inner()
                    .view_files(app, watch)
                    .into_iter()
                    .map(|(path, (meta, _))| (path, meta.version))
                    .collect()
            });
            lock(&self.shared.named).insert(
                (app.to_string(), name.clone()),
                NamedWatch {
                    http: http.to_string(),
                    watch: watch.clone(),
                    position,
                    running: false,
                    again: false,
                },
            );
            trigger(&self.shared, (app.to_string(), name));
        }
    }
}

/// Starts a task that sends the changes of a named watch, or tells the
/// running one to look again.
pub(super) fn trigger(shared: &Arc<Shared>, key: (String, String)) {
    let handle = match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            *lock(&shared.tokio) = Some(handle.clone());
            Some(handle)
        }
        Err(_) => lock(&shared.tokio).clone(),
    };
    let mut named = lock(&shared.named);
    let Some(w) = named.get_mut(&key) else {
        return;
    };
    if w.running {
        w.again = true;
        return;
    }
    let Some(handle) = handle else {
        // Sent once there is a runtime (`start_watches`).
        return;
    };
    w.running = true;
    w.again = false;
    drop(named);
    handle.spawn(run(Arc::downgrade(shared), key));
}

/// Sends the changes of one named watch until there are no more.
async fn run(shared: Weak<Shared>, key: (String, String)) {
    loop {
        let Some(wait) = shared
            .upgrade()
            .and_then(|s| lock(&s.named).get(&key).map(|w| w.watch.batch_wait()))
        else {
            return;
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let Some(s) = shared.upgrade() else {
            return;
        };
        if let Some(w) = lock(&s.named).get_mut(&key) {
            w.again = false;
        }
        match send(&s, &key).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("watch {} of {}: {e}", key.1, key.0);
                drop(s);
                tokio::time::sleep(RETRY).await;
                continue;
            }
        }
        let mut named = lock(&s.named);
        let Some(w) = named.get_mut(&key) else {
            return;
        };
        if !w.again {
            w.running = false;
            return;
        }
    }
}

/// Sends one batch of changes. Says if more changes wait.
async fn send(shared: &Arc<Shared>, key: &(String, String)) -> Result<bool, Error> {
    let (app, name) = key;
    // Like other change events, a named watch is sent by the first online
    // node of the list of nodes for `change` of the app. Each node keeps its
    // own position, so a node that takes over sends what it has not sent
    // (at least once).
    {
        let inner = lock(&shared.inner);
        let list = inner.event_list(&super::app_id(app), EventKind::Change);
        if work::rank(&list, inner.key.public(), &inner.online()) != Some(0) {
            return Ok(false);
        }
    }
    let (http, watch, position) = {
        let mut named = lock(&shared.named);
        let w = named
            .get_mut(key)
            .ok_or_else(|| Error::invalid("the watch is gone".into()))?;
        if w.position.is_none() {
            w.position = Some(
                lock(&shared.inner)
                    .store
                    .watch_load(app, name)
                    .unwrap_or_default(),
            );
        }
        (
            w.http.clone(),
            w.watch.clone(),
            w.position.clone().unwrap_or_default(),
        )
    };
    let (changes, next) = {
        let inner = lock(&shared.inner);
        let now = inner.view_files(app, &watch);
        batch(&inner, app, &watch, &position, &now)
    };
    let save = |position: BTreeMap<String, String>| -> Result<(), Error> {
        if watch.since() == Since::Last {
            lock(&shared.inner).store.watch_save(app, name, &position)?;
        }
        if let Some(w) = lock(&shared.named).get_mut(key) {
            w.position = Some(position);
        }
        Ok(())
    };
    let Some((changes, more)) = changes else {
        // Nothing the app wants: only changes of other kinds.
        if next != position {
            save(next)?;
        }
        return Ok(false);
    };
    let app_http = lock(&shared.http)
        .get(&http)
        .cloned()
        .ok_or_else(|| Error::unavailable(format!("the app {http} is not running")))?;
    let (content_type, body) = encode(&changes, watch.include(), watch.limit());
    let at = Hash::of_value(&next).to_string();
    let answer = app_http
        .request(
            "POST",
            &format!("{WATCH_PATH}{name}"),
            &[
                ("fileos-event", "watch"),
                ("fileos-position", &at),
                ("content-type", &content_type),
            ],
            body,
        )
        .await?;
    if answer.status >= 400 {
        return Err(Error::invalid(format!(
            "the app answered {} to {} changes",
            answer.status,
            changes.len()
        )));
    }
    save(next)?;
    Ok(more)
}

/// The next batch of changes between `position` and `now`, and the position
/// after it. The changes are `None` when the app wants none of them. Changes
/// of kinds that the watch does not want move the position on, unsent.
type Batch = (Option<(Vec<Change>, bool)>, BTreeMap<String, String>);

fn batch(
    inner: &Inner,
    app: &str,
    watch: &Watch,
    position: &BTreeMap<String, String>,
    now: &BTreeMap<String, (Meta, bool)>,
) -> Batch {
    let paths: BTreeSet<&String> = position.keys().chain(now.keys()).collect();
    let mut next = position.clone();
    let mut changes = Vec::new();
    let mut more = false;
    for path in paths {
        let kind = match (position.get(path), now.get(path)) {
            (None, Some(_)) => ChangeKind::Made,
            (Some(old), Some((meta, _))) if *old != meta.version => ChangeKind::Changed,
            (Some(_), None) => ChangeKind::Deleted,
            _ => continue,
        };
        let wanted = watch.kinds.is_empty() || watch.kinds.contains(&kind);
        if wanted && changes.len() == watch.batch_changes() {
            more = true;
            break;
        }
        // A file whose content is not all here yet comes in a later batch,
        // once it is: the app can read what it hears of.
        if now.get(path).is_some_and(|(_, ready)| !ready) {
            more = false;
            break;
        }
        let meta = now.get(path).map(|(m, _)| m.clone());
        if wanted {
            let content = match (&meta, watch.include()) {
                (Some(m), Include::Content) if m.size <= watch.limit() => {
                    inner.read_app(app, path).ok()
                }
                _ => None,
            };
            changes.push(Change {
                path: path.clone(),
                kind,
                meta: meta.clone(),
                content,
            });
        }
        match meta {
            Some(m) => next.insert(path.clone(), m.version),
            None => next.remove(path),
        };
    }
    let changes = (!changes.is_empty()).then_some((changes, more));
    (changes, next)
}

impl Inner {
    /// The bytes of a file at a path in the view of an app, read with the
    /// app's key.
    pub(super) fn read_app(&self, app: &str, path: &str) -> Result<Vec<u8>, FsError> {
        let key = self.app_key(app).public();
        let (space, name) = self.resolve_app(app, path)?;
        self.read_in(key, space, &name)
    }

    /// Every file that a watch of an app sees, by its path in the app's
    /// view, with what the kernel knows of it, and if all of its content is
    /// here. Only files that the app's key may see.
    pub(super) fn view_files(&self, app: &str, watch: &Watch) -> BTreeMap<String, (Meta, bool)> {
        let key = self.app_key(app).public();
        let views = self.views(app);
        let data = self.app_data(app);
        let any = Watch {
            kinds: Vec::new(),
            ..watch.clone()
        };
        let spaces: BTreeSet<_> = views.iter().map(|v| v.space).chain(data).collect();
        let mut out = BTreeMap::new();
        for space in spaces {
            let Some(s) = self.node.space(space) else {
                continue;
            };
            for f in s.files() {
                let Some(v) = newest_version(&f) else {
                    continue;
                };
                if !Self::may(s, key, Permission::FilesRead, &v.name)
                    && !Self::may(s, key, Permission::FilesList, &v.name)
                {
                    continue;
                }
                let ready = v
                    .content
                    .is_none_or(|c| fileos_space::content::complete(&c, &self.store));
                for path in paths_in(&views, data, space, &v.name) {
                    if any.wants(&path, ChangeKind::Made) {
                        let meta = Meta {
                            size: v.content.map_or(0, |c| c.size),
                            version: grant_text(v.id),
                            author: v.author.to_string(),
                            time: v.time,
                        };
                        out.insert(path, (meta, ready));
                    }
                }
            }
        }
        out
    }
}

/// The paths in a view (its mounts, and the app's data space) where a name of
/// a space is seen.
pub(super) fn paths_in(
    views: &[ViewMount],
    data: Option<Hash>,
    space: Hash,
    name: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for v in views {
        if v.space != space {
            continue;
        }
        let rest = if v.prefix.is_empty() {
            Some(name)
        } else if name == v.prefix {
            Some("")
        } else {
            name.strip_prefix(&format!("{}/", v.prefix))
        };
        if let Some(rest) = rest {
            out.push(if rest.is_empty() {
                format!("/{}", v.name)
            } else {
                format!("/{}/{rest}", v.name)
            });
        }
    }
    if data == Some(space) {
        out.push(format!("/{name}"));
    }
    out
}
