// SPDX-License-Identifier: AGPL-3.0-only

//! Installs and starts apps, and handles their calls to the node.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Weak};

use fileos_core::{Error, Hash, PublicKey, SecretKey};
use fileos_dir::work::{self, Job, Kind as EventKind};
use fileos_dir::{Act, Effect, Id, Permission, Principal, Resource};
use fileos_runtime::{
    AppHost, Bundle, Caller, ChangeKind, FsError, Host as RuntimeHost, HttpApp, Kind, Manifest,
    Meta, Origin, Stat,
};

use super::{
    APP_SEED, APPDATA, AccessRequest, Changed, Inner, MANAGE, Node, READ, REQUESTS, Shared, VIEWS,
    ViewMount, WRITE, clean, grant_text, lock, newest_version, parse_grant, parse_permissions,
};
use crate::space::Spaces as _;

/// Packs the `.app` folder `dir` into the bytes of an `.app` file: a zip
/// with no compression, with `manifest.toml` as it is and the other files in
/// `payload.tar.zst`.
///
/// # Errors
///
/// When the folder is not a good bundle.
pub fn pack_app(dir: &Path) -> Result<Vec<u8>, Error> {
    Bundle::read_dir(dir)?.pack()
}

/// The ID of an app: the host name of its origin, `<app-id>.localhost`.
///
/// It is the ID in the manifest, with only lowercase letters, digits and
/// `-`. An app has one name in an identity, so its address is the same on
/// every device: `http://photos.localhost:7341/`. When a name is used again
/// by a different app, the next answer on each node clears what the
/// browser keeps for the origin (`Clear-Site-Data`).
///
/// Names that start with `app-` are for the kernel: `fileos` (the kernel's
/// own name) becomes `app-fileos`, a name with no letters `app-0`, and a
/// name that starts with `app-` gets one more `app-` in front. Two manifest
/// IDs can still give the same app ID (`Photos` and `photos`): the second
/// app is not installed.
pub fn app_id(manifest_id: &str) -> String {
    let name: String = manifest_id
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let name = name.trim_matches('-');
    if name.is_empty() {
        "app-0".to_string()
    } else if name == "fileos" || name.starts_with("app-") {
        format!("app-{name}")
    } else {
        name.to_string()
    }
}

/// The node-local record of which app space had each app ID last, for
/// `Clear-Site-Data`, in the node file `local/origins.cbor`. A key
/// `clear:<app>` says that the next answer of the app clears the data of
/// the browser.
pub(super) const ORIGINS: &str = "origins";
pub(super) const CLEAR: &str = "clear:";

/// Where an app sees its cache files: `/cache` in its view. They are on
/// this node only (see `fileos_store::Store::cache_write`).
pub(super) const CACHE: &str = "cache";

/// The most bytes of cache files that one app keeps on a node, when the
/// node sets no other budget (a policy, with a default). Over it, the files
/// used least recently go first.
pub const CACHE_BUDGET: u64 = 256 << 20;

/// The name in the cache of an app, when a path in its view is under
/// `/cache`.
fn cache_name(path: &str) -> Option<String> {
    let path = clean(path);
    if path == CACHE {
        return Some(String::new());
    }
    path.strip_prefix(CACHE)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_string)
}

/// An app that was installed.
#[derive(Clone, Debug)]
pub struct Installed {
    /// The key that the app acts with.
    pub key: PublicKey,
    /// The ID of the app: its origin is `<id>.localhost`.
    pub id: String,
}

impl Node {
    /// Installs an app from an `.app` file (or an `.app` folder): puts it into a space mounted
    /// at `/apps/<name>`, gives its key the permissions in its manifest, and
    /// starts it. Gives the app's key and ID.
    ///
    /// # Errors
    ///
    /// When the bundle is not an app, a permission cannot be given, or the app
    /// does not start.
    pub fn install(&self, dir: &Path) -> Result<Installed, Error> {
        let bundle = Bundle::read(dir)?;
        if bundle.manifest().kind != Kind::App {
            return Err(Error::invalid(format!("{} is not an app", dir.display())));
        }
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let at = format!("/apps/{name}");
        self.check_app_id(&bundle)?;
        let app_key;
        let space;
        {
            let mut inner = self.inner();
            let app = bundle.manifest().id.clone();
            app_key = inner.app_key(&app);
            inner.node.add_shared_key(app_key.clone());
            let now = (inner.clock)();
            let (id, step) = inner.node.create(now);
            space = id;
            inner.process(step, &self.shared.changed)?;
            inner.mount(id, &at, &self.shared.changed)?;
            for (path, data) in bundle.files() {
                inner.put(None, &format!("{at}{path}"), data, &self.shared.changed)?;
            }
            // Every node of the person runs the app: they may read and keep
            // its files.
            if let Some(person) = inner.identity_principal() {
                inner.grant(None, &at, person, &READ, &self.shared.changed)?;
            }
            // The private data of the app: a space that its key owns, so no
            // other app and no person has access to it unless given.
            if inner.app_data(&app).is_none() {
                let (data, step) = inner.node.create_as(&app_key, now);
                inner.process(step, &self.shared.changed)?;
                inner.mount(data, &format!("{APPDATA}{app}"), &self.shared.changed)?;
                // Every node of the person keeps it; only the app reads it.
                if let Some(person) = inner.identity_principal() {
                    inner.grant(
                        Some(&app_key),
                        &format!("/{APPDATA}{app}"),
                        person,
                        &[Permission::DataKeep],
                        &self.shared.changed,
                    )?;
                }
            }
            // Each permission in the manifest is mounted in the app's view at
            // the name the manifest gives.
            for permission in &bundle.manifest().permissions {
                inner.give_app(
                    &app,
                    &permission.path,
                    &parse_permissions(&permission.access)?,
                    &clean(&permission.path),
                    &self.shared.changed,
                )?;
            }
        }
        // The watches of the new app start with the files that are there
        // already: each comes as `made`.
        let id = self.start_app(&bundle, space)?;
        self.pump();
        Ok(Installed {
            key: app_key.public(),
            id,
        })
    }

    /// Gives an installed app (by the ID in its manifest) permissions on a
    /// node path, and mounts it in the app's view at `name`, or at
    /// `granted/<handle>` with no name. A mount at the same name is taken
    /// back first. Gives the name in the app's view.
    ///
    /// # Errors
    ///
    /// When the path is not there, or the node may not give the permissions.
    pub fn app_grant(
        &self,
        app: &str,
        path: &str,
        permissions: &[Permission],
        name: Option<&str>,
    ) -> Result<String, Error> {
        let mut inner = self.inner();
        let name = if let Some(n) = name {
            clean(n)
        } else {
            let (space, prefix) = inner.resolve(path);
            let handle = Hash::of_value(&(app, space, &prefix)).to_string();
            format!("granted/{}", &handle[..12])
        };
        if inner.views(app).iter().any(|v| v.name == name) {
            inner.take_app(app, &name, &self.shared.changed)?;
        }
        inner.give_app(app, path, permissions, &name, &self.shared.changed)?;
        // The app hears of the new mount, and of the files that are there
        // already.
        let mut existing = vec![format!("/{}", clean(path))];
        existing.extend(inner.files_under(path));
        drop(inner);
        lock(&self.shared.changed).extend(existing.into_iter().map(|p| (p, ChangeKind::Made)));
        self.pump();
        Ok(format!("/{name}"))
    }

    /// What an app sees: the mounts in its view.
    pub fn app_view(&self, app: &str) -> Vec<ViewMount> {
        self.inner().views(app)
    }

    /// The requests of apps for access that wait for the person.
    pub fn requests(&self) -> Vec<AccessRequest> {
        self.inner().requests()
    }

    /// Answers a request of an app: gives it what it asked for on the node
    /// path the person picked, at `/granted/<handle>` in its view. Gives that
    /// path.
    ///
    /// # Errors
    ///
    /// When there is no such request, or the grant cannot be given.
    pub fn answer(&self, id: &str, path: &str) -> Result<String, Error> {
        let request = self
            .requests()
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| Error::invalid(format!("no request {id:?}")))?;
        if let Some((space, file)) = request.share {
            // A share: `path` names the app to give the file to.
            let at = self.share_to(path, space, file)?;
            self.refuse(id)?;
            return Ok(at);
        }
        let at = self.app_grant(
            &request.app,
            path,
            &parse_permissions(&request.permissions)?,
            None,
        )?;
        self.refuse(id)?;
        Ok(at)
    }

    /// Gives the app `to` read access to one file, by its ID, mounted at
    /// `granted/<handle>/<name>` in its view.
    fn share_to(&self, to: &str, space: Hash, file: Id) -> Result<String, Error> {
        let mut inner = self.inner();
        let s = inner
            .node
            .space(space)
            .ok_or_else(|| Error::unavailable("the space of the file is not here".into()))?;
        let f = s
            .file(file)
            .ok_or_else(|| Error::not_found("the file is not there any more".into()))?;
        let name = f.versions[0].name.clone();
        let short = name.rsplit('/').next().unwrap_or(&name).to_string();
        let takes = lock(&self.shared.receives).get(to).is_some_and(|list| {
            list.iter().any(|r| {
                r.filter.is_empty() || r.filter.iter().any(|g| fileos_runtime::glob(g, &short))
            })
        });
        if !takes {
            return Err(Error::invalid(format!(
                "the app {to} does not take {short:?}"
            )));
        }
        let key = inner.app_key(to).public();
        let grant = inner.write(
            None,
            space,
            vec![Act::Give {
                to: Principal::Key(key),
                effect: Effect::Allow,
                permissions: vec![Permission::FilesRead],
                on: Resource::Node(file),
            }],
            &self.shared.changed,
        )?;
        let handle = &grant.entry.to_string()[..12];
        let mount = format!("granted/{handle}/{short}");
        let home = inner.home;
        let text = format!("{space}\n{name}\n{}", grant_text(grant));
        inner.put_name(
            None,
            home,
            &format!("{VIEWS}{to}/{mount}"),
            text.as_bytes(),
            &self.shared.changed,
        )?;
        let at: Vec<String> = inner.node_paths(space, &name);
        drop(inner);
        lock(&self.shared.changed).extend(at.into_iter().map(|p| (p, ChangeKind::Made)));
        self.pump();
        Ok(format!("/{mount}"))
    }

    /// Says no to a request of an app: it goes away, and the app gets
    /// nothing.
    ///
    /// # Errors
    ///
    /// When there is no such request.
    pub fn refuse(&self, id: &str) -> Result<(), Error> {
        let mut inner = self.inner();
        let home = inner.home;
        inner.delete_name(None, home, &format!("{REQUESTS}{id}"), &self.shared.changed)
    }

    /// Takes a mount away from an app's view, and takes back its grant.
    ///
    /// # Errors
    ///
    /// When there is no such mount.
    pub fn app_take(&self, app: &str, name: &str) -> Result<(), Error> {
        let result = self
            .inner()
            .take_app(app, &clean(name), &self.shared.changed);
        self.pump();
        result
    }

    /// The app with this ID, if it gives HTTP.
    pub fn http_app(&self, id: &str) -> Option<HttpApp> {
        lock(&self.shared.http).get(id).cloned()
    }

    /// Tells the node the port of its gateway. The origin of every app,
    /// now and later, is then `http://<app-id>.localhost:<port>`, as the
    /// browser has it. Before this, it has no port.
    pub fn set_gateway_port(&self, port: u16) {
        *lock(&self.shared.gateway_port) = Some(port);
        let running = lock(&self.shared.http);
        for (id, app) in running.iter() {
            if let Err(e) = app.set_origin(self.app_origin(id)) {
                tracing::warn!("app {id} keeps its old origin: {e}");
            }
        }
    }

    /// The origin of the app with this ID: on the port of the gateway, once
    /// it is known.
    fn app_origin(&self, id: &str) -> Origin {
        let host = match *lock(&self.shared.gateway_port) {
            Some(port) => format!("{id}.localhost:{port}"),
            None => format!("{id}.localhost"),
        };
        Origin { https: false, host }
    }

    /// The IDs of the apps that give HTTP.
    pub fn http_apps(&self) -> Vec<String> {
        lock(&self.shared.http).keys().cloned().collect()
    }

    /// The cache files of an app (by the ID in its manifest) on this node,
    /// by their name under `/cache`.
    pub fn cache_files(&self, app: &str) -> BTreeMap<String, Vec<u8>> {
        let store = self.inner().store.clone();
        store.cache_files(app).into_iter().collect()
    }

    /// Sets the most bytes of cache files that each app keeps on this node.
    /// The default is [`CACHE_BUDGET`]. Caches over the new budget get
    /// smaller at their next write.
    pub fn set_cache_budget(&self, bytes: u64) {
        self.inner().cache_budget = bytes;
    }

    pub(super) fn start_apps(&self) {
        let bundles = {
            let inner = self.inner();
            inner
                .mounts()
                .into_iter()
                .filter(|(at, _)| at.starts_with("apps/"))
                .filter_map(|(_, id)| Some((inner.bundle(id)?, id)))
                .collect::<Vec<_>>()
        };
        for (bundle, space) in bundles {
            if let Err(e) = self.start_app(&bundle, space) {
                tracing::warn!("app {} did not start: {e}", bundle.manifest().id);
            }
        }
    }

    /// Starts the apps in the home space that are not running yet, such as
    /// apps that another node of the person installed, once their files
    /// are here.
    pub(super) fn start_new_apps(&self) {
        let running: BTreeSet<String> = lock(&self.shared.http).keys().cloned().collect();
        let bundles = {
            let Ok(inner) = self.shared.inner.try_lock() else {
                return;
            };
            inner
                .mounts()
                .into_iter()
                .filter(|(at, _)| at.starts_with("apps/"))
                .filter_map(|(_, id)| Some((inner.bundle(id)?, id)))
                .filter(|(b, _)| !running.contains(&app_id(&b.manifest().id)))
                .collect::<Vec<_>>()
        };
        for (bundle, space) in bundles {
            if let Err(e) = self.start_app(&bundle, space) {
                tracing::warn!("app {} did not start: {e}", bundle.manifest().id);
            }
        }
    }

    /// Starts an app that is in the space `space`. Gives its app ID.
    fn start_app(&self, bundle: &Bundle, space: Hash) -> Result<String, Error> {
        let key = self.inner().app_key(&bundle.manifest().id);
        self.inner().node.add_shared_key(key);
        let host = RuntimeHost::new(Host {
            shared: Arc::downgrade(&self.shared),
        });
        let id = app_id(&bundle.manifest().id);
        self.check_app_id(bundle)?;
        let http = self
            .shared
            .runtime
            .http_app(bundle, host, self.app_origin(&id))?;
        // Another thread may have started it in the meantime.
        let mut running = lock(&self.shared.http);
        if running.contains_key(&id) {
            drop(running);
            self.check_app_id(bundle)?;
            return Ok(id);
        }
        // The gateway may have started in the meantime: the port is read
        // again with `http` locked, as `set_gateway_port` changes the
        // origins with it locked.
        http.set_origin(self.app_origin(&id))?;
        running.insert(id.clone(), http);
        drop(running);
        self.note_origin(&id, space);
        lock(&self.shared.apps).push(bundle.manifest().clone());
        lock(&self.shared.schedules).insert(id.clone(), bundle.manifest().schedule.clone());
        let mut asks = BTreeSet::new();
        for ask in &bundle.manifest().asks {
            asks.extend(parse_permissions(&ask.permissions)?);
        }
        lock(&self.shared.asks).insert(bundle.manifest().id.clone(), asks);
        lock(&self.shared.receives).insert(
            bundle.manifest().id.clone(),
            bundle.manifest().receives.clone(),
        );
        self.add_watches(&bundle.manifest().id, &id, &bundle.manifest().watch);
        if self
            .shared
            .scheduling
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            for schedule in &bundle.manifest().schedule {
                self.spawn_schedule(&id, schedule);
            }
        }
        Ok(id)
    }

    /// Says no when another app, with another manifest ID, has the same
    /// app ID, and so the same origin, on this node.
    fn check_app_id(&self, bundle: &Bundle) -> Result<(), Error> {
        let manifest = &bundle.manifest().id;
        let id = app_id(manifest);
        let apps = lock(&self.shared.apps);
        match apps
            .iter()
            .find(|a| app_id(&a.id) == id && a.id != *manifest)
        {
            Some(other) => Err(Error::invalid(format!(
                "the app {manifest:?} would have the address {id}.localhost, which the app {:?} has",
                other.id
            ))),
            None => Ok(()),
        }
    }

    /// Notes which app space has the app ID now. When it was another one,
    /// the next answer of the app clears the data of the browser.
    fn note_origin(&self, id: &str, space: Hash) {
        let inner = self.inner();
        let mut origins = inner.store.local_load(ORIGINS);
        let now = space.to_string().into_bytes();
        let before = origins.insert(id.to_string(), now.clone());
        if before.as_ref() == Some(&now) {
            return;
        }
        if before.is_some() {
            origins.insert(format!("{CLEAR}{id}"), b"1".to_vec());
            lock(&self.shared.work.clear).insert(id.to_string());
        }
        if let Err(e) = inner.store.local_save(ORIGINS, &origins) {
            tracing::warn!("{e}");
        }
    }

    /// Takes the mark that the next answer of an app on this node must
    /// clear the data of the browser for its origin: the name was used by
    /// another app before.
    ///
    /// The gateway that answers the browser takes it. The mark is kept on
    /// disk until it is taken.
    pub fn take_clear_site_data(&self, app: &str) -> bool {
        if !lock(&self.shared.work.clear).remove(app) {
            return false;
        }
        let inner = self.inner();
        let mut origins = inner.store.local_load(ORIGINS);
        if origins.remove(&format!("{CLEAR}{app}")).is_some()
            && let Err(e) = inner.store.local_save(ORIGINS, &origins)
        {
            tracing::warn!("{e}");
        }
        true
    }

    /// Runs one schedule of an app now: sends `POST
    /// /.well-known/fileos/schedule/<name>` with `fileos-event: schedule` to the
    /// app. Gives the status of its answer.
    ///
    /// # Errors
    ///
    /// When there is no such app or schedule, or the app fails.
    pub async fn run_schedule(&self, app: &str, name: &str) -> Result<u16, Error> {
        let known = lock(&self.shared.schedules)
            .get(app)
            .is_some_and(|list| list.iter().any(|s| s.name == name));
        let http = self
            .http_app(app)
            .filter(|_| known)
            .ok_or_else(|| Error::invalid(format!("the app {app} has no schedule {name:?}")))?;
        let answer = http
            .request(
                "POST",
                &format!("{}{name}", fileos_runtime::SCHEDULE_PATH),
                &[("fileos-event", "schedule")],
                Vec::new(),
            )
            .await?;
        Ok(answer.status)
    }

    /// Starts the timers of the schedules of every app. Call it once, inside
    /// a Tokio runtime. A schedule runs at the end of each period, counted
    /// from 1970, so the nodes of a person agree on the times; times missed
    /// while the node was off are not made up, as with cron. One node of the
    /// list for `schedule` runs each time, with fallback.
    pub fn start_schedules(&self) {
        self.shared
            .scheduling
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let all: Vec<(String, fileos_runtime::Schedule)> = lock(&self.shared.schedules)
            .iter()
            .flat_map(|(id, list)| list.iter().map(|s| (id.clone(), s.clone())))
            .collect();
        for (id, schedule) in all {
            self.spawn_schedule(&id, &schedule);
        }
    }

    fn spawn_schedule(&self, id: &str, schedule: &fileos_runtime::Schedule) {
        let Ok(seconds) = schedule.seconds() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let node = Arc::downgrade(&self.shared);
        let (id, name) = (id.to_string(), schedule.name.clone());
        handle.spawn(async move {
            let period = seconds.saturating_mul(1000).max(1);
            // The slot run last: a clock behind the timer never runs one slot
            // two times.
            let mut last = 0;
            loop {
                // Time slots are counted from 1970, so every node of the
                // person has the same slots, and the same event IDs.
                let now = match node.upgrade() {
                    Some(shared) => (lock(&shared.inner).clock)(),
                    None => return,
                };
                let slot = work::next_slot(now, period, last);
                last = slot;
                let wait = (slot * period).saturating_sub(now);
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                let Some(shared) = node.upgrade() else {
                    return;
                };
                let node = Node { shared };
                let list = node.inner().event_list(&id, EventKind::Schedule);
                let job = Job {
                    id: work::schedule_id(&id, &name, slot),
                    app: id.clone(),
                    kind: EventKind::Schedule,
                    what: name.clone(),
                    list,
                };
                let seen = tokio::task::spawn_blocking({
                    let node = node.clone();
                    move || node.seen(job)
                })
                .await;
                if let Ok(Some(job)) = seen {
                    node.run_schedule_job(job).await;
                }
            }
        });
    }

    /// Wakes the watches of apps for changed paths, until there are no
    /// more.
    pub fn pump(&self) {
        self.start_new_apps();
        pump(self);
    }
}

/// Wakes the watches that changed paths may touch. They compare the files
/// with their positions, so they need only to be woken.
fn pump(node: &Node) {
    let shared = &node.shared;
    loop {
        let Some((path, _)) = lock(&shared.changed).pop_front() else {
            return;
        };
        let apps: Vec<Manifest> = lock(&shared.apps).clone();
        let mut named = BTreeSet::new();
        {
            let inner = lock(&shared.inner);
            let (space, name) = inner.resolve(&path);
            // The settings and marks of the kernel are no events for apps:
            // a done mark would make a new event, and so on without end.
            if space == inner.home && crate::work::kernel_name(&name) {
                continue;
            }
            for app in &apps {
                for p in inner.view_paths(&app.id, space, &name) {
                    for watch in app.watches_at(&p) {
                        named.insert((app.id.clone(), watch));
                    }
                }
            }
        }
        for key in named {
            super::watch::trigger(&node.shared, key);
        }
    }
}

impl Inner {
    /// The files of an app space, as a bundle.
    fn bundle(&self, space: Hash) -> Option<Bundle> {
        let s = self.node.space(space)?;
        let files = s
            .files()
            .iter()
            .map(|f| {
                let name = &f.versions.first()?.name;
                let bytes = self.bytes(space, f)?;
                Some((format!("/{name}"), bytes))
            })
            .collect::<Option<_>>()?;
        Bundle::from_files(files).ok()
    }

    pub(super) fn requests(&self) -> Vec<AccessRequest> {
        let Some(home) = self.node.space(self.home) else {
            return Vec::new();
        };
        home.files()
            .iter()
            .filter_map(|f| {
                let id = f
                    .versions
                    .iter()
                    .find_map(|v| v.name.strip_prefix(REQUESTS))?
                    .to_string();
                let text = String::from_utf8(self.bytes(self.home, f)?).ok()?;
                let mut lines = text.split('\n');
                let app = lines.next()?.to_string();
                let permissions = lines.next()?.to_string();
                let purpose = lines.next().unwrap_or_default().to_string();
                let share = match (lines.next(), lines.next()) {
                    (Some(space), Some(file)) => {
                        Some((space.parse().ok()?, parse_grant(file).ok()?))
                    }
                    _ => None,
                };
                let file = share.and_then(|(space, file)| {
                    let f = self.node.space(space)?.file(file)?;
                    Some(f.versions.first()?.name.clone())
                });
                Some(AccessRequest {
                    id,
                    app,
                    purpose,
                    permissions,
                    file,
                    share,
                })
            })
            .collect()
    }

    /// The private data space of an app, if it has one.
    pub(super) fn app_data(&self, app: &str) -> Option<Hash> {
        let at = format!("{APPDATA}{app}");
        self.mounts()
            .into_iter()
            .find(|(m, _)| *m == at)
            .map(|(_, id)| id)
    }

    /// The mounts in the view of an app.
    pub(super) fn views(&self, app: &str) -> Vec<ViewMount> {
        self.views_in(self.home, app)
    }

    /// The mounts in the view of an app, as the home space `at_home` has
    /// them.
    fn views_in(&self, at_home: Hash, app: &str) -> Vec<ViewMount> {
        let prefix = format!("{VIEWS}{app}/");
        let Some(home) = self.node.space(at_home) else {
            return Vec::new();
        };
        let mut out: Vec<ViewMount> = home
            .files()
            .iter()
            .filter_map(|f| {
                let name = f
                    .versions
                    .iter()
                    .find_map(|v| v.name.strip_prefix(&prefix))?
                    .to_string();
                let bytes = self.bytes(at_home, f)?;
                let text = String::from_utf8(bytes).ok()?;
                let mut lines = text.split('\n');
                let space = lines.next()?.parse().ok()?;
                let prefix = lines.next().unwrap_or_default().to_string();
                let grant = lines.next().and_then(|g| parse_grant(g).ok());
                Some(ViewMount {
                    name,
                    space,
                    prefix,
                    grant,
                })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// The space and the name in it of a path in the view of an app. A path
    /// under no mount is in the app's private data space.
    pub(super) fn resolve_app(&self, app: &str, path: &str) -> Result<(Hash, String), FsError> {
        let path = clean(path);
        let best = self
            .views(app)
            .into_iter()
            .filter(|v| path == v.name || path.starts_with(&format!("{}/", v.name)))
            .max_by_key(|v| v.name.len());
        if let Some(v) = best {
            let rest = path[v.name.len()..].trim_start_matches('/');
            let name = match (v.prefix.is_empty(), rest.is_empty()) {
                (true, _) => rest.to_string(),
                (false, true) => v.prefix.clone(),
                (false, false) => format!("{}/{rest}", v.prefix),
            };
            return Ok((v.space, name));
        }
        let data = self
            .app_data(app)
            .ok_or_else(|| FsError::Invalid("the app has no data space".into()))?;
        Ok((data, path))
    }

    /// What is at a path in the view of an app.
    fn stat_app(&self, app: &str, path: &str) -> Result<Stat, FsError> {
        let here = clean(path);
        let views = self.views(app);
        // The root, and the names above mounts, are directories of the view.
        if here.is_empty()
            || views
                .iter()
                .any(|v| v.name.starts_with(&format!("{here}/")))
        {
            return Ok(Stat::Directory);
        }
        let key = self.app_key(app).public();
        let (space, name) = self.resolve_app(app, path)?;
        let s = self.node.space(space).ok_or(FsError::NotFound)?;
        if let Some(file) = s.find(&name).into_iter().next() {
            if !Self::may(s, key, Permission::FilesRead, &name)
                && !Self::may(s, key, Permission::FilesList, &name)
            {
                return Err(FsError::Denied(format!("{key} may not see {name}")));
            }
            let v = newest_version(&file).ok_or(FsError::NotFound)?;
            return Ok(Stat::File(Meta {
                size: v.content.size,
                version: grant_text(v.id),
                author: v.author.to_string(),
                time: v.time,
            }));
        }
        let prefix = if name.is_empty() {
            String::new()
        } else {
            format!("{name}/")
        };
        if views.iter().any(|v| v.name == here) {
            return Ok(Stat::Directory);
        }
        let under = s
            .files()
            .iter()
            .any(|f| f.versions.iter().any(|v| v.name.starts_with(&prefix)));
        if !under {
            return Err(FsError::NotFound);
        }
        self.list_in(key, space, &name)?;
        Ok(Stat::Directory)
    }

    /// Says if an app may write a file at a path in its view, and if this
    /// node can write it now.
    fn check_write_app(&self, app: &str, path: &str) -> Result<(), FsError> {
        let key = self.app_key(app).public();
        let (space, name) = self.resolve_app(app, path)?;
        let permission = if self
            .node
            .space(space)
            .is_some_and(|s| !s.find(&name).is_empty())
        {
            Permission::FilesChange
        } else {
            Permission::FilesCreate
        };
        self.check_app(key, space, &name, path, permission)
    }

    /// Says if `key` has `permission` on `name`, and, for a permission to
    /// write, if this node can write there now: the space is here and the
    /// node has its key.
    fn check_app(
        &self,
        key: PublicKey,
        space: Hash,
        name: &str,
        path: &str,
        permission: Permission,
    ) -> Result<(), FsError> {
        let s = self
            .node
            .space(space)
            .ok_or_else(|| FsError::Unavailable(format!("the space of {path} is not here yet")))?;
        if !Self::may(s, key, permission, name) {
            return Err(FsError::Denied(format!(
                "{key} may not do this to {path} (it needs {permission:?})"
            )));
        }
        let writes = matches!(
            permission,
            Permission::FilesCreate | Permission::FilesChange
        );
        let dir = self.node.space(space).map(|s| s.nearest_dir(name));
        if writes && !dir.is_some_and(|dir| self.node.can_seal(space, dir)) {
            return Err(FsError::Unavailable(format!(
                "this node has no key for {path} yet: try again soon"
            )));
        }
        Ok(())
    }

    /// The paths in the view of an app where a name of a space is seen.
    pub(super) fn view_paths(&self, app: &str, space: Hash, name: &str) -> Vec<String> {
        super::watch::paths_in(&self.views(app), self.app_data(app), space, name)
    }

    /// Gives the key of `app` permissions on a node path, and mounts it in
    /// the app's view at `name`.
    fn give_app(
        &mut self,
        app: &str,
        path: &str,
        permissions: &[Permission],
        name: &str,
        changed: &Changed,
    ) -> Result<(), Error> {
        if cache_name(name).is_some() {
            return Err(Error::invalid(format!(
                "/{CACHE} in the view of an app has its cache files: give another name"
            )));
        }
        let key = self.app_key(app).public();
        let (space, prefix) = self.resolve(path);
        let grant = self.grant(None, path, Principal::Key(key), permissions, changed)?;
        let home = self.home;
        let text = format!("{space}\n{prefix}\n{}", grant_text(grant));
        self.put_name(
            None,
            home,
            &format!("{VIEWS}{app}/{name}"),
            text.as_bytes(),
            changed,
        )
    }

    /// Takes a mount away from the view of an app, and takes back its grant.
    fn take_app(&mut self, app: &str, name: &str, changed: &Changed) -> Result<(), Error> {
        let v = self
            .views(app)
            .into_iter()
            .find(|v| v.name == name)
            .ok_or_else(|| Error::invalid(format!("the app {app} has no /{name}")))?;
        if let Some(grant) = v.grant
            && self
                .node
                .space(v.space)
                .is_some_and(|s| s.grants().iter().any(|g| g.given.id == grant))
        {
            self.write(None, v.space, vec![Act::Take { grant }], changed)?;
        }
        let home = self.home;
        self.delete_name(None, home, &format!("{VIEWS}{app}/{name}"), changed)
    }
    pub(super) fn app_key(&self, app: &str) -> SecretKey {
        self.apps_root().derive(&format!("app:{app}"))
    }

    /// Moves the apps that this node had in its own home space into the
    /// home space of the identity, which is now `self.home`. It waits until
    /// the seed of app keys is here, so each app gets the key it has on every
    /// node of the person. Each step looks first at what is done already,
    /// and what is moved goes from the old home, so a move that stopped part
    /// way goes on the next time and does nothing two times. Apps that are
    /// done are kept in a node-local list, so they are not looked at again.
    pub(super) fn move_apps(&mut self, changed: &Changed) {
        if self.home == self.node_home || self.read_name(self.home, APP_SEED).is_none() {
            return;
        }
        let old = self.node_home;
        let mut moved = self.store.local_load(MOVED);
        let mounts = self.mount_files_in(old);
        for m in mounts.iter().filter(|m| m.at.starts_with("apps/")) {
            if moved.contains_key(&m.space.to_string()) {
                continue;
            }
            let Some(bundle) = self.bundle(m.space) else {
                continue;
            };
            let app = bundle.manifest().id.clone();
            let data = mounts
                .iter()
                .find(|d| d.at == format!("{APPDATA}{app}"))
                .map(|d| d.space);
            let views = self.views_in(old, &app);
            let one = NodeApp {
                app,
                at: m.at.clone(),
                space: m.space,
                data,
                views,
            };
            match self.move_app(&one, changed) {
                Ok(()) => {
                    moved.insert(m.space.to_string(), b"moved".to_vec());
                    if let Err(e) = self.store.local_save(MOVED, &moved) {
                        tracing::warn!("the list of moved apps was not kept: {e}");
                    }
                }
                Err(e) => {
                    tracing::warn!("the app {} did not move to the identity: {e}", one.app);
                    self.log(format!(
                        "the app {} did not move to the identity yet: {e}",
                        one.app
                    ));
                }
            }
        }
    }

    /// Says if the identity has the app `old.app` already, from another
    /// node: another space has it under `apps/`, or another data space is
    /// at its `.appdata/` name.
    fn identity_has(&self, old: &NodeApp) -> bool {
        self.mount_files().iter().any(|m| {
            (m.at == format!("{APPDATA}{}", old.app) && Some(m.space) != old.data)
                || (m.at.starts_with("apps/")
                    && m.space != old.space
                    && self
                        .bundle(m.space)
                        .is_some_and(|b| b.manifest().id == old.app))
        })
    }

    /// A grant in place in `space` to `to` on `on` with at least
    /// `permissions`, if there is one.
    fn grant_of(
        &self,
        space: Hash,
        to: Principal,
        permissions: &[Permission],
        on: &Resource,
    ) -> Option<Id> {
        self.node.space(space)?.grants().into_iter().find_map(|g| {
            (g.in_effect
                && g.given.effect == Effect::Allow
                && g.given.to == to
                && g.given.on == *on
                && permissions.iter().all(|p| g.given.permissions.contains(p)))
            .then_some(g.given.id)
        })
    }

    /// Writes a grant unless one like it is in place. Gives its ID.
    fn give_once(
        &mut self,
        author: Option<&SecretKey>,
        space: Hash,
        to: Principal,
        permissions: &[Permission],
        on: &Resource,
        changed: &Changed,
    ) -> Result<Id, Error> {
        if let Some(id) = self.grant_of(space, to, permissions, on) {
            return Ok(id);
        }
        self.write(author, space, vec![give(to, permissions, on)], changed)
    }

    /// Moves one app of this node into the home space of the identity: its
    /// files, its private data and its grants, which go to the key it has
    /// now (from the seed of the identity), so it keeps what it had. Every
    /// node of the person may read and keep its files and keep its data, as
    /// for an app installed after the node joined. When the identity has
    /// the same app already, this node uses that one.
    fn move_app(&mut self, old: &NodeApp, changed: &Changed) -> Result<(), Error> {
        let app = &old.app;
        if self.identity_has(old) {
            self.log(format!(
                "the identity has the app {app} already, and this node uses it; what the app \
                 had on this node stays in the space {}",
                old.data.unwrap_or(old.space)
            ));
            return Ok(());
        }
        let before = self.key.derive("apps").derive(&format!("app:{app}"));
        let now = self.app_key(app);
        let changes_key = before.public() != now.public();
        self.node.add_shared_key(before.clone());
        self.node.add_shared_key(now.clone());
        let person = self.identity_principal();
        let all = Resource::Node(Id {
            entry: old.space,
            index: 0,
        });
        if let Some(person) = person {
            self.give_once(None, old.space, person, &READ, &all, changed)?;
        }
        // The data space stays owned by the key the app had: that key gives
        // the key it has now every permission on it.
        if let Some(data) = old.data {
            // The whole data space: its own top dir.
            let all = Resource::Node(Id {
                entry: data,
                index: 0,
            });
            if changes_key {
                let every: Vec<Permission> = READ.into_iter().chain(WRITE).chain(MANAGE).collect();
                let to = Principal::Key(now.public());
                self.give_once(Some(&before), data, to, &every, &all, changed)?;
            }
            if let Some(person) = person {
                let keep = [Permission::DataKeep];
                self.give_once(Some(&before), data, person, &keep, &all, changed)?;
            }
        }
        // Each mount in its view: the same grant again, to the key it has
        // now, unless it is in place. A grant that is not in effect gives
        // nothing, so the view gets no grant.
        let home = self.home;
        let theirs: BTreeSet<String> = self.views(app).into_iter().map(|v| v.name).collect();
        for v in &old.views {
            let given = v.grant.and_then(|id| {
                let s = self.node.space(v.space)?;
                s.grants().into_iter().find(|g| g.given.id == id)
            });
            if !theirs.contains(&v.name) {
                let grant = match &given {
                    Some(g) if !g.in_effect => None,
                    Some(g) if changes_key => {
                        let to = Principal::Key(now.public());
                        Some(self.give_once(
                            None,
                            v.space,
                            to,
                            &g.given.permissions,
                            &g.given.on,
                            changed,
                        )?)
                    }
                    Some(g) => Some(g.given.id),
                    None => None,
                };
                let text = format!(
                    "{}\n{}\n{}",
                    v.space,
                    v.prefix,
                    grant.map(grant_text).unwrap_or_default()
                );
                let name = format!("{VIEWS}{app}/{}", v.name);
                self.put_name(None, home, &name, text.as_bytes(), changed)?;
            }
            // The grant to the old key goes, once the new one is in place,
            // and then the old view file: what is not in the old home any
            // more is not done again.
            if changes_key && let Some(g) = given {
                let take = Act::Take { grant: g.given.id };
                self.write(None, v.space, vec![take], changed)?;
            }
            let name = format!("{VIEWS}{app}/{}", v.name);
            self.delete_name(None, self.node_home, &name, changed)?;
        }
        // The app at the same name; when another app is there, the rule for
        // two mounts at one name gives it a second name.
        let mounts = self.mount_files();
        if !mounts.iter().any(|m| m.space == old.space) {
            if mounts.iter().any(|m| m.at == old.at) {
                self.mount_beside(old.space, &old.at, changed)?;
            } else {
                self.mount(old.space, &old.at, changed)?;
            }
        }
        if let Some(data) = old.data
            && !mounts.iter().any(|m| m.space == data)
        {
            self.mount(data, &format!("{APPDATA}{app}"), changed)?;
        }
        // Last, the mounts in the old home go: the app is moved.
        for m in self.mount_files_in(self.node_home) {
            if m.space == old.space || Some(m.space) == old.data {
                let home = self.node_home;
                let file = self.node.space(home).and_then(|s| s.file(m.file));
                if let Some(file) = file {
                    self.delete_file(None, home, &m.name, &file, changed)?;
                }
            }
        }
        let at = self
            .mount_files()
            .into_iter()
            .find(|m| m.space == old.space)
            .map_or_else(|| old.at.clone(), |m| m.at);
        self.log(format!(
            "the app {app} of this node is now an app of the identity, at /{at}"
        ));
        Ok(())
    }
}

/// The node-local list of apps that moved into the home space of the
/// identity, by the space of their files, in the node file
/// `local/moved-apps.cbor`. It is small: one key for each app the node had
/// before.
const MOVED: &str = "moved-apps";

/// An app that was installed on a node before it joined an identity.
#[derive(Clone, Debug)]
struct NodeApp {
    /// The ID in its manifest.
    app: String,
    /// Where it is mounted: `apps/<name>`.
    at: String,
    /// The space with its files.
    space: Hash,
    /// Its private data space.
    data: Option<Hash>,
    /// The mounts in its view.
    views: Vec<ViewMount>,
}

/// An act that gives `permissions` on `on` to `to`.
fn give(to: Principal, permissions: &[Permission], on: &Resource) -> Act {
    Act::Give {
        to,
        effect: Effect::Allow,
        permissions: permissions.to_vec(),
        on: on.clone(),
    }
}

/// What an app may call. Every call is checked against the grants of the
/// app's key.
struct Host {
    shared: Weak<Shared>,
}

impl Host {
    fn with<T>(&self, f: impl FnOnce(&mut Inner, &Changed) -> T) -> Option<T> {
        let shared = self.shared.upgrade()?;
        let out = f(&mut lock(&shared.inner), &shared.changed);
        // Apps hear of what an app wrote.
        pump(&Node { shared });
        Some(out)
    }

    fn stopped<T>() -> Result<T, FsError> {
        Err(FsError::Invalid("the node stopped".into()))
    }

    /// Runs a call on the cache files of an app. They are on this node only,
    /// so the call does not wait for the node's lock, and no watch hears of
    /// it.
    fn cache<T>(
        &self,
        call: impl FnOnce(&fileos_store::Store, u64) -> Result<T, Error>,
    ) -> Result<T, FsError> {
        let shared = self
            .shared
            .upgrade()
            .ok_or_else(|| FsError::Invalid("the node stopped".into()))?;
        let (store, budget) = {
            let inner = lock(&shared.inner);
            (inner.store.clone(), inner.cache_budget)
        };
        call(&store, budget).map_err(FsError::from)
    }
}

// The view of an app does not depend on `caller.user` yet: all people see
// the same view of an app on this node.
impl AppHost for Host {
    fn read(&self, caller: &Caller, path: &str) -> Result<Vec<u8>, FsError> {
        let app = caller.app;
        if let Some(name) = cache_name(path) {
            return self.cache(|store, _| store.cache_read(app, &name));
        }
        self.with(|inner, _| {
            let key = inner.app_key(app).public();
            let (space, name) = inner.resolve_app(app, path)?;
            inner.read_in(key, space, &name)
        })
        .unwrap_or_else(Host::stopped)
    }

    fn write(&self, caller: &Caller, path: &str, data: Vec<u8>) -> Result<(), FsError> {
        self.write_bytes(caller, path, &data)
    }

    fn delete(&self, caller: &Caller, path: &str) -> Result<(), FsError> {
        let app = caller.app;
        if let Some(name) = cache_name(path) {
            return self.cache(|store, _| store.cache_delete(app, &name));
        }
        self.with(|inner, changed| {
            let key = inner.app_key(app);
            let (space, name) = inner.resolve_app(app, path)?;
            inner
                .delete_name(Some(&key), space, &name, changed)
                .map_err(FsError::from)
        })
        .unwrap_or_else(Host::stopped)
    }

    fn list(&self, caller: &Caller, path: &str) -> Result<Vec<String>, FsError> {
        let app = caller.app;
        if let Some(name) = cache_name(path) {
            return self.cache(|store, _| store.cache_list(app, &name));
        }
        self.with(|inner, _| {
            let key = inner.app_key(app).public();
            let (space, name) = inner.resolve_app(app, path)?;
            let mut names = inner.list_in(key, space, &name)?;
            // Mounts of the view under this path are names too.
            let here = clean(path);
            if here.is_empty() {
                names.push(CACHE.to_string());
            }
            for v in inner.views(app) {
                let rest = if here.is_empty() {
                    Some(v.name.as_str())
                } else {
                    v.name.strip_prefix(&format!("{here}/"))
                };
                if let Some(first) = rest.and_then(|r| r.split('/').next()) {
                    names.push(first.to_string());
                }
            }
            names.sort();
            names.dedup();
            Ok(names)
        })
        .unwrap_or_else(Host::stopped)
    }

    fn stat(&self, caller: &Caller, path: &str) -> Result<Stat, FsError> {
        let app = caller.app;
        if let Some(name) = cache_name(path) {
            return self.cache(|store, _| match store.cache_stat(app, &name)? {
                fileos_store::CacheStat::Directory => Ok(Stat::Directory),
                fileos_store::CacheStat::File { size, time } => Ok(Stat::File(Meta {
                    size,
                    // A cache file has no versions: its size and time stand
                    // for one.
                    version: format!("cache-{size}-{time}"),
                    author: String::new(),
                    time,
                })),
            });
        }
        self.with(|inner, _| inner.stat_app(app, path))
            .unwrap_or_else(Host::stopped)
    }

    fn check_write(&self, caller: &Caller, path: &str) -> Result<(), FsError> {
        let app = caller.app;
        if cache_name(path).is_some() {
            return Ok(());
        }
        self.with(|inner, _| inner.check_write_app(app, path))
            .unwrap_or_else(Host::stopped)
    }

    fn write_bytes(&self, caller: &Caller, path: &str, data: &[u8]) -> Result<(), FsError> {
        let app = caller.app;
        if let Some(name) = cache_name(path) {
            return self.cache(|store, budget| store.cache_write(app, &name, data, budget));
        }
        self.with(|inner, changed| {
            let key = inner.app_key(app);
            let (space, name) = inner.resolve_app(app, path)?;
            inner
                .put_name(Some(&key), space, &name, data, changed)
                .map_err(FsError::from)
        })
        .unwrap_or_else(Host::stopped)
    }

    fn rename(&self, caller: &Caller, from: &str, to: &str) -> Result<(), FsError> {
        let app = caller.app;
        match (cache_name(from), cache_name(to)) {
            (Some(from), Some(to)) => {
                return self.cache(|store, _| store.cache_rename(app, &from, &to));
            }
            // Between cache files and other files: a copy, then the old
            // name goes.
            (Some(_), None) | (None, Some(_)) => {
                let bytes = self.read(caller, from)?;
                self.write_bytes(caller, to, &bytes)?;
                return self.delete(caller, from);
            }
            (None, None) => {}
        }
        self.with(|inner, changed| {
            let key = inner.app_key(app);
            let who = key.public();
            let (old_space, old_name) = inner.resolve_app(app, from)?;
            let (space, name) = inner.resolve_app(app, to)?;
            if (old_space, &old_name) == (space, &name) {
                return inner.stat_app(app, from).map(drop);
            }
            let bytes = inner.read_in(who, old_space, &old_name)?;
            let there = inner
                .node
                .space(space)
                .is_some_and(|s| !s.find(&name).is_empty());
            // Everything is checked before anything is written, so that a
            // rename that may not happen changes nothing. The old name goes,
            // so the app needs the permission to delete it.
            inner.check_app(who, old_space, &old_name, from, Permission::FilesDelete)?;
            if old_space != space {
                // Another space: a copy, then the old name goes.
                let permission = if there {
                    Permission::FilesChange
                } else {
                    Permission::FilesCreate
                };
                inner.check_app(who, space, &name, to, permission)?;
                inner.put_name(Some(&key), space, &name, &bytes, changed)?;
                return Ok(inner.delete_name(Some(&key), old_space, &old_name, changed)?);
            }
            // In one space the file keeps its ID: a change of its name.
            inner.check_app(who, space, &old_name, from, Permission::FilesChange)?;
            inner.check_app(who, space, &name, to, Permission::FilesCreate)?;
            if there {
                // A file at the new name is replaced.
                inner.check_app(who, space, &name, to, Permission::FilesDelete)?;
                inner.delete_name(Some(&key), space, &name, changed)?;
            }
            Ok(inner.rename_name(Some(&key), space, &old_name, &name, &bytes, changed)?)
        })
        .unwrap_or_else(Host::stopped)
    }

    fn log(&self, caller: &Caller, message: &str) {
        let app = caller.app;
        self.with(|inner, _| inner.log(format!("[{app}] {message}")));
    }

    fn ask(&self, caller: &Caller, purpose: &str, permissions: &str) -> Result<String, String> {
        let app = caller.app;
        let shared = self.shared.upgrade().ok_or("the node stopped")?;
        let asked = parse_permissions(permissions).map_err(|e| e.to_string())?;
        let allowed = lock(&shared.asks).get(app).cloned().unwrap_or_default();
        if let Some(p) = asked.iter().find(|p| !allowed.contains(p)) {
            return Err(format!(
                "the manifest of {app} does not let it ask for {p:?}"
            ));
        }
        if purpose.len() > 500 || purpose.contains('\n') {
            return Err("a purpose is one line of at most 500 bytes".into());
        }
        let text = format!("{app}\n{permissions}\n{purpose}");
        self.with(|inner, changed| {
            let id = Hash::of_value(&(app, purpose, permissions, (inner.clock)())).to_string()
                [..12]
                .to_string();
            let home = inner.home;
            inner.put_name(
                None,
                home,
                &format!("{REQUESTS}{id}"),
                text.as_bytes(),
                changed,
            )?;
            Ok(id)
        })
        .ok_or("the node stopped")?
        .map_err(|error: Error| error.to_string())
    }

    fn share(&self, caller: &Caller, path: &str) -> Result<String, String> {
        let app = caller.app;
        self.with(|inner, changed| {
            let key = inner.app_key(app).public();
            let (space, name) = inner.resolve_app(app, path).map_err(|e| format!("{e:?}"))?;
            let s = inner.node.space(space).ok_or("the file is not here")?;
            let file = s.find(&name).into_iter().next().ok_or("no such file")?;
            if !s.may(
                Principal::Key(key),
                Permission::ShareSend,
                &Resource::Node(file.id),
            ) {
                return Err(format!("{app} may not share {path} (it needs share.send)"));
            }
            let id = Hash::of_value(&(app, space, file.id, (inner.clock)())).to_string()[..12]
                .to_string();
            let short = name.rsplit('/').next().unwrap_or(&name);
            let text = format!(
                "{app}\nshare\nShare {short}\n{space}\n{}",
                grant_text(file.id)
            );
            let home = inner.home;
            inner
                .put_name(
                    None,
                    home,
                    &format!("{REQUESTS}{id}"),
                    text.as_bytes(),
                    changed,
                )
                .map_err(|e| e.to_string())?;
            Ok(id)
        })
        .ok_or("the node stopped")?
    }
}

#[cfg(test)]
mod tests {
    use super::app_id;

    #[test]
    fn app_ids_that_start_with_app_are_for_the_kernel() {
        assert_eq!(app_id("photos"), "photos");
        assert_eq!(app_id("Photos"), "photos");
        assert_eq!(app_id("com.example.notes"), "com-example-notes");
        assert_eq!(app_id("fileos"), "app-fileos");
        assert_eq!(app_id("app-fileos"), "app-app-fileos");
        assert_eq!(app_id("..."), "app-0");
        assert_eq!(app_id("app-0"), "app-app-0");
    }
}
