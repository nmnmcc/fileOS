// SPDX-License-Identifier: AGPL-3.0-only

//! The fileOS app runtime, on wasmtime.
//!
//! - A [`Bundle`] is an `.app` folder: a `manifest.toml`, components in `bin/`
//!   and other files. It can come from a directory on disk or from a fileOS
//!   folder.
//! - An [`HttpApp`] gives an app the HTTP requests for its origin, with
//!   `wasi:http`. Each request gets a new instance, with limits on fuel,
//!   memory and time. Apps get no sockets and no HTTP requests of their own.
//!   The changes of watches and the times of schedules come as requests too.
//! - Apps see their view as standard `wasi:filesystem`, with one preopened
//!   directory, `/` (see the `files` module). Every call goes to an
//!   [`AppHost`], which checks it against the grants of the app's key. Each
//!   call says the app and the person of the request (see [`Caller`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use fileos_core::{Error, Hash};
use serde::Deserialize;
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

mod files;
mod http;
mod pack;
pub mod watch;

#[doc(inline)]
pub use http::{Answer, Body, HttpApp, Origin};

mod bindings {
    pub mod app {
        wasmtime::component::bindgen!({
            path: "../../wit",
            world: "app",
            require_store_data_send: true,
            with: {
                "wasi:http": wasmtime_wasi_http::p2::bindings::http,
                "wasi:io": wasmtime_wasi::p2::bindings::io,
                "wasi:clocks": wasmtime_wasi::p2::bindings::clocks,
                "wasi:cli": wasmtime_wasi::p2::bindings::cli,
                "wasi:random": wasmtime_wasi::p2::bindings::random,
                "wasi:filesystem/types.descriptor": crate::files::Descriptor,
                "wasi:filesystem/types.directory-entry-stream": crate::files::Entries,
            },
        });
    }
}

/// Fuel for one call into an app.
const APP_FUEL: u64 = 2_000_000_000;
/// Memory for one app instance.
const APP_MEMORY: usize = 256 << 20;

/// What kind of component a bundle has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    App,
}

/// One permission that an app asks for.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Permission {
    pub path: String,
    /// `read`, `write`, `append` or `read-write`.
    pub access: String,
    /// The key of the text that tells the user why, in `resources/locales/`.
    #[serde(default)]
    pub reason: String,
}

/// What happened to a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// It was not there, and now it is.
    Made,
    /// It has a new version.
    Changed,
    /// It was there, and now it is not.
    Deleted,
}

/// A path that an app watches, with options, as `fs.watch` and inotify have.
///
/// Every watch has a `name`. It sends its changes in batches to the app's
/// own `wasi:http` handler, at `POST /.well-known/fileos/watch/<name>` (see
/// [`watch`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Watch {
    pub path: String,
    /// Also the paths under it. On when not given.
    #[serde(default = "yes")]
    pub recursive: bool,
    /// Only names that match one of these patterns (`*` is any text, `?` is
    /// one letter), such as `*.jpg`. All names when empty.
    #[serde(default)]
    pub filter: Vec<String>,
    /// Only these kinds of change. All kinds when empty.
    #[serde(default)]
    pub kinds: Vec<ChangeKind>,
    /// The name of the watch: its changes go to
    /// `POST /.well-known/fileos/watch/<name>`.
    pub name: String,
    /// What comes with each change. `none` when not given.
    #[serde(default)]
    pub include: Option<watch::Include>,
    /// With `include = "content"`: the most bytes of content to send with
    /// one change. A larger file comes without its content. 1 MiB when not
    /// given.
    #[serde(default)]
    pub limit: Option<u64>,
    /// How changes are put together into one call.
    #[serde(default)]
    pub batch: Option<watch::Batch>,
    /// Where the watch starts when the app starts: `last` when not given.
    #[serde(default)]
    pub since: Option<watch::Since>,
}

fn yes() -> bool {
    true
}

impl Watch {
    /// Says if this watch wants to hear of `kind` at `path`.
    pub fn wants(&self, path: &str, kind: ChangeKind) -> bool {
        let rest = if self.path == "/" {
            path.strip_prefix('/')
        } else if path == self.path {
            Some("")
        } else {
            path.strip_prefix(&self.path)
                .and_then(|r| r.strip_prefix('/'))
        };
        let under = rest.is_some_and(|r| self.recursive || !r.contains('/'));
        let name = path.rsplit('/').next().unwrap_or(path);
        under
            && (self.kinds.is_empty() || self.kinds.contains(&kind))
            && (self.filter.is_empty() || self.filter.iter().any(|f| glob(f, name)))
    }
}

/// Says if `name` matches `pattern`: `*` is any text, `?` one letter.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// What an app may ask the person for at run time (see `fileos:app/access`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Ask {
    /// Exact permissions or templates, with commas: `read`, `files.read`.
    pub permissions: String,
    /// The key of the text that tells the person why, in `resources/locales/`.
    #[serde(default)]
    pub reason: String,
}

/// Files that an app takes when other apps share them (see
/// `fileos:app/access.share`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Receive {
    /// Name patterns, such as `*.jpg`. Any file when empty.
    #[serde(default)]
    pub filter: Vec<String>,
}

/// Where the kernel sends the request for a schedule of an app:
/// `POST /.well-known/fileos/schedule/<name>`, with `fileos-event: schedule`.
/// Requests from outside never reach paths under `/.well-known/fileos/`.
pub const SCHEDULE_PATH: &str = "/.well-known/fileos/schedule/";

/// Work that an app wants done from time to time, as Cloudflare's Cron
/// Triggers. The kernel sends a request to the app's own `wasi:http`
/// handler, so it needs nothing new in the app interface.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Schedule {
    pub name: String,
    /// How often: a number and `s`, `m`, `h` or `d`, at least one minute.
    pub every: String,
}

impl Schedule {
    /// How often, in seconds.
    ///
    /// # Errors
    ///
    /// When `every` is not a number and a unit, or is less than a minute.
    pub fn seconds(&self) -> Result<u64, Error> {
        let bad = || Error::invalid(format!("not a time for a schedule: {:?}", self.every));
        let unit = self.every.chars().last().ok_or_else(bad)?;
        let n: u64 = self.every[..self.every.len() - unit.len_utf8()]
            .parse()
            .ok()
            .ok_or_else(bad)?;
        let seconds = match unit {
            's' => n,
            'm' => n * 60,
            'h' => n * 3600,
            'd' => n * 86400,
            _ => return Err(bad()),
        };
        if seconds < 60 {
            return Err(Error::invalid(format!(
                "a schedule runs at most once a minute: {:?}",
                self.every
            )));
        }
        Ok(seconds)
    }
}

/// `manifest.toml` of an `.app` folder.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub version: String,
    pub build: u64,
    pub requires: String,
    pub main: String,
    #[serde(default)]
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub watch: Vec<Watch>,
    #[serde(default)]
    pub schedule: Vec<Schedule>,
    /// The most the app may ask for at run time, through the picker.
    #[serde(default)]
    pub asks: Vec<Ask>,
    /// What other apps may share with this app.
    #[serde(default)]
    pub receives: Vec<Receive>,
}

impl Manifest {
    /// The names of the watches that a change at `path` may touch. Their
    /// kinds are checked when the changes are sent.
    pub fn watches_at(&self, path: &str) -> Vec<String> {
        self.watch
            .iter()
            .filter(|w| {
                [ChangeKind::Made, ChangeKind::Changed, ChangeKind::Deleted]
                    .into_iter()
                    .any(|k| w.wants(path, k))
            })
            .map(|w| w.name.clone())
            .collect()
    }
}

/// The WIT version this runtime gives.
pub const WIT_VERSION: &str = "fileos:app@0.1.0";

/// An `.app` folder: its manifest and its files, by path.
#[derive(Clone, Debug)]
pub struct Bundle {
    manifest: Manifest,
    files: BTreeMap<String, Vec<u8>>,
}

impl Bundle {
    /// Reads a bundle from its files. Paths are like `"/manifest.toml"`.
    ///
    /// # Errors
    ///
    /// When there is no valid manifest, or the main component is missing.
    pub fn from_files(files: BTreeMap<String, Vec<u8>>) -> Result<Self, Error> {
        let text = files
            .get("/manifest.toml")
            .ok_or_else(|| Error::invalid("an .app folder needs a manifest.toml".into()))?;
        let text = std::str::from_utf8(text)
            .map_err(|e| Error::invalid(format!("manifest.toml is not UTF-8: {e}")))?;
        let manifest: Manifest =
            toml::from_str(text).map_err(|e| Error::invalid(format!("manifest.toml: {e}")))?;
        if manifest.requires != WIT_VERSION {
            return Err(Error::invalid(format!(
                "{} needs {}, but this runtime gives {WIT_VERSION}",
                manifest.id, manifest.requires
            )));
        }
        if !files.contains_key(&format!("/{}", manifest.main)) {
            return Err(Error::invalid(format!(
                "{} is not in the .app folder",
                manifest.main
            )));
        }
        let mut names = std::collections::BTreeSet::new();
        for w in &manifest.watch {
            w.check()?;
            if !names.insert(&w.name) {
                return Err(Error::invalid(format!(
                    "two watches are named {:?}",
                    w.name
                )));
            }
        }
        for schedule in &manifest.schedule {
            schedule.seconds()?;
            if schedule.name.is_empty()
                || !schedule
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(Error::invalid(format!(
                    "a schedule name has letters, digits, - and _: {:?}",
                    schedule.name
                )));
            }
        }
        Ok(Self { manifest, files })
    }

    /// Reads a bundle from a directory on disk.
    ///
    /// # Errors
    ///
    /// When the directory cannot be read, or [`Bundle::from_files`] fails.
    pub fn read_dir(dir: &Path) -> Result<Self, Error> {
        fn walk(
            dir: &Path,
            prefix: &str,
            out: &mut BTreeMap<String, Vec<u8>>,
        ) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = format!("{prefix}/{name}");
                if entry.file_type()?.is_dir() {
                    walk(&entry.path(), &path, out)?;
                } else {
                    out.insert(path, std::fs::read(entry.path())?);
                }
            }
            Ok(())
        }
        let mut files = BTreeMap::new();
        walk(dir, "", &mut files).map_err(|e| Error::invalid(format!("{}: {e}", dir.display())))?;
        Self::from_files(files)
    }

    /// The manifest checked when this bundle was opened.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The paths and bytes of all files in the bundle.
    pub fn files(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.files
            .iter()
            .map(|(path, data)| (path.as_str(), data.as_slice()))
    }

    /// The main component named in the manifest.
    ///
    /// # Panics
    ///
    /// If the bundle's internal check that the main file exists is broken.
    pub fn main(&self) -> &[u8] {
        &self.files[&format!("/{}", self.manifest.main)]
    }

    /// The hash of everything in the bundle. It changes when any file changes.
    pub fn hash(&self) -> Hash {
        Hash::of_value(
            &self
                .files
                .iter()
                .map(|(p, d)| (p, Hash::of(d)))
                .collect::<Vec<_>>(),
        )
    }
}

/// One wasmtime engine for all components of a node.
#[derive(Clone)]
pub struct Runtime {
    engine: wasmtime::Engine,
    requests: Arc<tokio::sync::Semaphore>,
    host_workers: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Runtime")
    }
}

impl Runtime {
    /// # Errors
    ///
    /// When wasmtime cannot start on this machine.
    pub fn new() -> Result<Self, Error> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = wasmtime::Engine::new(&config).map_err(wasm_error)?;
        Ok(Self {
            engine,
            // Each request has its own Wasm store. Bound their total cost.
            requests: Arc::new(tokio::sync::Semaphore::new(8)),
            // Some host calls wait for disk or the node's state lock.
            host_workers: Arc::new(tokio::sync::Semaphore::new(4)),
        })
    }

    fn component(&self, bundle: &Bundle, kind: Kind) -> Result<Component, Error> {
        if bundle.manifest.kind != kind {
            return Err(Error::invalid(
                format!("{} is not an {kind:?}", bundle.manifest.id).to_lowercase(),
            ));
        }
        Component::new(&self.engine, bundle.main()).map_err(wasm_error)
    }
}

fn wasm_error(e: wasmtime::Error) -> Error {
    Error::internal(format!("{e:#}")).with_source(e.into_boxed_dyn_error())
}

/// An error from the file system, as an app sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    Denied(String),
    NotFound,
    Invalid(String),
    Unavailable(String),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(message) => write!(f, "not allowed: {message}"),
            Self::NotFound => f.write_str("not found"),
            Self::Invalid(message) | Self::Unavailable(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for FsError {}

impl From<FsError> for Error {
    fn from(error: FsError) -> Self {
        let message = error.to_string();
        match error {
            FsError::Denied(_) => Self::denied(message),
            FsError::NotFound => Self::not_found(message),
            FsError::Invalid(_) => Self::invalid(message),
            FsError::Unavailable(_) => Self::unavailable(message),
        }
        .with_source(error)
    }
}

impl From<Error> for FsError {
    fn from(error: Error) -> Self {
        if error.is_denied() {
            Self::Denied(error.to_string())
        } else if error.is_not_found() {
            Self::NotFound
        } else if error.is_invalid() {
            Self::Invalid(error.to_string())
        } else {
            Self::Unavailable(error.to_string())
        }
    }
}

/// What is at a path in the view of an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stat {
    File(Meta),
    /// A prefix of names, a mount, or a name above mounts.
    Directory,
}

/// What the kernel knows of the newest version of a file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// The size in bytes.
    pub size: u64,
    /// The ID of the version, as text. It changes with every new version.
    pub version: String,
    /// The key that wrote the version, as text.
    pub author: String,
    /// When the author says it was made, in milliseconds since 1970.
    pub time: u64,
}

/// Who makes a call to the host: the app, and the person of the request
/// that the app is working on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller<'a> {
    /// The ID of the app, as in its manifest.
    pub app: &'a str,
    /// The person of the request, as the kernel put it in the `fileos-user`
    /// header: the ID of their account. `None` when no one is signed in, and
    /// in the requests of watches and schedules, which the kernel makes.
    pub user: Option<&'a str>,
}

/// The owned form of a [`Caller`], kept by an app instance for all of its
/// calls.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Who {
    app: String,
    user: Option<String>,
}

impl Who {
    fn caller(&self) -> Caller<'_> {
        Caller {
            app: &self.app,
            user: self.user.as_deref(),
        }
    }
}

/// What an app may call. The node gives this. Every call says who makes it
/// (see [`Caller`]).
pub trait AppHost: Send + Sync {
    /// # Errors
    ///
    /// See [`FsError`].
    fn read(&self, caller: &Caller, path: &str) -> Result<Vec<u8>, FsError>;
    /// # Errors
    ///
    /// See [`FsError`].
    fn write(&self, caller: &Caller, path: &str, data: Vec<u8>) -> Result<(), FsError>;
    /// The same as [`write`](Self::write), from bytes that the caller keeps.
    /// The default makes a copy; a host that can write from a slice gives
    /// its own, so a large file is not kept two times.
    ///
    /// # Errors
    ///
    /// See [`FsError`].
    fn write_bytes(&self, caller: &Caller, path: &str, data: &[u8]) -> Result<(), FsError> {
        self.write(caller, path, data.to_vec())
    }
    /// # Errors
    ///
    /// See [`FsError`].
    fn delete(&self, caller: &Caller, path: &str) -> Result<(), FsError>;
    /// # Errors
    ///
    /// See [`FsError`].
    fn list(&self, caller: &Caller, path: &str) -> Result<Vec<String>, FsError>;
    /// What is at `path`: a file, with what the kernel knows of it, or a
    /// directory. The default reads the file, or lists the directory.
    ///
    /// # Errors
    ///
    /// See [`FsError`].
    fn stat(&self, caller: &Caller, path: &str) -> Result<Stat, FsError> {
        if path.trim_matches('/').is_empty() {
            return Ok(Stat::Directory);
        }
        match self.read(caller, path) {
            Ok(bytes) => Ok(Stat::File(Meta {
                size: bytes.len() as u64,
                version: Hash::of(&bytes).to_string(),
                ..Meta::default()
            })),
            Err(FsError::NotFound) => match self.list(caller, path) {
                Ok(names) if !names.is_empty() => Ok(Stat::Directory),
                Ok(_) => Err(FsError::NotFound),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    }
    /// Says if the app may write a file at `path`, before it writes, so that
    /// an app hears "no" when it opens a file and not only when it closes
    /// it. The default says yes; the write itself is always checked.
    ///
    /// # Errors
    ///
    /// See [`FsError`].
    fn check_write(&self, caller: &Caller, path: &str) -> Result<(), FsError> {
        let _ = (caller, path);
        Ok(())
    }
    /// Gives the file at `from` the name `to`. A file at `to` is replaced.
    /// The default writes a copy and deletes the old name.
    ///
    /// # Errors
    ///
    /// See [`FsError`].
    fn rename(&self, caller: &Caller, from: &str, to: &str) -> Result<(), FsError> {
        let bytes = self.read(caller, from)?;
        self.write(caller, to, bytes)?;
        self.delete(caller, from)
    }
    fn log(&self, caller: &Caller, message: &str);
    /// Files a request of the app for access, for the person to answer.
    /// Gives its ID.
    ///
    /// # Errors
    ///
    /// When the app may not ask for this, or the node has no picker.
    fn ask(&self, caller: &Caller, purpose: &str, permissions: &str) -> Result<String, String> {
        let _ = (caller, purpose, permissions);
        Err("this node cannot ask the person".into())
    }
    /// Files an offer of a file by the app to another app, for the person
    /// to answer. Gives its ID.
    ///
    /// # Errors
    ///
    /// When the app may not share the file, or the node cannot ask.
    fn share(&self, caller: &Caller, path: &str) -> Result<String, String> {
        let _ = (caller, path);
        Err("this node cannot ask the person".into())
    }
}

/// A shared host that handles calls made by an app.
#[derive(Clone)]
pub struct Host(Arc<dyn AppHost>);

impl Host {
    /// Makes a host from its implementation.
    pub fn new(host: impl AppHost + 'static) -> Self {
        Self(Arc::new(host))
    }
}

impl<T: AppHost + 'static> From<Arc<T>> for Host {
    fn from(host: Arc<T>) -> Self {
        Self(host)
    }
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Host")
    }
}

struct AppCtx {
    who: Arc<Who>,
    host: Host,
    host_workers: Arc<tokio::sync::Semaphore>,
    files: Arc<files::Files>,
    limits: StoreLimits,
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    hooks: NoOutgoingHttp,
}

/// The `wasi:http` hooks of an app. An app may not send HTTP requests of its
/// own, so `send_request` gives an error, as it does with no hooks at all.
struct NoOutgoingHttp;

impl wasmtime_wasi_http::WasiHttpHooks for NoOutgoingHttp {
    fn send_request(
        &mut self,
        _request: hyper::Request<wasmtime_wasi_http::p2::body::HyperOutgoingBody>,
        _options: Option<wasmtime_wasi_http::RequestOptions>,
        _done: Box<dyn Future<Output = Result<(), wasmtime_wasi_http::Error>> + Send>,
    ) -> Box<dyn Future<Output = OutgoingResult> + Send> {
        Box::new(std::future::ready(Err(
            wasmtime_wasi_http::Error::HttpRequestDenied,
        )))
    }
}

/// What a `send_request` gives back: a response, and a future for the end
/// of its body.
type OutgoingResult = Result<
    (
        hyper::Response<wasmtime_wasi_http::p2::body::HyperIncomingBody>,
        Box<dyn Future<Output = Result<(), wasmtime_wasi_http::Error>> + Send>,
    ),
    wasmtime_wasi_http::Error,
>;

impl AppCtx {
    fn new(who: Who, host: Host, host_workers: Arc<tokio::sync::Semaphore>) -> Self {
        Self {
            who: Arc::new(who),
            host,
            files: Arc::new(files::Files::new(
                Arc::clone(&host_workers),
                files::MAX_HELD,
            )),
            host_workers,
            limits: StoreLimitsBuilder::new().memory_size(APP_MEMORY).build(),
            table: ResourceTable::new(),
            // No files, no environment, no network, and nothing on the
            // standard streams of the node.
            wasi: WasiCtx::builder()
                .allow_tcp(false)
                .allow_udp(false)
                .allow_ip_name_lookup(false)
                .build(),
            http: WasiHttpCtx::new(),
            hooks: NoOutgoingHttp,
        }
    }
}

impl Drop for AppCtx {
    fn drop(&mut self) {
        // The instance stopped: the resources of the app go next, and files
        // that it did not close are not written.
        self.files.stop();
    }
}

impl WasiView for AppCtx {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for AppCtx {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}

/// Adds the WASI interfaces that `wasi:http` does not add: files, and what
/// the standard library of a language needs.
fn add_wasi_to_linker(linker: &mut Linker<AppCtx>) -> Result<(), Error> {
    use bindings::app::wasi::filesystem::{preopens, types};
    use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
    use wasmtime_wasi::p2::bindings::{cli, random};
    use wasmtime_wasi::random::WasiRandom;
    let l = linker;
    types::add_to_linker::<AppCtx, HasSelf<AppCtx>>(l, |c| c).map_err(wasm_error)?;
    preopens::add_to_linker::<AppCtx, HasSelf<AppCtx>>(l, |c| c).map_err(wasm_error)?;
    cli::environment::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::exit::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::terminal_input::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::terminal_output::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::terminal_stdin::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::terminal_stdout::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    cli::terminal_stderr::add_to_linker::<AppCtx, WasiCli>(l, AppCtx::cli).map_err(wasm_error)?;
    random::insecure::add_to_linker::<AppCtx, WasiRandom>(l, |c| c.wasi.random())
        .map_err(wasm_error)?;
    random::insecure_seed::add_to_linker::<AppCtx, WasiRandom>(l, |c| c.wasi.random())
        .map_err(wasm_error)?;
    Ok(())
}
