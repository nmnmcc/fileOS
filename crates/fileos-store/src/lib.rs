// SPDX-License-Identifier: AGPL-3.0-only

//! fileOS on disk.
//!
//! One data directory has everything of one node:
//!
//! ```text
//! node.key                the seed of the node key (32 bytes)
//! identity-*.key          the keys of an identity, on the node that holds them
//! recipients.key          the secrets this node gets keys with (the newest two)
//! home                    the ID of the home space of the node
//! content/<hash>          content: chunks and lists of chunks, by their hash
//! spaces/<id>.log         the snapshot and later entries of each space
//! journal/<seq>.seg        the journal of the authority, in segments
//! snap/<seq>.cbor          the index of a snapshot of the authority
//! queue/                   the changes of this device that wait, and the refused list
//! local/<name>.cbor        small files of node data, such as `origins`
//! local/<app>.<name>.watch the position of a watch of an app
//! local/cache/<app>/       the cache files of each app, on this node only
//! auth.cbor               sign-in: passkeys and refresh tokens (hashed)
//! dtls.cert               the DTLS key and certificate of the node, for WebRTC
//! gateway.token           the token for the local gateway
//! gateway.addr            the address the gateway listens on, while it runs
//! ```
//!
//! A copy of the directory is a backup.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufReader, Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use fileos_core::{Bytes, Error, Hash, SecretKey, decode, encode};
use fileos_dir::{Contents, Entry, Log, Snapshot};

mod cache;
mod journal;
mod queue;
mod snap;

pub use cache::CacheStat;
pub use journal::{Journal, JournalSettings, SyncPoint};
pub use queue::{Queue, QueueLimits};
pub use snap::{SnapInfo, SnapKeep};

/// The data directory of one node.
#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
    entropy: fn() -> Result<[u8; 32], Error>,
    /// The bytes in the cache of each app, once known. Every change to cache
    /// files holds this lock.
    caches: std::sync::Arc<std::sync::Mutex<BTreeMap<String, u64>>>,
}

fn io_error(path: &Path, error: io::Error) -> Error {
    Error::from(error).context(path.display())
}

/// 32 random bytes from the operating system.
///
/// # Errors
///
/// When the operating system has no source of randomness.
pub fn random_seed() -> Result<[u8; 32], Error> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| Error::internal(format!("no randomness: {e}")))?;
    Ok(seed)
}

impl Store {
    /// Opens a data directory, and makes it if it is not there.
    ///
    /// # Errors
    ///
    /// When the directories cannot be made.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with_entropy(dir.as_ref(), random_seed)
    }

    /// Opens a store with a source of random bytes supplied by the caller.
    ///
    /// # Errors
    ///
    /// When the directories cannot be made.
    pub fn open_with_entropy(
        dir: &Path,
        entropy: fn() -> Result<[u8; 32], Error>,
    ) -> Result<Self, Error> {
        for sub in ["content", "spaces", "local"] {
            let path = dir.join(sub);
            fs::create_dir_all(&path).map_err(|e| io_error(&path, e))?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            entropy,
            caches: std::sync::Arc::default(),
        })
    }

    /// Gets random bytes for a key or a space ID.
    ///
    /// # Errors
    ///
    /// When the random source fails.
    pub fn seed(&self) -> Result<[u8; 32], Error> {
        (self.entropy)()
    }

    /// The path to the data directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn read_or_make(
        &self,
        name: &str,
        make: impl FnOnce() -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let path = self.dir.join(name);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let bytes = make()?;
                write_atomic(&path, &bytes)?;
                Ok(bytes)
            }
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// The key of this node. It is made the first time.
    ///
    /// # Errors
    ///
    /// When the key file cannot be read or made, or is broken.
    pub fn key(&self) -> Result<SecretKey, Error> {
        let seed = self.read_or_make("node.key", || self.seed().map(Vec::from))?;
        let seed: [u8; 32] = seed.try_into().map_err(|bytes: Vec<u8>| {
            Error::invalid(format!("node.key has {} bytes, not 32", bytes.len()))
        })?;
        Ok(SecretKey::from_seed(&seed))
    }

    /// A secret key of the identity that this node holds, by its use
    /// (`rotation` or `signing`), if this node holds it. Most nodes do not:
    /// the keys of an identity are on one device only.
    ///
    /// # Errors
    ///
    /// When the file is there but cannot be read, or is broken.
    pub fn identity_key(&self, usage: &str) -> Result<Option<SecretKey>, Error> {
        let name = format!("identity-{usage}.key");
        let path = self.dir.join(&name);
        let seed = match fs::read(&path) {
            Ok(seed) => seed,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(&path, e)),
        };
        let seed: [u8; 32] = seed.try_into().map_err(|bytes: Vec<u8>| {
            Error::invalid(format!("{name} has {} bytes, not 32", bytes.len()))
        })?;
        Ok(Some(SecretKey::from_seed(&seed)))
    }

    /// Keeps a secret key of an identity on this node, by its use.
    ///
    /// # Errors
    ///
    /// When this node already has a key for that use, or the file cannot be
    /// written.
    pub fn set_identity_key(&self, usage: &str, key: &SecretKey) -> Result<(), Error> {
        if self.identity_key(usage)?.is_some() {
            return Err(Error::invalid(format!(
                "this node already has an identity {usage} key"
            )));
        }
        write_atomic(&self.dir.join(format!("identity-{usage}.key")), &key.seed())
    }

    /// Keeps a new secret key of an identity on this node in place of the
    /// one it had for that use, such as a new signing key.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn replace_identity_key(&self, usage: &str, key: &SecretKey) -> Result<(), Error> {
        write_atomic(&self.dir.join(format!("identity-{usage}.key")), &key.seed())
    }

    /// The recipient secrets of this node, with the time each was made.
    ///
    /// # Errors
    ///
    /// When the file is there but cannot be read, or is broken.
    pub fn recipients(&self) -> Result<Vec<(u64, [u8; 32])>, Error> {
        let path = self.dir.join("recipients.key");
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_error(&path, e)),
        };
        let kept: Vec<(u64, Bytes)> = decode(&bytes)?;
        kept.into_iter()
            .map(|(t, k)| {
                let k: [u8; 32] = k.0.try_into().map_err(|bytes: Vec<u8>| {
                    Error::invalid(format!(
                        "recipients.key has a secret of {} bytes, not 32",
                        bytes.len()
                    ))
                })?;
                Ok((t, k))
            })
            .collect()
    }

    /// Keeps the recipient secrets of this node, in place of the ones before:
    /// a secret that is not given again is destroyed.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn set_recipients(&self, kept: &[(u64, [u8; 32])]) -> Result<(), Error> {
        let kept: Vec<(u64, Bytes)> = kept.iter().map(|(t, k)| (*t, Bytes(k.to_vec()))).collect();
        write_atomic(&self.dir.join("recipients.key"), &encode(&kept))
    }

    /// The sign-in state of this node, as `fileos-auth` keeps it.
    ///
    /// # Errors
    ///
    /// When the file is there but cannot be read.
    pub fn auth(&self) -> Result<Option<Vec<u8>>, Error> {
        let path = self.dir.join("auth.cbor");
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn set_auth(&self, bytes: &[u8]) -> Result<(), Error> {
        write_atomic(&self.dir.join("auth.cbor"), bytes)
    }

    /// The DTLS key and certificate of this node, as `fileos-rtc` keeps
    /// them, if they were made.
    ///
    /// # Errors
    ///
    /// When the file is there but cannot be read.
    pub fn dtls_certificate(&self) -> Result<Option<Vec<u8>>, Error> {
        let path = self.dir.join("dtls.cert");
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// Keeps the DTLS key and certificate of this node. The file holds a
    /// private key; it is written like `node.key`.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn set_dtls_certificate(&self, bytes: &[u8]) -> Result<(), Error> {
        write_atomic(&self.dir.join("dtls.cert"), bytes)
    }

    /// The token that a local client gives to the gateway. It is made the first time.
    ///
    /// # Errors
    ///
    /// When the token file cannot be read or made.
    pub fn token(&self) -> Result<String, Error> {
        let bytes = self.read_or_make("gateway.token", || {
            Ok(Hash(self.seed()?).to_string().into_bytes())
        })?;
        String::from_utf8(bytes)
            .map_err(|e| Error::invalid(format!("gateway.token is not text: {e}")))
    }

    /// The ID of the home space, if there is one yet.
    ///
    /// # Errors
    ///
    /// When the file is there but broken.
    pub fn home(&self) -> Result<Option<Hash>, Error> {
        let path = self.dir.join("home");
        match fs::read_to_string(&path) {
            Ok(text) => text.trim().parse().map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn set_home(&self, home: Hash) -> Result<(), Error> {
        write_atomic(&self.dir.join("home"), home.to_string().as_bytes())
    }

    fn piece_path(&self, hash: Hash) -> PathBuf {
        self.dir.join("content").join(hash.to_string())
    }

    /// Keeps a piece of content under its hash, if the hash is right.
    ///
    /// # Errors
    ///
    /// When the hash is wrong, or the file cannot be written.
    pub fn put_piece(&self, hash: Hash, data: &[u8]) -> Result<(), Error> {
        if Hash::of(data) != hash {
            return Err(Error::invalid(format!("content that is not {hash}")));
        }
        let path = self.piece_path(hash);
        if !path.exists() {
            write_atomic(&path, data)?;
        }
        Ok(())
    }

    fn log_path(&self, space: Hash) -> PathBuf {
        self.dir.join("spaces").join(format!("{space}.log"))
    }

    fn lock_logs(&self) -> Result<fs::File, Error> {
        let path = self.dir.join("spaces").join(".lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        file.lock().map_err(|e| io_error(&path, e))?;
        Ok(file)
    }

    /// Adds entries to a space log after removing any incomplete tail.
    ///
    /// # Errors
    ///
    /// When the log cannot be written or its snapshot is incomplete.
    pub fn append_entries(&self, space: Hash, entries: &[Entry]) -> Result<(), Error> {
        if entries.is_empty() {
            return Ok(());
        }
        let _lock = self.lock_logs()?;
        let path = self.log_path(space);
        let mut out = Vec::new();
        for entry in entries {
            push_frame(&mut out, &encode(entry))?;
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        let len = file.metadata().map_err(|e| io_error(&path, e))?.len();
        let end = log_end(&file, len).map_err(|e| io_error(&path, e))?;
        if end != len {
            file.set_len(end).map_err(|e| io_error(&path, e))?;
        }
        file.seek(io::SeekFrom::Start(end))
            .map_err(|e| io_error(&path, e))?;
        if let Err(error) = file.write_all(&out).and_then(|()| file.sync_all()) {
            file.set_len(end)
                .and_then(|()| file.sync_all())
                .map_err(|e| {
                    io_error(&path, e)
                        .context(format_args!("could not undo a failed append ({error})"))
                })?;
            return Err(io_error(&path, error));
        }
        if len == 0 {
            sync_parent(&path).map_err(|e| io_error(&path, e))?;
        }
        Ok(())
    }

    /// Replaces a space's snapshot, what this node knows of it besides its
    /// entries ([`fileos_dir::LocalState`]), and its log, in one write: after
    /// a compaction, or when that state changed. So after a crash they
    /// always fit together.
    ///
    /// # Errors
    ///
    /// When the log cannot be written.
    pub fn save_space(&self, space: &Log) -> Result<(), Error> {
        let _lock = self.lock_logs()?;
        let mut out = Vec::from(LOG_HEADER);
        let base = space.base().map(encode).unwrap_or_default();
        push_frame(&mut out, &base)?;
        let local = space.local_state();
        if local != fileos_dir::LocalState::default() {
            out.extend_from_slice(&LOG_HEADER);
            push_frame(&mut out, &encode(&local))?;
        }
        for entry in space.iter() {
            push_frame(&mut out, &encode(entry))?;
        }
        let path = self.log_path(space.id());
        write_atomic(&path, &out)
    }

    /// Reads each space from its snapshot and complete log entries.
    ///
    /// # Errors
    ///
    /// When a file cannot be read, or a complete frame is broken.
    pub fn load_spaces(&self) -> Result<Vec<Log>, Error> {
        let _lock = self.lock_logs()?;
        let dir = self.dir.join("spaces");
        let mut paths = fs::read_dir(&dir)
            .map_err(|e| io_error(&dir, e))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io_error(&dir, e))?;
        paths.retain(|p| p.extension().is_some_and(|x| x == "log"));
        paths.sort();
        let mut spaces = Vec::new();
        for path in paths {
            let bytes = fs::read(&path).map_err(|e| io_error(&path, e))?;
            let (base, local, entries) = read_log(&bytes).map_err(|e| e.context(path.display()))?;
            let mut entries = entries.into_iter();
            let mut space = if let Some(snapshot) = base {
                Log::restore_local_snapshot(snapshot)?
            } else if let Some(genesis) = entries.next() {
                Log::from_genesis(&genesis)?
            } else {
                continue;
            };
            // What this node knows besides the entries goes in first, so a
            // stale entry is never taken and written again.
            if let Some(local) = local {
                space
                    .set_local_state(local)
                    .map_err(|e| e.context(path.display()))?;
            }
            space
                .insert(entries.collect())
                .map_err(|error| error.context(path.display()))?;
            spaces.push(space);
        }
        Ok(spaces)
    }
}

impl Store {
    /// A small file of data of this node, `local/<name>.cbor`: a map from
    /// text to bytes. It does not sync. Empty when it is not there.
    pub fn local_load(&self, name: &str) -> BTreeMap<String, Vec<u8>> {
        fs::read(self.local_path(name))
            .ok()
            .and_then(|bytes| decode::<BTreeMap<String, Bytes>>(&bytes).ok())
            .map(|map| map.into_iter().map(|(k, v)| (k, v.0)).collect())
            .unwrap_or_default()
    }

    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn local_save(&self, name: &str, map: &BTreeMap<String, Vec<u8>>) -> Result<(), Error> {
        let map: BTreeMap<&String, Bytes> =
            map.iter().map(|(k, v)| (k, Bytes(v.clone()))).collect();
        write_atomic(&self.local_path(name), &encode(&map))
    }

    fn local_path(&self, name: &str) -> PathBuf {
        self.dir
            .join("local")
            .join(format!("{}.cbor", safe_name(name)))
    }

    /// The position of the watch `name` of an app on this node: the
    /// version of each file that the app last heard of, by its path. It
    /// grows with the number of files that the watch sees, not with time.
    pub fn watch_load(&self, app: &str, name: &str) -> Option<BTreeMap<String, String>> {
        fs::read(self.watch_path(app, name))
            .ok()
            .and_then(|bytes| decode(&bytes).ok())
    }

    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn watch_save(
        &self,
        app: &str,
        name: &str,
        position: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        write_atomic(&self.watch_path(app, name), &encode(position))
    }

    /// Deletes the positions of the watches of an app that are not in
    /// `keep`: watches that its manifest no longer has.
    ///
    /// # Errors
    ///
    /// When the folder cannot be read or a file cannot be deleted.
    pub fn watch_keep(&self, app: &str, keep: &[&str]) -> Result<(), Error> {
        let keep: BTreeSet<PathBuf> = keep.iter().map(|n| self.watch_path(app, n)).collect();
        let dir = self.dir.join("local");
        let dir = dir.as_path();
        // `<app>.<name>.watch`; neither part has a `.`.
        let stem = format!("{}.", safe_name(app));
        let Ok(entries) = fs::read_dir(dir) else {
            return Ok(());
        };
        for entry in entries {
            let path = entry.map_err(|e| io_error(dir, e))?.path();
            let file = path
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = file
                .strip_prefix(&stem)
                .and_then(|rest| rest.strip_suffix(".watch"));
            if name.is_some_and(|n| !n.contains('.')) && !keep.contains(&path) {
                fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
            }
        }
        Ok(())
    }

    fn watch_path(&self, app: &str, name: &str) -> PathBuf {
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        self.dir
            .join("local")
            .join(format!("{}.{safe}.watch", safe_name(app)))
    }
}

/// A name that is safe as the name of a file: letters, digits and `-`;
/// every other letter becomes `_`. It has no `.`.
fn safe_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// A log that `save_space` wrote starts with this zero-length frame (no
// entry has zero bytes), then a snapshot frame. A zero-length snapshot means
// no base. Then, when the node knows more of the log than its entries (see
// `fileos_dir::LocalState`), another zero-length frame and that state. A log that only `append_entries` wrote has no header: it starts
// with the first entry of the space.
const LOG_HEADER: [u8; 4] = [0; 4];

fn push_frame(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len())
        .map_err(|e| Error::invalid("a log frame is too large".into()).with_source(e))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Finds the end of the last complete frame without decoding the entries.
fn log_end(file: &fs::File, len: u64) -> io::Result<u64> {
    let mut reader = BufReader::new(file);
    let mut pos = 0;
    let mut needs_base = false;
    while len - pos >= 4 {
        let mut size = [0; 4];
        reader.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size);
        if pos == 0 && size == 0 {
            needs_base = true;
        } else if u64::from(size) <= len - pos - 4 {
            needs_base = false;
        } else {
            break;
        }
        reader.seek_relative(i64::from(size))?;
        pos += 4 + u64::from(size);
    }
    if needs_base {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "a cut snapshot",
        ));
    }
    Ok(pos)
}

impl Contents for Store {
    fn has(&self, hash: Hash) -> bool {
        self.piece_path(hash).exists()
    }

    fn get(&self, hash: Hash) -> Option<Vec<u8>> {
        fs::read(self.piece_path(hash)).ok()
    }
}

fn take_frame<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    let (frame, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    *bytes = rest;
    Some(frame)
}

type ReadLog = (Option<Snapshot>, Option<fileos_dir::LocalState>, Vec<Entry>);

fn read_log(bytes: &[u8]) -> Result<ReadLog, Error> {
    let mut tail = bytes;
    let mut local = None;
    let base = if let Some(rest) = tail.strip_prefix(&LOG_HEADER) {
        tail = rest;
        let frame = take_frame(&mut tail).ok_or_else(|| Error::invalid("a cut snapshot".into()))?;
        if let Some(rest) = tail.strip_prefix(&LOG_HEADER) {
            tail = rest;
            let state =
                take_frame(&mut tail).ok_or_else(|| Error::invalid("a cut local state".into()))?;
            local = Some(decode(state)?);
        }
        if frame.is_empty() {
            None
        } else {
            Some(decode(frame)?)
        }
    } else {
        None
    };
    let mut entries = Vec::new();
    while let Some(frame) = take_frame(&mut tail) {
        entries.push(decode(frame)?);
    }
    Ok((base, local, entries))
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Writes a file so that it is never seen half written.
///
/// # Errors
///
/// When the file cannot be written or synced.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), Error> {
    write_replacement(path, data).map_err(|e| io_error(path, e))
}

fn write_replacement(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    sync_parent(path)
}

impl Store {
    /// Opens the journal, `journal/`.
    ///
    /// # Errors
    ///
    /// As [`Journal::open`].
    pub fn journal(&self, settings: JournalSettings) -> Result<Journal, Error> {
        Journal::open(&self.dir.join("journal"), settings)
    }

    /// Opens the queue of this device, `queue/`.
    ///
    /// # Errors
    ///
    /// As [`Queue::open`].
    pub fn queue(&self, limits: QueueLimits) -> Result<Queue, Error> {
        Queue::open(&self.dir.join("queue"), limits)
    }
}

#[cfg(test)]
mod tests {
    use fileos_dir::{Act, Content, Effect, FileKind, Permission, Principal, Resource, Retention};

    use super::*;

    fn create(log: &Log, name: &str) -> Act {
        Act::Create {
            kind: FileKind::File,
            dir: log.top(),
            name: name.into(),
            content: Content::of(name.as_bytes()),
            key: None,
        }
    }

    /// Ana writes `s` offline while the owner makes a checkpoint `c1`.
    /// Gives Ana's key, her log before `c1` comes, `s` and `c1`.
    fn stale_history() -> (SecretKey, Log, fileos_dir::Entry, fileos_dir::Entry) {
        let (owner, ana) = (
            SecretKey::from_seed(&[1; 32]),
            SecretKey::from_seed(&[2; 32]),
        );
        let (mut log, _) = Log::create(Principal::Key(owner.public()), &owner, 0, 1);
        let give = Act::Give {
            to: Principal::Key(ana.public()),
            effect: Effect::Allow,
            permissions: vec![
                Permission::DataKeep,
                Permission::FilesRead,
                Permission::FilesCreate,
            ],
            on: Resource::Node(log.top()),
        };
        log.write(&owner, 1, vec![give]).unwrap();
        let mut anas = log.clone();
        let s = anas.write(&ana, 2, vec![create(&anas, "s")]).unwrap();
        let c1 = log.checkpoint(&owner, 3, Retention::default()).unwrap();
        (ana, anas, s, c1)
    }

    fn save_and_load(log: &Log) -> Log {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.save_space(log).unwrap();
        let again = Store::open(dir.path()).unwrap();
        again.load_spaces().unwrap().remove(0)
    }

    /// How many entries of `author` make a file named `s`: the acts of `s`
    /// that count, one time each.
    fn copies(log: &Log, author: fileos_core::PublicKey) -> usize {
        log.iter()
            .filter(|e| e.header.author == author)
            .filter(|e| !log.rejected().contains_key(&e.hash()))
            .filter(
                |e| matches!(e.open().as_deref(), Ok([Act::Create { name, .. }]) if name == "s"),
            )
            .count()
    }

    /// The node takes `c1`: `s` goes with the compaction and its acts are
    /// put on top again (`r`), then it saves. A crash can come before that
    /// save or after it, as it is one write. In both cases the acts of `s`
    /// count once in the end, also when a peer sends `s` and `c1` again.
    #[test]
    fn a_stale_entry_is_not_written_again_after_a_restart() {
        let (ana, before, s, c1) = stale_history();
        let mut anas = before.clone();
        anas.insert(vec![c1.clone()]).unwrap();
        assert!(!anas.has(s.hash()), "s went with the compaction");
        let acts = anas.take_stale(ana.public());
        assert_eq!(acts.len(), 1);
        let (time, acts) = acts.into_iter().next().unwrap();
        anas.write(&ana, time, acts).unwrap();
        assert_eq!(copies(&anas, ana.public()), 1);
        // A crash after the save: the peer sends `s` again.
        let mut after = save_and_load(&anas);
        assert_eq!(after.local_state(), anas.local_state());
        let _ = after.insert(vec![s.clone(), c1.clone()]);
        assert!(!after.has(s.hash()));
        assert_eq!(after.take_stale(ana.public()), Vec::new());
        assert_eq!(after.digest(), anas.digest());
        // A crash before it: the node has `s` and not `c1` or `r` (which it
        // saves before it sends anything). `c1` comes again.
        let mut old = save_and_load(&before);
        let _ = old.insert(vec![c1, s.clone()]);
        let again = old.take_stale(ana.public());
        assert_eq!(again.len(), 1, "the acts of s, once");
        let (time, acts) = again.into_iter().next().unwrap();
        old.write(&ana, time, acts).unwrap();
        let _ = old.insert(vec![s]);
        assert_eq!(old.take_stale(ana.public()), Vec::new());
        assert_eq!(copies(&old, ana.public()), 1);
    }

    #[test]
    fn stale_acts_not_put_on_top_yet_are_kept_over_a_restart() {
        let (ana, mut anas, _, c1) = stale_history();
        anas.insert(vec![c1]).unwrap();
        // The node stops before it puts the acts of `s` on top, and no peer
        // sends `s` again.
        let mut loaded = save_and_load(&anas);
        let acts = loaded.take_stale(ana.public());
        assert_eq!(acts.len(), 1, "given once");
        assert_eq!(loaded.take_stale(ana.public()), Vec::new());
    }

    #[test]
    fn a_cut_log_accepts_new_writes_after_restart() {
        let key = SecretKey::from_seed(&[7; 32]);
        let (mut space, genesis) = Log::create(Principal::Key(key.public()), &key, 0, 1);
        let entry = space
            .write(
                &key,
                1,
                vec![Act::Create {
                    kind: FileKind::File,
                    dir: space.top(),
                    name: "first".into(),
                    content: Content::of(b"first"),
                    key: None,
                }],
            )
            .unwrap();
        let mut frame = Vec::new();
        push_frame(&mut frame, &encode(&entry)).unwrap();
        for prefix in [&frame[..2], &frame[..9]] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path()).unwrap();
            store
                .append_entries(space.id(), std::slice::from_ref(&genesis))
                .unwrap();
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(store.log_path(space.id()))
                .unwrap();
            file.write_all(prefix).unwrap();
            drop(file);

            let mut spaces = store.load_spaces().unwrap();
            let restored = &mut spaces[0];
            assert_eq!(restored.lookup("first"), []);
            let next = restored
                .write(
                    &key,
                    2,
                    vec![Act::Create {
                        kind: FileKind::File,
                        dir: restored.top(),
                        name: "next".into(),
                        content: Content::of(b"next"),
                        key: None,
                    }],
                )
                .unwrap();
            store.append_entries(restored.id(), &[next]).unwrap();
            let spaces = store.load_spaces().unwrap();
            assert_eq!(spaces[0].digest(), restored.digest());
        }
    }

    #[test]
    fn keeps_everything() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = store.key().unwrap();
        assert_eq!(store.key().unwrap().public(), key.public());
        let token = store.token().unwrap();
        assert_eq!(store.token().unwrap(), token);

        let (mut space, genesis) = Log::create(Principal::Key(key.public()), &key, 0, 1);
        store.put_piece(Hash::of(b"hello"), b"hello").unwrap();
        let entry = space
            .write(
                &key,
                1,
                vec![Act::Create {
                    kind: FileKind::File,
                    dir: space.top(),
                    name: "a".into(),
                    content: Content::of(b"hello"),
                    key: None,
                }],
            )
            .unwrap();
        store.append_entries(space.id(), &[genesis]).unwrap();
        store.append_entries(space.id(), &[entry]).unwrap();
        store.set_home(space.id()).unwrap();

        let again = Store::open(dir.path()).unwrap();
        let spaces = again.load_spaces().unwrap();
        assert_eq!(spaces.len(), 1);
        assert_eq!(spaces[0].digest(), space.digest());
        assert_eq!(again.home().unwrap(), Some(space.id()));
        assert_eq!(
            again.get(Hash::of(b"hello")).as_deref(),
            Some(&b"hello"[..])
        );

        // After compaction, the base and the rest are kept.
        space
            .checkpoint(&key, 2, fileos_dir::Retention::default())
            .unwrap();
        assert!(space.base().is_some());
        again.save_space(&space).unwrap();
        let spaces = again.load_spaces().unwrap();
        assert_eq!(spaces[0].digest(), space.digest());
        assert!(spaces[0].base().is_some());

        // The journal of the authority, a snapshot of its state, and the
        // queue of a device.
        let chain = crate::journal::tests::Chain::of(9);
        let authority = crate::journal::tests::key(100);
        let journal = again.journal(JournalSettings::default()).unwrap();
        for record in &chain.records {
            journal
                .append_and_wait(record.pos.seq, &encode(record))
                .unwrap();
        }
        drop(journal);
        let (snapshot, pieces) = fileos_tree::snapshot::make(&chain.states[5], &authority).unwrap();
        again
            .put_snapshot(4, &encode(&snapshot), &pieces, SnapKeep::default(), &|_| {
                false
            })
            .unwrap();
        let queue = again.queue(QueueLimits::default()).unwrap();
        queue.push(1, b"a change").unwrap();
        drop(queue);

        let again = Store::open(dir.path()).unwrap();
        let snapshots = again.snapshots().unwrap();
        assert_eq!(snapshots.len(), 1);
        let snapshot: fileos_tree::Snapshot = decode(&snapshots[0].signed.0).unwrap();
        let state = fileos_tree::snapshot::open(&snapshot, &authority.public(), &again).unwrap();
        let journal = again.journal(JournalSettings::default()).unwrap();
        let tail: Vec<fileos_tree::Record> = journal
            .read_from(5)
            .unwrap()
            .iter()
            .map(|(_, bytes)| decode(bytes).unwrap())
            .collect();
        let state = fileos_tree::replay(state, &tail).unwrap();
        assert_eq!(state.digest(), chain.state().digest());
        let queue = again.queue(QueueLimits::default()).unwrap();
        assert_eq!(queue.changes().unwrap(), [(1, b"a change".to_vec())]);
    }

    #[test]
    fn positions_of_watches_that_are_gone_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let position = BTreeMap::from([("/a".to_string(), "v1".to_string())]);
        for (app, name) in [("photos", "new"), ("photos", "old"), ("chat", "old")] {
            store.watch_save(app, name, &position).unwrap();
        }
        store.local_save("photos", &BTreeMap::new()).unwrap();
        store.watch_keep("photos", &["new"]).unwrap();
        assert_eq!(store.watch_load("photos", "new"), Some(position.clone()));
        assert_eq!(store.watch_load("photos", "old"), None);
        // Other apps and other files keep theirs.
        assert_eq!(store.watch_load("chat", "old"), Some(position));
        assert!(dir.path().join("local/photos.cbor").exists());
    }
}
