// SPDX-License-Identifier: AGPL-3.0-only

//! Cache files of apps: files on this node only, in `local/cache/<app>/`.
//!
//! They do not sync, and the node may delete them at any time: an app keeps
//! there only what it can make again, such as indexes and thumbnails. Each
//! app has a budget of bytes. When a write goes over it, the files used least
//! recently go first, until the cache is inside the budget again. Each file
//! counts as a whole number of blocks of [`BLOCK`] bytes, as on most disks,
//! so many small or empty files also fill the budget.
//!
//! The store keeps the size of each cache in memory once it knows it, so a
//! write does not look at every file: only a write that goes over the
//! budget does.
//!
//! As with other files of apps, a directory is only a prefix of names: an
//! empty directory is not kept.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use fileos_core::Error;

use crate::{Store, io_error, safe_name};

/// What is at a name in the cache of an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheStat {
    /// A file: its size in bytes, and when it was last written, in
    /// milliseconds since 1970.
    File {
        size: u64,
        time: u64,
    },
    Directory,
}

/// Where temporary files go before they get their name. No app has this
/// folder: the folders of apps have no `.` at the start.
const TMP: &str = ".tmp";

/// The bytes of one block: a cache file counts as a whole number of them,
/// and as one at least.
pub const BLOCK: u64 = 4096;

/// The bytes that a file of `len` bytes counts as in a budget.
fn cost(len: u64) -> u64 {
    len.max(1).div_ceil(BLOCK).saturating_mul(BLOCK)
}

fn cache_error(path: &Path, error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::NotFound => Error::not_found(format!("{} is not there", path.display())),
        io::ErrorKind::IsADirectory | io::ErrorKind::NotADirectory => {
            Error::invalid(format!("{}: {error}", path.display()))
        }
        _ => io_error(path, error),
    }
}

/// Notes that a file was used now, for the order in which files go.
fn used(path: &Path) {
    let now = fs::FileTimes::new().set_accessed(SystemTime::now());
    let _ = fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_times(now));
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Store {
    fn cache_root(&self) -> PathBuf {
        self.dir.join("local").join("cache")
    }

    fn cache_dir(&self, app: &str) -> PathBuf {
        self.cache_root().join(safe_name(app))
    }

    /// The sizes of the caches that the store knows. Every change to cache
    /// files holds this lock, so the sizes stay right.
    fn caches(&self) -> MutexGuard<'_, BTreeMap<String, u64>> {
        self.caches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes that the cache of an app counts as. It looks at every file
    /// only the first time.
    fn known_size(&self, caches: &mut BTreeMap<String, u64>, app: &str) -> u64 {
        *caches
            .entry(safe_name(app))
            .or_insert_with(|| self.cache_size(app))
    }

    /// Notes that the cache of an app changed by `add` and `take` bytes,
    /// when its size is known.
    fn note_size(caches: &mut BTreeMap<String, u64>, app: &str, add: u64, take: u64) {
        if let Some(size) = caches.get_mut(&safe_name(app)) {
            *size = size.saturating_add(add).saturating_sub(take);
        }
    }

    /// The path on disk of a name in the cache of an app. Names are like
    /// `index/a.db`; empty parts are left out.
    fn cache_path(&self, app: &str, name: &str) -> Result<PathBuf, Error> {
        let mut path = self.cache_dir(app);
        for part in name.split('/').filter(|p| !p.is_empty()) {
            if part == "." || part == ".." || part.contains(['\\', '\0']) {
                return Err(Error::invalid(format!(
                    "not a name for a cache file: {name:?}"
                )));
            }
            path.push(part);
        }
        Ok(path)
    }

    /// The bytes of a cache file of an app.
    ///
    /// # Errors
    ///
    /// When it is not there, or cannot be read.
    pub fn cache_read(&self, app: &str, name: &str) -> Result<Vec<u8>, Error> {
        let path = self.cache_path(app, name)?;
        let bytes = fs::read(&path).map_err(|e| cache_error(&path, e))?;
        used(&path);
        Ok(bytes)
    }

    /// Puts a cache file of an app, then deletes the files used least
    /// recently until the cache of the app is at most `budget` bytes. The
    /// new file stays.
    ///
    /// # Errors
    ///
    /// When the file is larger than the budget, its name is not good, or it
    /// cannot be written.
    pub fn cache_write(
        &self,
        app: &str,
        name: &str,
        data: &[u8],
        budget: u64,
    ) -> Result<(), Error> {
        let path = self.cache_path(app, name)?;
        if path == self.cache_dir(app) {
            return Err(Error::invalid("a cache file needs a name".into()));
        }
        let new = cost(data.len() as u64);
        if new > budget {
            return Err(Error::invalid(format!(
                "{name} is larger than the cache of the app ({budget} bytes)"
            )));
        }
        let tmp = self.cache_root().join(TMP);
        let make = || -> io::Result<tempfile::NamedTempFile> {
            fs::create_dir_all(&tmp)?;
            let mut file = tempfile::NamedTempFile::new_in(&tmp)?;
            io::Write::write_all(&mut file, data)?;
            // No half-written file after a crash: a cache can be lost, but
            // it may not be wrong.
            file.as_file().sync_all()?;
            Ok(file)
        };
        let file = make().map_err(|e| cache_error(&path, e))?;
        let mut caches = self.caches();
        let size = self.known_size(&mut caches, app);
        let old = fs::symlink_metadata(&path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map_or(0, |m| cost(m.len()));
        let put = || -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            file.persist(&path)?;
            Ok(())
        };
        put().map_err(|e| cache_error(&path, e))?;
        let size = size.saturating_add(new).saturating_sub(old);
        caches.insert(safe_name(app), size);
        if size > budget {
            self.trim(&mut caches, app, budget, Some(&path))?;
        }
        Ok(())
    }

    /// Deletes a cache file of an app.
    ///
    /// # Errors
    ///
    /// When it is not there, or is a directory.
    pub fn cache_delete(&self, app: &str, name: &str) -> Result<(), Error> {
        let path = self.cache_path(app, name)?;
        let mut caches = self.caches();
        let meta = fs::symlink_metadata(&path).map_err(|e| cache_error(&path, e))?;
        fs::remove_file(&path).map_err(|e| cache_error(&path, e))?;
        Self::note_size(&mut caches, app, 0, cost(meta.len()));
        self.cache_clean(app, &path);
        Ok(())
    }

    /// Gives a cache file of an app a new name. A file at `to` is replaced.
    ///
    /// # Errors
    ///
    /// When `from` is not there, or the file cannot be moved.
    pub fn cache_rename(&self, app: &str, from: &str, to: &str) -> Result<(), Error> {
        let old = self.cache_path(app, from)?;
        let new = self.cache_path(app, to)?;
        if new == self.cache_dir(app) {
            return Err(Error::invalid("a cache file needs a name".into()));
        }
        let mut caches = self.caches();
        if !old.is_file() {
            return Err(Error::not_found(format!("{from} is not a cache file")));
        }
        // A file at the new name goes.
        let replaced = fs::symlink_metadata(&new)
            .ok()
            .filter(|m| m.is_file() && old != new)
            .map_or(0, |m| cost(m.len()));
        if let Some(parent) = new.parent() {
            fs::create_dir_all(parent).map_err(|e| cache_error(parent, e))?;
        }
        fs::rename(&old, &new).map_err(|e| cache_error(&old, e))?;
        Self::note_size(&mut caches, app, 0, replaced);
        self.cache_clean(app, &old);
        Ok(())
    }

    /// The names directly under a name in the cache of an app.
    ///
    /// # Errors
    ///
    /// When there is no such directory.
    pub fn cache_list(&self, app: &str, name: &str) -> Result<Vec<String>, Error> {
        let path = self.cache_path(app, name)?;
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            // An empty cache is a directory with nothing in it.
            Err(e) if e.kind() == io::ErrorKind::NotFound && path == self.cache_dir(app) => {
                return Ok(Vec::new());
            }
            Err(e) => return Err(cache_error(&path, e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| cache_error(&path, e))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// What is at a name in the cache of an app.
    ///
    /// # Errors
    ///
    /// When nothing is there.
    pub fn cache_stat(&self, app: &str, name: &str) -> Result<CacheStat, Error> {
        let path = self.cache_path(app, name)?;
        if path == self.cache_dir(app) {
            return Ok(CacheStat::Directory);
        }
        let meta = fs::metadata(&path).map_err(|e| cache_error(&path, e))?;
        if meta.is_dir() {
            return Ok(CacheStat::Directory);
        }
        Ok(CacheStat::File {
            size: meta.len(),
            time: meta.modified().map_or(0, millis),
        })
    }

    /// Every cache file of an app, by its name, with its bytes. For tests
    /// and for people who look at what an app keeps.
    pub fn cache_files(&self, app: &str) -> Vec<(String, Vec<u8>)> {
        let root = self.cache_dir(app);
        Self::cache_walk(&root)
            .into_iter()
            .filter_map(|(path, _)| {
                let name = path.strip_prefix(&root).ok()?;
                let name = name
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                Some((name, fs::read(&path).ok()?))
            })
            .collect()
    }

    /// The bytes that the cache of an app counts as in its budget: each
    /// file as a whole number of blocks.
    pub fn cache_size(&self, app: &str) -> u64 {
        Self::cache_walk(&self.cache_dir(app))
            .iter()
            .map(|(_, m)| cost(m.len()))
            .sum()
    }

    /// Deletes cache files of an app, the ones used least recently first,
    /// until the cache is at most `budget` bytes. `keep` is not deleted.
    /// Call it with the lock of [`Self::caches`].
    fn trim(
        &self,
        caches: &mut BTreeMap<String, u64>,
        app: &str,
        budget: u64,
        keep: Option<&Path>,
    ) -> Result<(), Error> {
        let mut files = Self::cache_walk(&self.cache_dir(app));
        let mut total: u64 = files.iter().map(|(_, m)| cost(m.len())).sum();
        let last_used = |m: &fs::Metadata| m.accessed().or_else(|_| m.modified()).ok();
        files.sort_by_key(|(_, m)| last_used(m));
        let mut result = Ok(());
        for (path, meta) in files {
            if total <= budget {
                break;
            }
            if Some(path.as_path()) == keep {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    result = Err(io_error(&path, e));
                    break;
                }
            }
            total = total.saturating_sub(cost(meta.len()));
            self.cache_clean(app, &path);
        }
        caches.insert(safe_name(app), total);
        result
    }

    /// Deletes the whole cache of an app.
    ///
    /// # Errors
    ///
    /// When it cannot be deleted.
    pub fn cache_clear(&self, app: &str) -> Result<(), Error> {
        let dir = self.cache_dir(app);
        let mut caches = self.caches();
        caches.remove(&safe_name(app));
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_error(&dir, e)),
            _ => Ok(()),
        }
    }

    /// Every file under `dir`, with its metadata.
    fn cache_walk(dir: &Path) -> Vec<(PathBuf, fs::Metadata)> {
        let mut out = Vec::new();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_dir() {
                    dirs.push(entry.path());
                } else {
                    out.push((entry.path(), meta));
                }
            }
        }
        out
    }

    /// Deletes the empty directories above a file that went, up to the
    /// cache of the app.
    fn cache_clean(&self, app: &str, path: &Path) {
        let root = self.cache_dir(app);
        let mut dir = path.parent();
        while let Some(d) = dir.filter(|d| d.starts_with(&root) && *d != root) {
            if fs::remove_dir(d).is_err() {
                break;
            }
            dir = d.parent();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn cache_files_are_kept_and_listed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(
            store.cache_list("photos", "").unwrap(),
            Vec::<String>::new()
        );
        store
            .cache_write("photos", "sizes/a.png", b"1x1", BLOCK)
            .unwrap();
        assert_eq!(store.cache_read("photos", "sizes/a.png").unwrap(), b"1x1");
        assert_eq!(store.cache_list("photos", "").unwrap(), ["sizes"]);
        assert_eq!(store.cache_list("photos", "sizes").unwrap(), ["a.png"]);
        assert_eq!(
            store.cache_stat("photos", "sizes").unwrap(),
            CacheStat::Directory
        );
        assert!(matches!(
            store.cache_stat("photos", "sizes/a.png").unwrap(),
            CacheStat::File { size: 3, .. }
        ));
        store
            .cache_rename("photos", "sizes/a.png", "b.png")
            .unwrap();
        assert_eq!(
            store.cache_files("photos"),
            [("b.png".to_string(), b"1x1".to_vec())]
        );
        // The empty directory went with its last file.
        assert_eq!(store.cache_list("photos", "").unwrap(), ["b.png"]);
        store.cache_delete("photos", "b.png").unwrap();
        assert!(
            store
                .cache_read("photos", "b.png")
                .unwrap_err()
                .is_not_found()
        );
        store.cache_read("photos", "../x").unwrap_err();
        // Other apps have their own.
        assert_eq!(store.cache_files("chat"), Vec::new());
    }

    fn names(store: &Store, app: &str) -> Vec<String> {
        let mut names: Vec<String> = store.cache_files(app).into_iter().map(|(n, _)| n).collect();
        names.sort();
        names
    }

    #[test]
    fn the_files_used_least_recently_go_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        for name in ["a", "b", "c"] {
            store
                .cache_write("app", name, &[0; 40], 10 * BLOCK)
                .unwrap();
            let path = store.cache_path("app", name).unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_times(fs::FileTimes::new().set_accessed(old).set_modified(old))
                .unwrap();
        }
        // "a" was read last.
        store.cache_read("app", "a").unwrap();
        store.cache_write("app", "d", &[0; 40], 2 * BLOCK).unwrap();
        assert_eq!(names(&store, "app"), ["a", "d"]);
        assert_eq!(store.cache_size("app"), 2 * BLOCK);
        store
            .cache_write("app", "e", &[0; 2 * BLOCK as usize + 1], 2 * BLOCK)
            .unwrap_err();
        store.cache_clear("app").unwrap();
        assert_eq!(store.cache_size("app"), 0);
    }

    #[test]
    fn the_size_of_a_cache_is_kept_right() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let budget = 3 * BLOCK;
        // Empty files count too, so there cannot be any number of them.
        for name in ["a", "b", "c", "d"] {
            store.cache_write("app", name, b"", budget).unwrap();
        }
        assert_eq!(names(&store, "app").len(), 3);
        // A file written again, deleted or given the name of another counts
        // once.
        store.cache_clear("app").unwrap();
        store.cache_write("app", "a", &[1; 10], budget).unwrap();
        store
            .cache_write("app", "a", &[1; BLOCK as usize + 1], budget)
            .unwrap();
        store.cache_write("app", "b", b"b", budget).unwrap();
        store.cache_rename("app", "b", "a").unwrap();
        store.cache_write("app", "c", b"c", budget).unwrap();
        store.cache_delete("app", "c").unwrap();
        store
            .cache_write("app", "x/d", &[1; BLOCK as usize], budget)
            .unwrap();
        store
            .cache_write("app", "x/e", &[1; BLOCK as usize], budget)
            .unwrap();
        // Nothing went: the cache is two files of one block and "a".
        assert_eq!(names(&store, "app"), ["a", "x/d", "x/e"]);
        assert_eq!(
            store.caches().get("app").copied(),
            Some(store.cache_size("app"))
        );
    }
}
