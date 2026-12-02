// SPDX-License-Identifier: AGPL-3.0-only

//! Cache files of apps: files on this node only, in `local/cache/<app>/`.
//!
//! They do not sync, and the node may delete them at any time: an app keeps
//! there only what it can make again, such as indexes and thumbnails. Each
//! app has a budget of bytes. When a write goes over it, the files used least
//! recently go first, until the cache is inside the budget again.
//!
//! As with other files of apps, a directory is only a prefix of names: an
//! empty directory is not kept.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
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
        if data.len() as u64 > budget {
            return Err(Error::invalid(format!(
                "{name} is larger than the cache of the app ({budget} bytes)"
            )));
        }
        let tmp = self.cache_root().join(TMP);
        let write = || -> io::Result<()> {
            fs::create_dir_all(&tmp)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = tempfile::NamedTempFile::new_in(&tmp)?;
            io::Write::write_all(&mut file, data)?;
            // No half-written file after a crash: a cache can be lost, but
            // it may not be wrong.
            file.as_file().sync_all()?;
            file.persist(&path)?;
            Ok(())
        };
        write().map_err(|e| cache_error(&path, e))?;
        self.cache_trim(app, budget, Some(&path))
    }

    /// Deletes a cache file of an app.
    ///
    /// # Errors
    ///
    /// When it is not there, or is a directory.
    pub fn cache_delete(&self, app: &str, name: &str) -> Result<(), Error> {
        let path = self.cache_path(app, name)?;
        fs::remove_file(&path).map_err(|e| cache_error(&path, e))?;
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
        if !old.is_file() {
            return Err(Error::not_found(format!("{from} is not a cache file")));
        }
        if let Some(parent) = new.parent() {
            fs::create_dir_all(parent).map_err(|e| cache_error(parent, e))?;
        }
        fs::rename(&old, &new).map_err(|e| cache_error(&old, e))?;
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

    /// The bytes in the cache of an app.
    pub fn cache_size(&self, app: &str) -> u64 {
        Self::cache_walk(&self.cache_dir(app))
            .iter()
            .map(|(_, m)| m.len())
            .sum()
    }

    /// Deletes cache files of an app, the ones used least recently first,
    /// until the cache is at most `budget` bytes. `keep` is not deleted.
    ///
    /// # Errors
    ///
    /// When a file cannot be deleted.
    pub fn cache_trim(&self, app: &str, budget: u64, keep: Option<&Path>) -> Result<(), Error> {
        let mut files = Self::cache_walk(&self.cache_dir(app));
        let mut total: u64 = files.iter().map(|(_, m)| m.len()).sum();
        if total <= budget {
            return Ok(());
        }
        let last_used = |m: &fs::Metadata| m.accessed().or_else(|_| m.modified()).ok();
        files.sort_by_key(|(_, m)| last_used(m));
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
                Err(e) => return Err(io_error(&path, e)),
            }
            total = total.saturating_sub(meta.len());
            self.cache_clean(app, &path);
        }
        Ok(())
    }

    /// Deletes the whole cache of an app.
    ///
    /// # Errors
    ///
    /// When it cannot be deleted.
    pub fn cache_clear(&self, app: &str) -> Result<(), Error> {
        let dir = self.cache_dir(app);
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
            .cache_write("photos", "sizes/a.png", b"1x1", 100)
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

    #[test]
    fn the_files_used_least_recently_go_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        for name in ["a", "b", "c"] {
            store.cache_write("app", name, &[0; 40], 1000).unwrap();
            let path = store.cache_path("app", name).unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_times(fs::FileTimes::new().set_accessed(old).set_modified(old))
                .unwrap();
        }
        // "a" was read last.
        store.cache_read("app", "a").unwrap();
        store.cache_write("app", "d", &[0; 40], 100).unwrap();
        let mut names: Vec<String> = store
            .cache_files("app")
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        names.sort();
        assert_eq!(names, ["a", "d"]);
        assert_eq!(store.cache_size("app"), 80);
        store.cache_write("app", "e", &[0; 101], 100).unwrap_err();
        store.cache_clear("app").unwrap();
        assert_eq!(store.cache_size("app"), 0);
    }
}
