// SPDX-License-Identifier: AGPL-3.0-only

//! A log as the node still uses it: a space mounted at a node path, whose
//! files are named by their paths from the top dir.
//!
//! A path in a space such as `2026/a.jpg` is walked from the top dir of its
//! log, one part at a time. The node makes the dirs that are not there when
//! it puts a file (as `mkdir -p`). This goes when the node has one tree of
//! its own (see the docs page "Files and dirs").

use std::ops::Deref;

use fileos_core::Hash;
use fileos_dir::{File, FileKind, Id, Log, Resource};

/// A log, with files named by their paths.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Space<'a>(pub(crate) &'a Log);

impl Deref for Space<'_> {
    type Target = Log;

    fn deref(&self) -> &Log {
        self.0
    }
}

/// The spaces of a node.
pub(crate) trait Spaces {
    fn space(&self, id: Hash) -> Option<Space<'_>>;
}

impl Spaces for fileos_dir::Node {
    fn space(&self, id: Hash) -> Option<Space<'_>> {
        self.log(id).map(Space)
    }
}

/// `file` with the name of each version as the path `dir` and that name.
fn named(dir: &str, mut file: File) -> File {
    if !dir.is_empty() {
        for v in &mut file.versions {
            v.name = format!("{dir}/{}", v.name);
        }
    }
    file
}

/// The dir part of a path, and its last part: `a/b/c` is `a/b` and `c`.
pub(crate) fn split(path: &str) -> (&str, &str) {
    let path = path.trim_matches('/');
    match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

impl Space<'_> {
    /// Every file (not dir) in the tree, once, with the names of its
    /// versions as paths.
    pub(crate) fn files(&self) -> Vec<File> {
        let mut seen = std::collections::BTreeSet::new();
        self.0
            .walk()
            .into_iter()
            .filter(|(_, f)| f.kind == FileKind::File && seen.insert(f.id))
            .map(|(path, f)| named(split(&path).0, f))
            .collect()
    }

    /// The file with this ID, if it is in the tree, with the names of its
    /// versions as paths.
    pub(crate) fn file(&self, id: Id) -> Option<File> {
        let path = self.0.paths(id).into_iter().next()?;
        Some(named(split(&path).0, self.0.file(id)?))
    }

    /// The files (not dirs) at `path`, with the names of their versions as
    /// paths.
    pub(crate) fn find(&self, path: &str) -> Vec<File> {
        let (dir, _) = split(path);
        self.0
            .lookup(path)
            .into_iter()
            .filter(|f| f.kind == FileKind::File)
            .map(|f| named(dir, f))
            .collect()
    }

    /// The dir at `path`, if there is one (the one with the lowest ID).
    pub(crate) fn dir(&self, path: &str) -> Option<Id> {
        self.0
            .lookup(path)
            .into_iter()
            .find(|f| f.kind == FileKind::Dir)
            .map(|f| f.id)
    }

    /// The dir at `path`, or else the nearest dir above it that is there.
    pub(crate) fn nearest_dir(&self, path: &str) -> Id {
        let mut path = path.trim_matches('/');
        loop {
            if let Some(dir) = self.dir(path) {
                return dir;
            }
            if path.is_empty() {
                return self.0.top();
            }
            path = split(path).0;
        }
    }

    /// What a grant or a check on `path` is on: the file at that path, or
    /// else the dir at that path, or else the nearest dir above it.
    pub(crate) fn resource(&self, path: &str) -> Resource {
        match self.find(path).first() {
            Some(file) => Resource::Node(file.id),
            None => Resource::Node(self.nearest_dir(path)),
        }
    }

    /// The names in the dir at `path`, if it is there.
    pub(crate) fn names_in(&self, path: &str) -> Option<Vec<String>> {
        let dirs: Vec<Id> = self
            .0
            .lookup(path)
            .into_iter()
            .filter(|f| f.kind == FileKind::Dir)
            .map(|f| f.id)
            .collect();
        if dirs.is_empty() {
            return None;
        }
        let mut names: Vec<String> = dirs
            .into_iter()
            .flat_map(|d| self.0.children(d))
            .map(|f| f.name().to_string())
            .collect();
        names.sort();
        names.dedup();
        Some(names)
    }

    /// The dir of `file` that is at the dir path of `path`.
    pub(crate) fn dir_of_path(&self, file: Id, path: &str) -> Option<Id> {
        let at: Vec<Id> = self
            .0
            .lookup(split(path).0)
            .into_iter()
            .map(|f| f.id)
            .collect();
        self.0.dirs_of(file).into_iter().find(|d| at.contains(d))
    }
}
