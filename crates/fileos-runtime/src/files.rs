// SPDX-License-Identifier: AGPL-3.0-only

//! `wasi:filesystem` for apps, on the kernel's files.
//!
//! An app gets one preopened directory, `/`: the root of its view, so
//! `std::fs::read("/photos/a.jpg")` reads the file at `/photos/a.jpg` in the
//! view. Every call goes to the [`AppHost`], which checks it against the
//! grants of the app's key. The host decides what each path is: on a node,
//! `/cache` has the app's cache files, which stay on that node.
//!
//! - A directory is a prefix of names here (real dirs come to apps later;
//!   see the docs page "Files and dirs"). An empty directory is not kept:
//!   making one only says yes.
//! - An open file keeps its bytes here. A write changes them here, and the
//!   file gets its new version, as one write to the kernel, when the app
//!   syncs it or closes the last handle to it. Others see the old version
//!   until then, as with the `createWritable` of the browser's File System
//!   Access API. When the instance stops before that (a trap, no more fuel,
//!   or no more time), the changes are dropped: no half-written file is
//!   kept. Errors of a write at close are only logged, as closing a file
//!   gives no errors; an app that must know calls `sync` (`File::sync_all`).
//! - The open files of one instance keep at most [`MAX_HELD`] bytes here,
//!   and an instance has at most [`MAX_OPEN`] files open.
//! - There are no links, and times are set by the kernel.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use tokio::sync::Semaphore;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::{
    DynInputStream, DynOutputStream, InputStream, OutputStream, Pollable, StreamError, StreamResult,
};

use crate::bindings::app::wasi::clocks::wall_clock::Datetime;
use crate::bindings::app::wasi::filesystem::{preopens, types};
use crate::{APP_MEMORY, AppCtx, AppHost, FsError, Hash, Host, Meta, Stat, Who};
use types::{
    Advice, DescriptorFlags, DescriptorStat, DescriptorType, DirectoryEntry, ErrorCode, Filesize,
    MetadataHashValue, NewTimestamp, OpenFlags, PathFlags,
};

/// The largest file that an app may open through `wasi:filesystem`: the
/// memory of one app instance.
const MAX_FILE: u64 = APP_MEMORY as u64;

/// The most bytes that the open files of one app instance keep here, all
/// together: the memory of one app instance.
pub(crate) const MAX_HELD: u64 = APP_MEMORY as u64;

/// The most files that one app instance may have open at a time.
pub(crate) const MAX_OPEN: usize = 256;

/// What a `wasi:filesystem` descriptor is.
pub enum Descriptor {
    /// A directory, by its path in the view, such as `/photos`.
    Directory(String),
    /// An open file.
    File {
        file: Arc<OpenFile>,
        read: bool,
        write: bool,
    },
}

/// The names in a directory, for `read-directory`.
pub struct Entries(VecDeque<DirectoryEntry>);

/// The open files of one app instance: the bytes they keep here, how many
/// there are, and whether the instance is going away.
pub(crate) struct Files {
    /// The bytes kept, and the files open.
    count: Mutex<(u64, usize)>,
    limit: u64,
    /// Set when the instance goes away: its files are not written then.
    gone: AtomicBool,
    /// The same limit as other calls of apps to the host.
    workers: Arc<Semaphore>,
}

impl Files {
    pub(crate) fn new(workers: Arc<Semaphore>, limit: u64) -> Self {
        Self {
            count: Mutex::new((0, 0)),
            limit,
            gone: AtomicBool::new(false),
            workers,
        }
    }

    /// The instance goes away: what its files changed is not written.
    pub(crate) fn stop(&self) {
        self.gone.store(true, Ordering::SeqCst);
    }

    fn count(&self) -> MutexGuard<'_, (u64, usize)> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reserve(&self, more: u64) -> Result<(), ErrorCode> {
        let mut count = self.count();
        count.0 = count
            .0
            .checked_add(more)
            .filter(|held| *held <= self.limit)
            .ok_or(ErrorCode::InsufficientMemory)?;
        Ok(())
    }

    fn release(&self, less: u64) {
        let mut count = self.count();
        count.0 = count.0.saturating_sub(less);
    }

    fn opened(&self) -> Result<(), ErrorCode> {
        let mut count = self.count();
        if count.1 >= MAX_OPEN {
            return Err(ErrorCode::InsufficientMemory);
        }
        count.1 += 1;
        Ok(())
    }

    fn closed(&self, held: u64) {
        let mut count = self.count();
        count.0 = count.0.saturating_sub(held);
        count.1 = count.1.saturating_sub(1);
    }

    /// Runs a call to the host, which may wait for the disk or for the
    /// node's lock. On a Tokio runtime with many threads, other work goes on
    /// in the meantime, and the call waits for one of the workers of the
    /// host, as other calls of apps do.
    pub(crate) fn call<T>(&self, call: impl FnOnce() -> T) -> T {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| {
                    let _worker = handle.block_on(self.workers.acquire());
                    call()
                })
            }
            _ => call(),
        }
    }
}

/// A file that an app has open. The last handle that the app closes writes
/// it, if it changed.
pub struct OpenFile {
    path: String,
    who: Arc<Who>,
    host: Host,
    files: Arc<Files>,
    state: Mutex<FileState>,
}

#[derive(Default)]
struct FileState {
    /// The bytes, once they are needed.
    data: Option<Vec<u8>>,
    /// True when the bytes changed after the last write to the kernel.
    dirty: bool,
    /// The bytes counted for this file in [`Files`].
    held: u64,
}

impl FileState {
    /// Counts `bytes` for this file, if the instance may keep them.
    fn hold(&mut self, files: &Files, bytes: u64) -> Result<(), ErrorCode> {
        if bytes > self.held {
            files.reserve(bytes - self.held)?;
        } else {
            files.release(self.held - bytes);
        }
        self.held = bytes;
        Ok(())
    }

    /// Makes room for `len` bytes, counted before they are taken.
    fn grow(&mut self, files: &Files, len: u64) -> Result<&mut Vec<u8>, ErrorCode> {
        let data = self.data.get_or_insert_with(Vec::new);
        let capacity = data.capacity() as u64;
        if len > capacity {
            // Room for more, so that many small writes do not copy the
            // bytes each time; just the bytes needed when there is no more.
            let more = len.max(capacity.saturating_mul(2)).min(MAX_FILE);
            if self.hold(files, more).is_err() {
                self.hold(files, len)?;
            }
            let data = self.data.get_or_insert_with(Vec::new);
            let want = usize::try_from(self.held).unwrap_or(usize::MAX);
            data.reserve_exact(want.saturating_sub(data.len()));
        }
        Ok(self.data.get_or_insert_with(Vec::new))
    }
}

fn code(error: FsError) -> ErrorCode {
    match error {
        FsError::Denied(_) => ErrorCode::Access,
        FsError::NotFound => ErrorCode::NoEntry,
        FsError::Invalid(_) => ErrorCode::Invalid,
        // Not now: the space or its key is not on this node yet.
        FsError::Unavailable(_) => ErrorCode::Busy,
    }
}

impl OpenFile {
    fn host(&self) -> &dyn AppHost {
        self.host.0.as_ref()
    }

    fn state(&self) -> MutexGuard<'_, FileState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the state of the file, with its bytes. They are read from
    /// the kernel the first time.
    fn with<T>(
        &self,
        f: impl FnOnce(&mut FileState, &Files) -> Result<T, ErrorCode>,
    ) -> Result<T, ErrorCode> {
        let mut state = self.state();
        if state.data.is_none() {
            let size = match self
                .files
                .call(|| self.host().stat(&self.who.caller(), &self.path))
            {
                Ok(Stat::File(meta)) => meta.size,
                Ok(Stat::Directory) => return Err(ErrorCode::IsDirectory),
                Err(FsError::NotFound) => 0,
                Err(e) => return Err(code(e)),
            };
            if size > MAX_FILE {
                return Err(ErrorCode::FileTooLarge);
            }
            state.hold(&self.files, size)?;
            let bytes = match self
                .files
                .call(|| self.host().read(&self.who.caller(), &self.path))
            {
                Ok(bytes) => bytes,
                Err(FsError::NotFound) => Vec::new(),
                Err(e) => {
                    state.hold(&self.files, 0)?;
                    return Err(code(e));
                }
            };
            // The file may have changed after `stat`.
            if let Err(e) = state.hold(&self.files, bytes.capacity() as u64) {
                state.hold(&self.files, 0)?;
                return Err(e);
            }
            state.data = Some(bytes);
        }
        f(&mut state, &self.files)
    }

    fn len(&self) -> Result<u64, ErrorCode> {
        self.with(|state, _| Ok(state.data.as_ref().map_or(0, |d| d.len() as u64)))
    }

    /// Writes the file to the kernel, if it changed.
    fn commit(&self) -> Result<(), FsError> {
        let mut state = self.state();
        if !state.dirty {
            return Ok(());
        }
        let data = state.data.as_deref().unwrap_or_default();
        self.files.call(|| {
            self.host()
                .write_bytes(&self.who.caller(), &self.path, data)
        })?;
        state.dirty = false;
        Ok(())
    }

    /// Puts `bytes` at `offset`, with zeros before them when the file is
    /// shorter.
    fn put(&self, offset: u64, bytes: &[u8]) -> Result<(), ErrorCode> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= MAX_FILE)
            .ok_or(ErrorCode::FileTooLarge)?;
        self.with(|state, files| {
            let data = state.grow(files, end)?;
            let (offset, end) = (offset as usize, end as usize);
            if data.len() < end {
                data.resize(end, 0);
            }
            data[offset..end].copy_from_slice(bytes);
            state.dirty = true;
            Ok(())
        })
    }

    /// Makes the file `size` bytes long.
    fn resize(&self, size: u64) -> Result<(), ErrorCode> {
        if size > MAX_FILE {
            return Err(ErrorCode::FileTooLarge);
        }
        self.with(|state, files| {
            let data = state.grow(files, size)?;
            data.resize(usize::try_from(size).unwrap_or(usize::MAX), 0);
            // A file made much shorter gives its room back.
            let shrink = data.capacity() as u64 > size.saturating_mul(2);
            if shrink {
                data.shrink_to_fit();
            }
            let capacity = data.capacity() as u64;
            if shrink {
                state.hold(files, capacity)?;
            }
            state.dirty = true;
            Ok(())
        })
    }

    /// Up to `length` bytes at `offset`, and whether they reach the end.
    fn get(&self, offset: u64, length: u64) -> Result<(Vec<u8>, bool), ErrorCode> {
        self.with(|state, _| {
            let data = state.data.as_deref().unwrap_or_default();
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let end = start
                .saturating_add(usize::try_from(length).unwrap_or(usize::MAX))
                .min(data.len());
            Ok((data[start..end].to_vec(), end == data.len()))
        })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        // Closed by the app: written. Dropped because the instance stopped:
        // the changes go, as the app did not finish them.
        if !self.files.gone.load(Ordering::SeqCst)
            && let Err(e) = self.commit()
        {
            let message = format!("{} was not written: {e}", self.path);
            self.files
                .call(|| self.host().log(&self.who.caller(), &message));
        }
        let held = self.state().held;
        self.files.closed(held);
    }
}

/// A stream that reads an open file, a part at a time.
struct Reader {
    file: Arc<OpenFile>,
    at: u64,
}

impl InputStream for Reader {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        let (bytes, end) = self.file.get(self.at, size as u64).map_err(failed)?;
        if bytes.is_empty() && end && size > 0 {
            return Err(StreamError::Closed);
        }
        self.at += bytes.len() as u64;
        Ok(Bytes::from(bytes))
    }
}

/// A stream that writes into an open file.
struct Writer {
    file: Arc<OpenFile>,
    /// Where the next bytes go; `None` for the end of the file.
    at: Option<u64>,
}

impl OutputStream for Writer {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let at = match self.at {
            Some(at) => at,
            None => self.file.len().map_err(failed)?,
        };
        self.file.put(at, &bytes).map_err(failed)?;
        if let Some(next) = &mut self.at {
            *next = at + bytes.len() as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

/// Files are here, so their streams are always ready.
macro_rules! always_ready {
    ($($t:ty),*) => {$(
        impl Pollable for $t {
            fn ready<'a, 'b>(
                &'a mut self,
            ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'b>>
            where
                'a: 'b,
                Self: 'b,
            {
                Box::pin(std::future::ready(()))
            }
        }
    )*};
}

always_ready!(Reader, Writer);

fn failed(code: ErrorCode) -> StreamError {
    StreamError::LastOperationFailed(wasmtime::Error::msg(format!("{code:?}")))
}

/// The path of `path`, relative to the directory `base`, in the view. A
/// path may not start with `/` or go above `base`, as WASI says.
fn join(base: &str, path: &str) -> Result<String, ErrorCode> {
    if path.starts_with('/') {
        return Err(ErrorCode::NotPermitted);
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or(ErrorCode::NotPermitted)?;
            }
            name => parts.push(name),
        }
    }
    let base = base.trim_end_matches('/');
    Ok(if parts.is_empty() {
        if base.is_empty() {
            "/".into()
        } else {
            base.into()
        }
    } else {
        format!("{base}/{}", parts.join("/"))
    })
}

fn time(ms: u64) -> Datetime {
    Datetime {
        seconds: ms / 1000,
        nanoseconds: u32::try_from(ms % 1000).unwrap_or(0) * 1_000_000,
    }
}

fn stat_of(stat: &Stat) -> DescriptorStat {
    match stat {
        Stat::Directory => DescriptorStat {
            type_: DescriptorType::Directory,
            link_count: 1,
            size: 0,
            data_access_timestamp: None,
            data_modification_timestamp: None,
            status_change_timestamp: None,
        },
        Stat::File(meta) => DescriptorStat {
            type_: DescriptorType::RegularFile,
            link_count: 1,
            size: meta.size,
            data_access_timestamp: None,
            data_modification_timestamp: (meta.time > 0).then(|| time(meta.time)),
            status_change_timestamp: (meta.time > 0).then(|| time(meta.time)),
        },
    }
}

fn hash_of(path: &str) -> MetadataHashValue {
    let hash = Hash::of(path.as_bytes()).0;
    let (lower, upper) = hash.split_at(8);
    MetadataHashValue {
        lower: u64::from_le_bytes(lower.try_into().unwrap_or_default()),
        upper: u64::from_le_bytes(upper[..8].try_into().unwrap_or_default()),
    }
}

impl AppCtx {
    fn stat_path(&self, path: &str) -> Result<Stat, ErrorCode> {
        self.files
            .call(|| self.host.0.stat(&self.who.caller(), path))
            .map_err(code)
    }

    fn descriptor(&self, d: &Resource<Descriptor>) -> Result<&Descriptor, ErrorCode> {
        self.table.get(d).map_err(|_e| ErrorCode::BadDescriptor)
    }

    fn dir(&self, d: &Resource<Descriptor>) -> Result<String, ErrorCode> {
        match self.descriptor(d)? {
            Descriptor::Directory(path) => Ok(path.clone()),
            Descriptor::File { .. } => Err(ErrorCode::NotDirectory),
        }
    }

    fn file(&self, d: &Resource<Descriptor>, writing: bool) -> Result<Arc<OpenFile>, ErrorCode> {
        match self.descriptor(d)? {
            Descriptor::File { file, read, write } => {
                if (writing && !write) || (!writing && !read) {
                    Err(ErrorCode::BadDescriptor)
                } else {
                    Ok(Arc::clone(file))
                }
            }
            Descriptor::Directory(_) => Err(ErrorCode::IsDirectory),
        }
    }

    fn path_of(&self, d: &Resource<Descriptor>) -> Result<String, ErrorCode> {
        Ok(match self.descriptor(d)? {
            Descriptor::Directory(path) => path.clone(),
            Descriptor::File { file, .. } => file.path.clone(),
        })
    }
}

impl types::Host for AppCtx {
    fn filesystem_error_code(
        &mut self,
        _err: Resource<wasmtime_wasi::p2::bindings::io::error::Error>,
    ) -> Option<ErrorCode> {
        None
    }
}

impl types::HostDescriptor for AppCtx {
    fn read_via_stream(
        &mut self,
        self_: Resource<Descriptor>,
        offset: Filesize,
    ) -> Result<Resource<DynInputStream>, ErrorCode> {
        let file = self.file(&self_, false)?;
        let stream: DynInputStream = Box::new(Reader { file, at: offset });
        self.table.push(stream).map_err(|_e| ErrorCode::Io)
    }

    fn write_via_stream(
        &mut self,
        self_: Resource<Descriptor>,
        offset: Filesize,
    ) -> Result<Resource<DynOutputStream>, ErrorCode> {
        let file = self.file(&self_, true)?;
        let stream: DynOutputStream = Box::new(Writer {
            file,
            at: Some(offset),
        });
        self.table.push(stream).map_err(|_e| ErrorCode::Io)
    }

    fn append_via_stream(
        &mut self,
        self_: Resource<Descriptor>,
    ) -> Result<Resource<DynOutputStream>, ErrorCode> {
        let file = self.file(&self_, true)?;
        let stream: DynOutputStream = Box::new(Writer { file, at: None });
        self.table.push(stream).map_err(|_e| ErrorCode::Io)
    }

    fn advise(
        &mut self,
        self_: Resource<Descriptor>,
        _offset: Filesize,
        _length: Filesize,
        _advice: Advice,
    ) -> Result<(), ErrorCode> {
        self.descriptor(&self_).map(drop)
    }

    fn sync_data(&mut self, self_: Resource<Descriptor>) -> Result<(), ErrorCode> {
        self.sync(self_)
    }

    fn get_flags(&mut self, self_: Resource<Descriptor>) -> Result<DescriptorFlags, ErrorCode> {
        Ok(match self.descriptor(&self_)? {
            Descriptor::Directory(_) => DescriptorFlags::READ,
            Descriptor::File { read, write, .. } => {
                let mut flags = DescriptorFlags::empty();
                if *read {
                    flags |= DescriptorFlags::READ;
                }
                if *write {
                    flags |= DescriptorFlags::WRITE;
                }
                flags
            }
        })
    }

    fn get_type(&mut self, self_: Resource<Descriptor>) -> Result<DescriptorType, ErrorCode> {
        Ok(match self.descriptor(&self_)? {
            Descriptor::Directory(_) => DescriptorType::Directory,
            Descriptor::File { .. } => DescriptorType::RegularFile,
        })
    }

    fn set_size(&mut self, self_: Resource<Descriptor>, size: Filesize) -> Result<(), ErrorCode> {
        self.file(&self_, true)?.resize(size)
    }

    fn set_times(
        &mut self,
        _d: Resource<Descriptor>,
        _atime: NewTimestamp,
        _mtime: NewTimestamp,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::Unsupported)
    }

    fn read(
        &mut self,
        self_: Resource<Descriptor>,
        length: Filesize,
        offset: Filesize,
    ) -> Result<(Vec<u8>, bool), ErrorCode> {
        self.file(&self_, false)?.get(offset, length)
    }

    fn write(
        &mut self,
        self_: Resource<Descriptor>,
        buffer: Vec<u8>,
        offset: Filesize,
    ) -> Result<Filesize, ErrorCode> {
        self.file(&self_, true)?.put(offset, &buffer)?;
        Ok(buffer.len() as u64)
    }

    fn read_directory(
        &mut self,
        self_: Resource<Descriptor>,
    ) -> Result<Resource<Entries>, ErrorCode> {
        let dir = self.dir(&self_)?;
        let names = self
            .files
            .call(|| self.host.0.list(&self.who.caller(), &dir))
            .map_err(code)?;
        let mut entries = VecDeque::new();
        for name in names {
            let path = join(&dir, &name)?;
            let type_ = match self.stat_path(&path) {
                Ok(Stat::Directory) => DescriptorType::Directory,
                Ok(Stat::File(_)) => DescriptorType::RegularFile,
                Err(_) => DescriptorType::Unknown,
            };
            entries.push_back(DirectoryEntry { type_, name });
        }
        self.table
            .push(Entries(entries))
            .map_err(|_e| ErrorCode::Io)
    }

    fn sync(&mut self, self_: Resource<Descriptor>) -> Result<(), ErrorCode> {
        match self.descriptor(&self_)? {
            Descriptor::Directory(_) => Ok(()),
            Descriptor::File { file, .. } => file.commit().map_err(code),
        }
    }

    fn create_directory_at(
        &mut self,
        self_: Resource<Descriptor>,
        path: String,
    ) -> Result<(), ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        match self.stat_path(&path) {
            Ok(_) => Err(ErrorCode::Exist),
            // A directory is only a prefix of names: there is nothing to
            // keep until a file is made in it.
            Err(ErrorCode::NoEntry) => self
                .files
                .call(|| {
                    self.host
                        .0
                        .check_write(&self.who.caller(), &format!("{path}/."))
                })
                .map_err(code),
            Err(e) => Err(e),
        }
    }

    fn stat(&mut self, self_: Resource<Descriptor>) -> Result<DescriptorStat, ErrorCode> {
        match self.descriptor(&self_)? {
            Descriptor::Directory(_) => Ok(stat_of(&Stat::Directory)),
            Descriptor::File { file, .. } => {
                let file = Arc::clone(file);
                // A file that changed here has its size here.
                let changed = {
                    let state = file.state();
                    state
                        .dirty
                        .then(|| state.data.as_ref().map_or(0, |d| d.len() as u64))
                };
                let meta = match self.stat_path(&file.path) {
                    Ok(Stat::File(meta)) => meta,
                    Ok(Stat::Directory) => return Err(ErrorCode::IsDirectory),
                    Err(ErrorCode::NoEntry) if changed.is_some() => Meta::default(),
                    Err(e) => return Err(e),
                };
                let size = changed.unwrap_or(meta.size);
                Ok(stat_of(&Stat::File(Meta { size, ..meta })))
            }
        }
    }

    fn stat_at(
        &mut self,
        self_: Resource<Descriptor>,
        _path_flags: PathFlags,
        path: String,
    ) -> Result<DescriptorStat, ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        Ok(stat_of(&self.stat_path(&path)?))
    }

    fn set_times_at(
        &mut self,
        _d: Resource<Descriptor>,
        _path_flags: PathFlags,
        _path: String,
        _atime: NewTimestamp,
        _mtime: NewTimestamp,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::Unsupported)
    }

    fn link_at(
        &mut self,
        _d: Resource<Descriptor>,
        _old_path_flags: PathFlags,
        _old_path: String,
        _new_descriptor: Resource<Descriptor>,
        _new_path: String,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::Unsupported)
    }

    fn open_at(
        &mut self,
        self_: Resource<Descriptor>,
        _path_flags: PathFlags,
        path: String,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
    ) -> Result<Resource<Descriptor>, ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        let stat = match self.stat_path(&path) {
            Ok(stat) => Some(stat),
            Err(ErrorCode::NoEntry) => None,
            Err(e) => return Err(e),
        };
        let write = flags.contains(DescriptorFlags::WRITE)
            || flags.contains(DescriptorFlags::MUTATE_DIRECTORY)
                && !open_flags.contains(OpenFlags::DIRECTORY);
        let truncate = open_flags.contains(OpenFlags::TRUNCATE);
        let descriptor = match stat {
            Some(Stat::Directory) => {
                if write || truncate {
                    return Err(ErrorCode::IsDirectory);
                }
                Descriptor::Directory(path)
            }
            None if open_flags.contains(OpenFlags::DIRECTORY) => {
                return Err(ErrorCode::NoEntry);
            }
            Some(Stat::File(_)) if open_flags.contains(OpenFlags::DIRECTORY) => {
                return Err(ErrorCode::NotDirectory);
            }
            Some(Stat::File(_))
                if open_flags.contains(OpenFlags::CREATE)
                    && open_flags.contains(OpenFlags::EXCLUSIVE) =>
            {
                return Err(ErrorCode::Exist);
            }
            None if !open_flags.contains(OpenFlags::CREATE) => return Err(ErrorCode::NoEntry),
            stat => {
                let made = stat.is_none();
                if write || made || truncate {
                    self.files
                        .call(|| self.host.0.check_write(&self.who.caller(), &path))
                        .map_err(code)?;
                }
                // A new or emptied file is written when it is closed, even
                // with no bytes in it.
                let state = if made || truncate {
                    FileState {
                        data: Some(Vec::new()),
                        dirty: true,
                        held: 0,
                    }
                } else {
                    FileState::default()
                };
                self.files.opened()?;
                Descriptor::File {
                    file: Arc::new(OpenFile {
                        path,
                        who: Arc::clone(&self.who),
                        host: self.host.clone(),
                        files: Arc::clone(&self.files),
                        state: Mutex::new(state),
                    }),
                    read: flags.contains(DescriptorFlags::READ) || !write,
                    write: write || made || truncate,
                }
            }
        };
        self.table.push(descriptor).map_err(|_e| ErrorCode::Io)
    }

    fn readlink_at(
        &mut self,
        self_: Resource<Descriptor>,
        path: String,
    ) -> Result<String, ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        self.stat_path(&path)?;
        // There are no links.
        Err(ErrorCode::Invalid)
    }

    fn remove_directory_at(
        &mut self,
        self_: Resource<Descriptor>,
        path: String,
    ) -> Result<(), ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        match self.stat_path(&path)? {
            Stat::File(_) => Err(ErrorCode::NotDirectory),
            Stat::Directory => {
                let names = self
                    .files
                    .call(|| self.host.0.list(&self.who.caller(), &path))
                    .map_err(code)?;
                if names.is_empty() {
                    Ok(())
                } else {
                    Err(ErrorCode::NotEmpty)
                }
            }
        }
    }

    fn rename_at(
        &mut self,
        self_: Resource<Descriptor>,
        old_path: String,
        new_descriptor: Resource<Descriptor>,
        new_path: String,
    ) -> Result<(), ErrorCode> {
        let from = join(&self.dir(&self_)?, &old_path)?;
        let to = join(&self.dir(&new_descriptor)?, &new_path)?;
        match self.stat_path(&from)? {
            Stat::Directory => Err(ErrorCode::Unsupported),
            Stat::File(_) => self
                .files
                .call(|| self.host.0.rename(&self.who.caller(), &from, &to))
                .map_err(code),
        }
    }

    fn symlink_at(
        &mut self,
        _d: Resource<Descriptor>,
        _old_path: String,
        _new_path: String,
    ) -> Result<(), ErrorCode> {
        Err(ErrorCode::Unsupported)
    }

    fn unlink_file_at(
        &mut self,
        self_: Resource<Descriptor>,
        path: String,
    ) -> Result<(), ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        match self.stat_path(&path)? {
            Stat::Directory => Err(ErrorCode::IsDirectory),
            Stat::File(_) => self
                .files
                .call(|| self.host.0.delete(&self.who.caller(), &path))
                .map_err(code),
        }
    }

    fn is_same_object(&mut self, self_: Resource<Descriptor>, other: Resource<Descriptor>) -> bool {
        match (self.path_of(&self_), self.path_of(&other)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    fn metadata_hash(
        &mut self,
        self_: Resource<Descriptor>,
    ) -> Result<MetadataHashValue, ErrorCode> {
        Ok(hash_of(&self.path_of(&self_)?))
    }

    fn metadata_hash_at(
        &mut self,
        self_: Resource<Descriptor>,
        _path_flags: PathFlags,
        path: String,
    ) -> Result<MetadataHashValue, ErrorCode> {
        let path = join(&self.dir(&self_)?, &path)?;
        self.stat_path(&path)?;
        Ok(hash_of(&path))
    }

    fn drop(&mut self, rep: Resource<Descriptor>) -> wasmtime::Result<()> {
        // The file is written when its last handle goes away.
        self.table.delete(rep)?;
        Ok(())
    }
}

impl types::HostDirectoryEntryStream for AppCtx {
    fn read_directory_entry(
        &mut self,
        self_: Resource<Entries>,
    ) -> Result<Option<DirectoryEntry>, ErrorCode> {
        let entries = self
            .table
            .get_mut(&self_)
            .map_err(|_e| ErrorCode::BadDescriptor)?;
        Ok(entries.0.pop_front())
    }

    fn drop(&mut self, rep: Resource<Entries>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl preopens::Host for AppCtx {
    fn get_directories(&mut self) -> Vec<(Resource<Descriptor>, String)> {
        match self.table.push(Descriptor::Directory("/".into())) {
            Ok(root) => vec![(root, "/".into())],
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use wasmtime::component::Resource;

    use super::{Files, MAX_OPEN, join};
    use crate::bindings::app::wasi::filesystem::preopens::Host as _;
    use crate::bindings::app::wasi::filesystem::types::{
        DescriptorFlags, DescriptorType, ErrorCode, HostDescriptor, HostDirectoryEntryStream as _,
        OpenFlags, PathFlags,
    };
    use crate::{AppCtx, AppHost, Caller, FsError, Host, Who};

    #[test]
    fn paths_stay_inside_their_directory() {
        assert_eq!(join("/", "photos/a.jpg").unwrap(), "/photos/a.jpg");
        assert_eq!(join("/", ".").unwrap(), "/");
        assert_eq!(join("/photos", "./2026/../a.jpg").unwrap(), "/photos/a.jpg");
        assert_eq!(join("/photos", "").unwrap(), "/photos");
        assert_eq!(join("/", "..").unwrap_err(), ErrorCode::NotPermitted);
        assert_eq!(
            join("/photos", "../x").unwrap_err(),
            ErrorCode::NotPermitted
        );
        assert_eq!(
            join("/", "/etc/passwd").unwrap_err(),
            ErrorCode::NotPermitted
        );
    }

    /// Files in memory. Names under `/ro/` may be read and not written.
    #[derive(Default)]
    struct Memory {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        writes: Mutex<usize>,
    }

    impl AppHost for Memory {
        fn read(&self, _: &Caller, path: &str) -> Result<Vec<u8>, FsError> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or(FsError::NotFound)
        }
        fn write(&self, caller: &Caller, path: &str, data: Vec<u8>) -> Result<(), FsError> {
            self.check_write(caller, path)?;
            *self.writes.lock().unwrap() += 1;
            self.files.lock().unwrap().insert(path.into(), data);
            Ok(())
        }
        fn delete(&self, _: &Caller, path: &str) -> Result<(), FsError> {
            self.files
                .lock()
                .unwrap()
                .remove(path)
                .map(drop)
                .ok_or(FsError::NotFound)
        }
        fn list(&self, _: &Caller, path: &str) -> Result<Vec<String>, FsError> {
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let mut names: Vec<String> = self
                .files
                .lock()
                .unwrap()
                .keys()
                .filter_map(|k| Some(k.strip_prefix(&prefix)?.split('/').next()?.to_string()))
                .collect();
            names.dedup();
            Ok(names)
        }
        fn check_write(&self, _: &Caller, path: &str) -> Result<(), FsError> {
            if path.starts_with("/ro/") {
                Err(FsError::Denied("read only".into()))
            } else {
                Ok(())
            }
        }
        fn log(&self, _: &Caller, _: &str) {}
    }

    fn ctx(memory: &Arc<Memory>) -> (AppCtx, u32) {
        let host = Host(Arc::<Memory>::clone(memory));
        let mut ctx = AppCtx::new(
            Who {
                app: "test".into(),
                user: None,
            },
            host,
            Arc::new(tokio::sync::Semaphore::new(1)),
        );
        let (root, name) = ctx.get_directories().pop().unwrap();
        assert_eq!(name, "/");
        (ctx, root.rep())
    }

    fn at<T: 'static>(rep: u32) -> Resource<T> {
        Resource::new_borrow(rep)
    }

    fn open(
        ctx: &mut AppCtx,
        root: u32,
        path: &str,
        flags: OpenFlags,
        write: bool,
    ) -> Result<u32, ErrorCode> {
        let mode = if write {
            DescriptorFlags::READ | DescriptorFlags::WRITE
        } else {
            DescriptorFlags::READ
        };
        ctx.open_at(at(root), PathFlags::empty(), path.into(), flags, mode)
            .map(|d| d.rep())
    }

    #[test]
    fn a_file_gets_its_new_version_when_it_is_closed() {
        let memory = Arc::new(Memory::default());
        let (mut ctx, root) = ctx(&memory);

        let file = open(&mut ctx, root, "notes/a.txt", OpenFlags::CREATE, true).unwrap();
        ctx.write(at(file), b"hello".to_vec(), 0).unwrap();
        ctx.write(at(file), b" world".to_vec(), 5).unwrap();
        // Not yet in the kernel: others see the old version.
        assert!(memory.files.lock().unwrap().is_empty());
        let stat = ctx.stat(at(file)).unwrap();
        assert_eq!((stat.type_, stat.size), (DescriptorType::RegularFile, 11));
        ctx.sync(at(file)).unwrap();
        assert_eq!(memory.files.lock().unwrap()["/notes/a.txt"], b"hello world");
        ctx.write(at(file), b"H".to_vec(), 0).unwrap();
        HostDescriptor::drop(&mut ctx, Resource::new_own(file)).unwrap();
        assert_eq!(memory.files.lock().unwrap()["/notes/a.txt"], b"Hello world");
        assert_eq!(*memory.writes.lock().unwrap(), 2);

        // Read it back, at an offset.
        let file = open(&mut ctx, root, "notes/./a.txt", OpenFlags::empty(), false).unwrap();
        assert_eq!(ctx.read(at(file), 5, 6).unwrap(), (b"world".to_vec(), true));
        ctx.write(at(file), b"x".to_vec(), 0).unwrap_err();
        HostDescriptor::drop(&mut ctx, Resource::new_own(file)).unwrap();
        assert_eq!(*memory.writes.lock().unwrap(), 2, "reading writes nothing");

        // Directories are prefixes of names.
        let notes = ctx
            .open_at(
                at(root),
                PathFlags::empty(),
                "notes".into(),
                OpenFlags::DIRECTORY,
                DescriptorFlags::READ,
            )
            .unwrap()
            .rep();
        let entries = ctx.read_directory(at(notes)).unwrap().rep();
        let entry = ctx.read_directory_entry(at(entries)).unwrap().unwrap();
        assert_eq!(
            (entry.name.as_str(), entry.type_),
            ("a.txt", DescriptorType::RegularFile)
        );
        assert!(ctx.read_directory_entry(at(entries)).unwrap().is_none());
        assert_eq!(
            ctx.stat_at(at(root), PathFlags::empty(), "notes".into())
                .unwrap()
                .type_,
            DescriptorType::Directory
        );
        assert_eq!(
            ctx.create_directory_at(at(root), "notes".into())
                .unwrap_err(),
            ErrorCode::Exist
        );
        ctx.create_directory_at(at(root), "empty".into()).unwrap();
        assert_eq!(
            ctx.remove_directory_at(at(root), "notes".into())
                .unwrap_err(),
            ErrorCode::NotEmpty
        );

        // Rename, then delete.
        ctx.rename_at(at(notes), "a.txt".into(), at(root), "b.txt".into())
            .unwrap();
        assert_eq!(
            memory.files.lock().unwrap().keys().collect::<Vec<_>>(),
            ["/b.txt"]
        );
        ctx.unlink_file_at(at(root), "b.txt".into()).unwrap();
        assert!(memory.files.lock().unwrap().is_empty());
        assert_eq!(
            open(&mut ctx, root, "b.txt", OpenFlags::empty(), false).unwrap_err(),
            ErrorCode::NoEntry
        );
        // A path may not leave the directory.
        assert_eq!(
            open(&mut ctx, notes, "../b.txt", OpenFlags::CREATE, true).unwrap_err(),
            ErrorCode::NotPermitted
        );
    }

    #[test]
    fn the_kernel_says_no_when_the_file_is_opened() {
        let memory = Arc::new(Memory::default());
        memory
            .files
            .lock()
            .unwrap()
            .insert("/ro/a.txt".into(), b"old".to_vec());
        let (mut ctx, root) = ctx(&memory);
        assert_eq!(
            open(&mut ctx, root, "ro/a.txt", OpenFlags::TRUNCATE, true).unwrap_err(),
            ErrorCode::Access
        );
        assert_eq!(
            open(&mut ctx, root, "ro/new.txt", OpenFlags::CREATE, true).unwrap_err(),
            ErrorCode::Access
        );
        assert_eq!(
            open(
                &mut ctx,
                root,
                "ro/a.txt",
                OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                true
            )
            .unwrap_err(),
            ErrorCode::Exist
        );
        let file = open(&mut ctx, root, "ro/a.txt", OpenFlags::empty(), false).unwrap();
        assert_eq!(ctx.read(at(file), 10, 0).unwrap(), (b"old".to_vec(), true));
        assert_eq!(memory.files.lock().unwrap()["/ro/a.txt"], b"old");
    }

    #[test]
    fn a_file_that_the_app_did_not_close_is_not_written() {
        let memory = Arc::new(Memory::default());
        memory
            .files
            .lock()
            .unwrap()
            .insert("/a.txt".into(), b"old".to_vec());
        let (mut ctx, root) = ctx(&memory);
        let emptied = open(&mut ctx, root, "a.txt", OpenFlags::TRUNCATE, true).unwrap();
        let made = open(&mut ctx, root, "b.txt", OpenFlags::CREATE, true).unwrap();
        ctx.write(at(emptied), b"half".to_vec(), 0).unwrap();
        ctx.write(at(made), b"half".to_vec(), 0).unwrap();
        // The instance stops (a trap, no more fuel or time) with the files
        // open: nothing half-written is kept.
        drop(ctx);
        assert_eq!(*memory.writes.lock().unwrap(), 0);
        assert_eq!(
            memory.files.lock().unwrap().clone(),
            BTreeMap::from([("/a.txt".to_string(), b"old".to_vec())])
        );
    }

    #[test]
    fn open_files_keep_a_limited_number_of_bytes() {
        let memory = Arc::new(Memory::default());
        memory
            .files
            .lock()
            .unwrap()
            .insert("/big".into(), vec![7; 600]);
        let (mut ctx, root) = ctx(&memory);
        ctx.files = Arc::new(Files::new(Arc::new(tokio::sync::Semaphore::new(1)), 1000));

        // Each handle keeps its own bytes, and they are counted together.
        let first = open(&mut ctx, root, "big", OpenFlags::empty(), false).unwrap();
        assert_eq!(ctx.read(at(first), 1, 0).unwrap().0, [7]);
        let second = open(&mut ctx, root, "big", OpenFlags::empty(), false).unwrap();
        assert_eq!(
            ctx.read(at(second), 1, 0).unwrap_err(),
            ErrorCode::InsufficientMemory
        );
        let new = open(&mut ctx, root, "new", OpenFlags::CREATE, true).unwrap();
        assert_eq!(
            ctx.set_size(at(new), 500).unwrap_err(),
            ErrorCode::InsufficientMemory
        );
        ctx.set_size(at(new), 300).unwrap();
        // Closing a file gives its bytes back.
        HostDescriptor::drop(&mut ctx, Resource::new_own(first)).unwrap();
        assert_eq!(ctx.read(at(second), 1, 0).unwrap().0, [7]);
        assert_eq!(
            ctx.set_size(at(new), u64::MAX).unwrap_err(),
            ErrorCode::FileTooLarge
        );

        // And there is a limit on the files open at a time.
        let mut open_files = vec![second, new];
        while open_files.len() < MAX_OPEN {
            open_files.push(open(&mut ctx, root, "big", OpenFlags::empty(), false).unwrap());
        }
        assert_eq!(
            open(&mut ctx, root, "big", OpenFlags::empty(), false).unwrap_err(),
            ErrorCode::InsufficientMemory
        );
        HostDescriptor::drop(&mut ctx, Resource::new_own(open_files[2])).unwrap();
        open(&mut ctx, root, "big", OpenFlags::empty(), false).unwrap();
    }

    #[test]
    fn a_file_is_read_as_a_stream_a_part_at_a_time() {
        use wasmtime_wasi::p2::StreamError;

        let memory = Arc::new(Memory::default());
        memory
            .files
            .lock()
            .unwrap()
            .insert("/a.txt".into(), b"hello world".to_vec());
        let (mut ctx, root) = ctx(&memory);
        let file = open(&mut ctx, root, "a.txt", OpenFlags::empty(), false).unwrap();
        let stream = ctx.read_via_stream(at(file), 6).unwrap();
        let stream = ctx.table.get_mut(&stream).unwrap();
        assert_eq!(&*stream.read(3).unwrap(), b"wor");
        assert_eq!(&*stream.read(100).unwrap(), b"ld");
        assert!(matches!(stream.read(100), Err(StreamError::Closed)));
    }
}
