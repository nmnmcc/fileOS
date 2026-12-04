// SPDX-License-Identifier: AGPL-3.0-only

//! The queue of a device: its changes that wait for the authority, and the
//! changes that the authority refused.
//!
//! ```text
//! queue/<number>.change   a change that waits, by its number (20 digits)
//! queue/refused.cbor      the refused list
//! queue/.lock             held while a [`Queue`] is open
//! ```
//!
//! The store does not know what a change is: it keeps opaque bytes with
//! the number of the change. Changes wait in the order of their numbers,
//! and they stay over a restart. When the authority answers, the device
//! takes them out ([`Queue::remove_through`]). A refused change goes to the
//! refused list with its reason, so no write is lost without a word.
//!
//! **Owner, time kept, limit.** The device owns its queue. A change waits
//! until the authority answers it. The queue holds at most
//! [`QueueLimits::changes`] changes and [`QueueLimits::bytes`] bytes; when
//! it is full, a new change is refused at once (the person sees that the
//! device must reach the authority first), and nothing is lost. The refused
//! list holds at most [`QueueLimits::refused`] items and
//! [`QueueLimits::refused_bytes`] bytes, until a person reads them; when it
//! is full, the oldest goes.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fileos_core::{Bytes, Error, decode, encode};

use crate::{io_error, sync_parent, write_atomic};

/// The limits of a queue.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QueueLimits {
    /// The most changes that wait. 10 000 by default.
    pub changes: usize,
    /// The most bytes of changes that wait. 256 MiB by default.
    pub bytes: u64,
    /// The most items in the refused list. 1000 by default.
    pub refused: usize,
    /// The most bytes in the refused list. 16 MiB by default.
    pub refused_bytes: u64,
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            changes: 10_000,
            bytes: 256 << 20,
            refused: 1000,
            refused_bytes: 16 << 20,
        }
    }
}

/// The queue of a device. It may be used from many threads.
#[derive(Debug)]
pub struct Queue {
    dir: PathBuf,
    limits: QueueLimits,
    inner: Mutex<Inner>,
    /// Held while the queue is open, so no other queue writes here.
    _lock: fs::File,
}

#[derive(Debug, Default)]
struct Inner {
    /// The size of each change that waits, by its number.
    waiting: BTreeMap<u64, u64>,
    bytes: u64,
    refused: VecDeque<(u64, Bytes)>,
}

fn change_name(number: u64) -> String {
    format!("{number:020}.change")
}

impl Queue {
    /// Opens the queue in `dir`, and makes it if it is not there.
    ///
    /// # Errors
    ///
    /// When the files cannot be read, or another queue holds the lock.
    pub fn open(dir: &Path, limits: QueueLimits) -> Result<Self, Error> {
        fs::create_dir_all(dir).map_err(|e| io_error(dir, e))?;
        let lock_path = dir.join(".lock");
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| io_error(&lock_path, e))?;
        lock.try_lock()
            .map_err(|e| Error::unavailable(format!("{} is in use: {e}", dir.display())))?;
        let mut inner = Inner::default();
        for entry in fs::read_dir(dir).map_err(|e| io_error(dir, e))? {
            let entry = entry.map_err(|e| io_error(dir, e))?;
            let name = entry.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".change"))
                .filter(|n| n.len() == 20)
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            let size = entry.metadata().map_err(|e| io_error(dir, e))?.len();
            inner.waiting.insert(number, size);
            inner.bytes += size;
        }
        let refused = dir.join("refused.cbor");
        match fs::read(&refused) {
            Ok(bytes) => {
                let list: Vec<(u64, Bytes)> =
                    decode(&bytes).map_err(|e| e.context(refused.display()))?;
                inner.refused = list.into();
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(&refused, e)),
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            limits,
            inner: Mutex::new(inner),
            _lock: lock,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts change `number` at the end of the queue. It is on disk when this
    /// gives back.
    ///
    /// # Errors
    ///
    /// When `number` is not after the newest change that waits, the queue
    /// is full ([`Error::is_unavailable`]), or the file cannot be written.
    pub fn push(&self, number: u64, change: &[u8]) -> Result<(), Error> {
        let mut inner = self.lock();
        if let Some((&last, _)) = inner.waiting.last_key_value()
            && number <= last
        {
            return Err(Error::invalid(format!(
                "change {number} is not after change {last}"
            )));
        }
        let size = change.len() as u64;
        if inner.waiting.len() >= self.limits.changes
            || inner.bytes.saturating_add(size) > self.limits.bytes
        {
            return Err(Error::unavailable(format!(
                "the queue of changes is full ({} changes, {} bytes): the authority must be reached first",
                inner.waiting.len(),
                inner.bytes
            )));
        }
        write_atomic(&self.dir.join(change_name(number)), change)?;
        inner.waiting.insert(number, size);
        inner.bytes += size;
        Ok(())
    }

    /// The changes that wait, in order.
    ///
    /// # Errors
    ///
    /// When a file cannot be read.
    pub fn changes(&self) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let inner = self.lock();
        inner
            .waiting
            .keys()
            .map(|&number| {
                let path = self.dir.join(change_name(number));
                fs::read(&path)
                    .map(|bytes| (number, bytes))
                    .map_err(|e| io_error(&path, e))
            })
            .collect()
    }

    /// The number of changes that wait, and their bytes.
    pub fn size(&self) -> (usize, u64) {
        let inner = self.lock();
        (inner.waiting.len(), inner.bytes)
    }

    /// Says if no change waits.
    pub fn is_empty(&self) -> bool {
        self.lock().waiting.is_empty()
    }

    /// Takes out the changes up to and with `number`: the authority
    /// answered them.
    ///
    /// # Errors
    ///
    /// When a file cannot be deleted.
    pub fn remove_through(&self, number: u64) -> Result<(), Error> {
        let mut inner = self.lock();
        let done: Vec<u64> = inner.waiting.range(..=number).map(|(n, _)| *n).collect();
        if done.is_empty() {
            return Ok(());
        }
        for n in done {
            let path = self.dir.join(change_name(n));
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_error(&path, e)),
            }
            let size = inner.waiting.remove(&n).unwrap_or(0);
            inner.bytes -= size;
        }
        sync_parent(&self.dir.join(".lock")).map_err(|e| io_error(&self.dir, e))
    }

    /// Puts a refused change (with its reason, as the caller writes it) in
    /// the refused list. When the list is full, the oldest go.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn push_refused(&self, number: u64, item: &[u8]) -> Result<(), Error> {
        let mut inner = self.lock();
        let mut list = inner.refused.clone();
        list.push_back((number, Bytes(item.to_vec())));
        let mut bytes: u64 = list.iter().map(|(_, b)| b.0.len() as u64).sum();
        while list.len() > self.limits.refused || bytes > self.limits.refused_bytes {
            let Some((_, gone)) = list.pop_front() else {
                break;
            };
            bytes -= gone.0.len() as u64;
        }
        self.save_refused(&list)?;
        inner.refused = list;
        Ok(())
    }

    /// The refused list, oldest first.
    pub fn refused(&self) -> Vec<(u64, Vec<u8>)> {
        self.lock()
            .refused
            .iter()
            .map(|(n, b)| (*n, b.0.clone()))
            .collect()
    }

    /// Takes the refused change `number` out of the list: a person read it.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn remove_refused(&self, number: u64) -> Result<(), Error> {
        let mut inner = self.lock();
        let mut list = inner.refused.clone();
        list.retain(|(n, _)| *n != number);
        if list.len() != inner.refused.len() {
            self.save_refused(&list)?;
            inner.refused = list;
        }
        Ok(())
    }

    fn save_refused(&self, list: &VecDeque<(u64, Bytes)>) -> Result<(), Error> {
        write_atomic(&self.dir.join("refused.cbor"), &encode(list))
    }
}

#[cfg(test)]
mod tests {
    use fileos_core::Hash;
    use fileos_tree::{AccountAct, Change, Refusal};

    use super::*;
    use crate::journal::tests::{Chain, change, id};

    /// Real changes of the admin's device, numbered from 1.
    fn changes(n: u32) -> Vec<(u64, Vec<u8>)> {
        let tree = Chain::new().state().tree().unwrap();
        (1..=n)
            .map(|i| {
                let c = change(
                    &tree,
                    u64::from(i),
                    vec![AccountAct::Add {
                        account: id(i, 0),
                        name: format!("person {i}"),
                        home: id(i, 1),
                    }],
                );
                (u64::from(i), encode(&c))
            })
            .collect()
    }

    fn refused(number: u64) -> Vec<u8> {
        encode(&(number, Hash::of(&number.to_be_bytes()), Refusal::BadName))
    }

    #[test]
    fn the_queue_keeps_its_order_over_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let all = changes(12);
        let queue = Queue::open(dir.path(), QueueLimits::default()).unwrap();
        assert!(queue.is_empty());
        for (number, bytes) in &all {
            queue.push(*number, bytes).unwrap();
        }
        assert!(queue.push(5, &all[0].1).unwrap_err().is_invalid());
        queue.push_refused(3, &refused(3)).unwrap();
        drop(queue);

        // Numbers of ten and more digits keep their order as files too.
        let queue = Queue::open(dir.path(), QueueLimits::default()).unwrap();
        assert_eq!(queue.changes().unwrap(), all);
        let bytes: u64 = all.iter().map(|(_, b)| b.len() as u64).sum();
        assert_eq!(queue.size(), (12, bytes));
        for (number, bytes) in queue.changes().unwrap() {
            let change: Change = decode(&bytes).unwrap();
            assert_eq!(change.header.number, number);
            change.open().unwrap();
        }
        assert_eq!(queue.refused(), [(3, refused(3))]);

        // The authority answered up to 4.
        queue.remove_through(4).unwrap();
        drop(queue);
        let queue = Queue::open(dir.path(), QueueLimits::default()).unwrap();
        assert_eq!(queue.changes().unwrap(), all[4..]);
        queue.push(13, b"thirteen").unwrap();
        queue.remove_refused(3).unwrap();
        drop(queue);
        let queue = Queue::open(dir.path(), QueueLimits::default()).unwrap();
        let numbers: Vec<u64> = queue.changes().unwrap().iter().map(|c| c.0).collect();
        assert_eq!(numbers, (5..=13).collect::<Vec<_>>());
        assert!(queue.refused().is_empty());
        queue.remove_through(u64::MAX).unwrap();
        assert!(queue.is_empty());
        assert_eq!(queue.size(), (0, 0));
        // A second queue on the same folder is refused.
        assert!(
            Queue::open(dir.path(), QueueLimits::default())
                .unwrap_err()
                .is_unavailable()
        );
    }

    #[test]
    fn the_queue_and_the_refused_list_have_limits() {
        let all = changes(6);
        let size = all[0].1.len() as u64;
        let limits = QueueLimits {
            changes: 3,
            bytes: 10 * size,
            refused: 2,
            refused_bytes: 1 << 20,
        };
        let dir = tempfile::tempdir().unwrap();
        let queue = Queue::open(dir.path(), limits).unwrap();
        for (number, bytes) in &all[..3] {
            queue.push(*number, bytes).unwrap();
        }
        // Full by count: refused at once, nothing written.
        let full = queue.push(all[3].0, &all[3].1).unwrap_err();
        assert!(full.is_unavailable());
        assert_eq!(queue.changes().unwrap(), all[..3]);
        queue.remove_through(1).unwrap();
        queue.push(all[3].0, &all[3].1).unwrap();
        drop(queue);

        // Full by bytes: a large change is refused, a small one fits.
        let queue = Queue::open(
            dir.path(),
            QueueLimits {
                changes: 100,
                bytes: 3 * size + size / 2,
                ..limits
            },
        )
        .unwrap();
        assert!(queue.push(5, &all[4].1).unwrap_err().is_unavailable());
        assert_eq!(queue.size(), (3, 3 * size));
        queue.push(5, b"small").unwrap();
        queue.remove_through(3).unwrap();
        queue.push(6, &all[5].1).unwrap();
        assert_eq!(queue.size(), (3, 2 * size + 5));
        drop(queue);

        // The refused list: the oldest go.
        let queue = Queue::open(dir.path(), limits).unwrap();
        for number in 1..=5 {
            queue.push_refused(number, &refused(number)).unwrap();
        }
        assert_eq!(queue.refused(), [(4, refused(4)), (5, refused(5))]);
        drop(queue);
        let queue = Queue::open(
            dir.path(),
            QueueLimits {
                refused: 100,
                refused_bytes: 2 * refused(1).len() as u64 + 1,
                ..limits
            },
        )
        .unwrap();
        assert_eq!(queue.refused().len(), 2);
        queue.push_refused(6, &refused(6)).unwrap();
        assert_eq!(queue.refused(), [(5, refused(5)), (6, refused(6))]);
        // One item larger than the whole list is not kept.
        queue.push_refused(7, &vec![0; 1000]).unwrap();
        assert_eq!(queue.refused(), []);
    }
}
