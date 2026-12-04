// SPDX-License-Identifier: AGPL-3.0-only

//! The journal on disk: records in order, in segment files.
//!
//! ```text
//! journal/<seq>.seg   the records from number <seq> (20 digits) on
//! journal/.lock       held while a [`Journal`] is open
//! ```
//!
//! The store does not know what a record is: it keeps opaque bytes with a
//! number. Each record is one frame (see `push_frame`): its number (8
//! bytes), its bytes, and the BLAKE3 hash of both (32 bytes). Numbers come
//! one after the other, with no gaps.
//!
//! **Group commit.** [`Journal::append`] writes a record but does not wait
//! for the disk. It gives a [`SyncPoint`]. [`Journal::wait`] waits until
//! the disk has every record up to that point. While one caller syncs, the
//! others wait for it, and the next sync takes all records written in the
//! meantime: many records, one fsync.
//!
//! **After a crash.** When it opens, the journal finds the end of the last
//! good frame of the last segment, and cuts the rest: a frame that was only
//! partly written, or whose hash is wrong. Those records were never
//! waited for, so no one was told they were safe. A bad frame in an older
//! segment is an error: that segment was synced before the next one began.
//! [`Journal::read_from`] gives only records that are on disk. After a
//! failed fsync the journal is broken: what is on disk is not
//! known, so every call fails until it is opened again.
//!
//! **Owner, time kept, limit.** The authority owns the journal. A record is
//! kept until [`Journal::cut_before`] drops it; the authority asks its cut
//! policy first (`fileos_tree::cut`: a snapshot on disk, the standby and the
//! feed window). Whole segments go, so at most one segment more than the
//! policy asks for is kept. The last segment is never dropped.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use fileos_core::{Error, Hash};

use crate::{io_error, log_end, push_frame, sync_parent, take_frame};

/// The settings of a journal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct JournalSettings {
    /// A new segment begins when the last one has this many bytes. A record
    /// that is larger gets a segment of its own. 64 MiB by default.
    pub segment_bytes: u64,
}

impl Default for JournalSettings {
    fn default() -> Self {
        Self {
            segment_bytes: 64 << 20,
        }
    }
}

/// A point to wait for: the number of a record.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct SyncPoint(pub u64);

/// The bytes of a frame besides the record: the number and the hash.
const OVERHEAD: usize = 8 + 32;

/// The journal of one node. It may be used from many threads.
#[derive(Debug)]
pub struct Journal {
    dir: PathBuf,
    settings: JournalSettings,
    inner: Mutex<Inner>,
    synced: Condvar,
    fsyncs: AtomicU64,
    /// Held while the journal is open, so no other journal writes here.
    _lock: fs::File,
}

#[derive(Debug)]
struct Inner {
    /// The first number of each segment, oldest first.
    segments: Vec<u64>,
    /// The last segment, open to write.
    file: Option<Arc<fs::File>>,
    /// The bytes in the last segment.
    len: u64,
    /// The number of the newest record written, and of the newest on disk.
    written: Option<u64>,
    synced: Option<u64>,
    syncing: bool,
    broken: Option<String>,
}

fn segment_name(first: u64) -> String {
    format!("{first:020}.seg")
}

fn frame(seq: u64, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::with_capacity(OVERHEAD + bytes.len());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(bytes);
    let check = Hash::of(&body);
    body.extend_from_slice(&check.0);
    let mut out = Vec::with_capacity(4 + body.len());
    push_frame(&mut out, &body)?;
    Ok(out)
}

/// The number and bytes of a good frame.
fn open_frame(body: &[u8]) -> Option<(u64, &[u8])> {
    let data = body.get(..body.len().checked_sub(32)?)?;
    let (seq, bytes) = data.split_first_chunk::<8>()?;
    (Hash::of(data).0 == body[data.len()..]).then_some((u64::from_be_bytes(*seq), bytes))
}

/// The good frames of a segment whose first number is `first`, and the end
/// of the last one. It stops at the first frame that is cut or bad.
fn scan(bytes: &[u8], first: u64) -> (Vec<(u64, &[u8])>, usize) {
    let mut records = Vec::new();
    let mut rest = bytes;
    let mut end = 0;
    while let Some(body) = take_frame(&mut rest) {
        let expected = first + records.len() as u64;
        match open_frame(body) {
            Some((seq, record)) if seq == expected => records.push((seq, record)),
            _ => break,
        }
        end = bytes.len() - rest.len();
    }
    (records, end)
}

impl Journal {
    /// Opens the journal in `dir`, and makes it if it is not there. A cut
    /// or bad tail of the last segment is cut off.
    ///
    /// # Errors
    ///
    /// When the files cannot be read or written, or another journal holds
    /// the lock.
    pub fn open(dir: &Path, settings: JournalSettings) -> Result<Self, Error> {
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
        let mut segments = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| io_error(dir, e))? {
            let name = entry.map_err(|e| io_error(dir, e))?.file_name();
            let name = name.to_string_lossy();
            if let Some(first) = name.strip_suffix(".seg").and_then(|n| n.parse().ok())
                && name.len() == 24
            {
                segments.push(first);
            }
        }
        segments.sort_unstable();
        let journal = Self {
            dir: dir.to_path_buf(),
            settings,
            inner: Mutex::new(Inner {
                segments: Vec::new(),
                file: None,
                len: 0,
                written: None,
                synced: None,
                syncing: false,
                broken: None,
            }),
            synced: Condvar::new(),
            fsyncs: AtomicU64::new(0),
            _lock: lock,
        };
        journal.recover(segments)?;
        Ok(journal)
    }

    /// Finds the end of the last segment, and cuts what is after it.
    fn recover(&self, mut segments: Vec<u64>) -> Result<(), Error> {
        let mut inner = self.lock();
        while let Some(&first) = segments.last() {
            let path = self.dir.join(segment_name(first));
            // In append mode every write goes to the end, also after a cut.
            let file = fs::OpenOptions::new()
                .read(true)
                .append(true)
                .open(&path)
                .map_err(|e| io_error(&path, e))?;
            let len = file.metadata().map_err(|e| io_error(&path, e))?.len();
            // The end of the frames that are whole. A file that starts with
            // an empty frame has no good frame.
            let whole = match log_end(&file, len) {
                Ok(end) => end,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                Err(e) => return Err(io_error(&path, e)),
            };
            let bytes = fs::read(&path).map_err(|e| io_error(&path, e))?;
            let whole = usize::try_from(whole).map_or(bytes.len(), |w| w.min(bytes.len()));
            let (records, end) = scan(&bytes[..whole], first);
            if records.is_empty() {
                drop(file);
                fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
                self.sync_dir()?;
                segments.pop();
                continue;
            }
            let end = end as u64;
            if end != len {
                file.set_len(end).map_err(|e| io_error(&path, e))?;
            }
            // What the node wrote before it stopped may be only in the
            // cache of the system: from here it counts as on disk.
            self.count_fsync();
            file.sync_all().map_err(|e| io_error(&path, e))?;
            let last = first + records.len() as u64 - 1;
            inner.file = Some(Arc::new(file));
            inner.len = end;
            inner.written = Some(last);
            inner.synced = Some(last);
            break;
        }
        inner.segments = segments;
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count_fsync(&self) {
        self.fsyncs.fetch_add(1, Ordering::Relaxed);
    }

    fn sync_dir(&self) -> Result<(), Error> {
        self.count_fsync();
        sync_parent(&self.dir.join(".lock")).map_err(|e| io_error(&self.dir, e))
    }

    /// The number of fsyncs this journal did: of segments and of the
    /// folder. It is for tests and for metrics.
    pub fn fsyncs(&self) -> u64 {
        self.fsyncs.load(Ordering::Relaxed)
    }

    /// The numbers of the oldest and the newest record kept, if there is
    /// one.
    pub fn range(&self) -> Option<(u64, u64)> {
        let inner = self.lock();
        Some((*inner.segments.first()?, inner.written?))
    }

    /// The number of the newest record that is on disk.
    pub fn synced(&self) -> Option<u64> {
        self.lock().synced
    }

    /// Writes record `seq` after the newest one, and gives the point to
    /// wait for. The record is not safe until [`Journal::wait`] gives
    /// back.
    ///
    /// # Errors
    ///
    /// When `seq` is not the next number (any number is the next one in an
    /// empty journal), the journal is broken, or the file cannot be
    /// written. Nothing is written then.
    pub fn append(&self, seq: u64, bytes: &[u8]) -> Result<SyncPoint, Error> {
        let out = frame(seq, bytes)?;
        let mut inner = self.lock();
        if let Some(broken) = &inner.broken {
            return Err(Error::internal(format!("the journal is broken: {broken}")));
        }
        if let Some(last) = inner.written
            && Some(seq) != last.checked_add(1)
        {
            return Err(Error::invalid(format!(
                "record {seq} is not the next one after {last}"
            )));
        }
        let full = inner.len > 0 && inner.len + out.len() as u64 > self.settings.segment_bytes;
        if inner.file.is_none() || full {
            self.begin_segment(&mut inner, seq)?;
        }
        let (Some(file), Some(&first)) = (inner.file.clone(), inner.segments.last()) else {
            return Err(Error::internal(
                "the journal has no segment to write".into(),
            ));
        };
        let path = self.dir.join(segment_name(first));
        let start = inner.len;
        if let Err(error) = (&*file).write_all(&out) {
            // Take back what was written, so the next frame starts right.
            if let Err(undo) = file.set_len(start) {
                inner.broken = Some(format!("could not undo a failed write: {undo}"));
            }
            return Err(io_error(&path, error));
        }
        inner.len = start + out.len() as u64;
        inner.written = Some(seq);
        Ok(SyncPoint(seq))
    }

    /// Syncs the last segment, then begins a new one whose first record is
    /// `seq`.
    fn begin_segment(&self, inner: &mut Inner, seq: u64) -> Result<(), Error> {
        if let Some(file) = &inner.file
            && inner.synced != inner.written
        {
            self.count_fsync();
            if let Err(e) = file.sync_data() {
                inner.broken = Some(e.to_string());
                return Err(Error::from(e).context("the journal could not be synced"));
            }
            inner.synced = inner.written;
            self.synced.notify_all();
        }
        let path = self.dir.join(segment_name(seq));
        let file = fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        self.sync_dir()?;
        inner.segments.push(seq);
        inner.file = Some(Arc::new(file));
        inner.len = 0;
        Ok(())
    }

    /// Waits until the disk has every record up to `point`. One caller
    /// syncs for all who wait.
    ///
    /// # Errors
    ///
    /// When the fsync fails. Then the journal is broken.
    pub fn wait(&self, point: SyncPoint) -> Result<(), Error> {
        let mut inner = self.lock();
        loop {
            if let Some(broken) = &inner.broken {
                return Err(Error::internal(format!("the journal is broken: {broken}")));
            }
            if inner.synced.is_some_and(|s| s >= point.0) {
                return Ok(());
            }
            if inner.written.is_none_or(|w| w < point.0) {
                return Err(Error::invalid(format!("record {} is not written", point.0)));
            }
            if inner.syncing {
                inner = self
                    .synced
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            // This caller syncs everything written so far.
            let Some(file) = inner.file.clone() else {
                return Err(Error::internal("the journal has no segment".into()));
            };
            inner.syncing = true;
            let target = inner.written;
            drop(inner);
            self.count_fsync();
            let result = file.sync_data();
            inner = self.lock();
            inner.syncing = false;
            match result {
                Ok(()) => inner.synced = inner.synced.max(target),
                Err(e) => inner.broken = Some(e.to_string()),
            }
            self.synced.notify_all();
        }
    }

    /// Writes a record and waits until it is on disk.
    ///
    /// # Errors
    ///
    /// As [`Journal::append`] and [`Journal::wait`].
    pub fn append_and_wait(&self, seq: u64, bytes: &[u8]) -> Result<(), Error> {
        let point = self.append(seq, bytes)?;
        self.wait(point)
    }

    /// The records on disk from number `from` on, in order.
    ///
    /// # Errors
    ///
    /// When a file cannot be read, or a record that was synced is bad.
    pub fn read_from(&self, from: u64) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let inner = self.lock();
        let Some(synced) = inner.synced else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (i, &first) in inner.segments.iter().enumerate() {
            let next = inner.segments.get(i + 1).copied();
            if next.is_some_and(|next| next <= from) || first > synced {
                continue;
            }
            let path = self.dir.join(segment_name(first));
            let mut bytes = fs::read(&path).map_err(|e| io_error(&path, e))?;
            if next.is_none() {
                bytes.truncate(usize::try_from(inner.len).unwrap_or(usize::MAX));
            }
            let (records, end) = scan(&bytes, first);
            let last = next.map_or(synced, |n| n - 1);
            let want = usize::try_from(last.min(synced) - first + 1).unwrap_or(usize::MAX);
            if records.len() < want || (next.is_some() && end != bytes.len()) {
                return Err(Error::internal(format!(
                    "{} is broken after record {}",
                    path.display(),
                    first + records.len() as u64
                )));
            }
            out.extend(
                records
                    .into_iter()
                    .take(want)
                    .filter(|(seq, _)| *seq >= from)
                    .map(|(seq, bytes)| (seq, bytes.to_vec())),
            );
        }
        Ok(out)
    }

    /// Drops the segments whose records all come before `seq`. The last
    /// segment always stays. Gives the number of the oldest record kept.
    ///
    /// # Errors
    ///
    /// When a file cannot be deleted.
    pub fn cut_before(&self, seq: u64) -> Result<Option<u64>, Error> {
        let mut inner = self.lock();
        let drop = inner
            .segments
            .windows(2)
            .take_while(|pair| pair[1] <= seq)
            .count();
        if drop > 0 {
            for first in inner.segments.drain(..drop) {
                let path = self.dir.join(segment_name(first));
                fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
            }
            self.sync_dir()?;
        }
        Ok(inner.segments.first().copied())
    }

    /// The segment files, oldest first, with their first number.
    pub fn segments(&self) -> Vec<(u64, PathBuf)> {
        self.lock()
            .segments
            .iter()
            .map(|&first| (first, self.dir.join(segment_name(first))))
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use fileos_core::{Bytes, SecretKey, decode, encode};
    use fileos_tree::journal::Ceremony;
    use fileos_tree::{
        AccountAct, Act, Change, Effects, Extras, Header, Id, Pos, Record, Refusal, State,
        SystemAct, What, apply, replay, verify_chain,
    };

    use super::*;

    pub(crate) fn key(n: u8) -> SecretKey {
        SecretKey::from_seed(&[n; 32])
    }

    pub(crate) fn id(n: u32, index: u32) -> Id {
        Id {
            entry: Hash::of(&n.to_be_bytes()),
            index,
        }
    }

    /// Real records of `fileos-tree`, and the state after each number of
    /// them: `states[i]` is the state after `records[..i]`. Every record
    /// here is one whose `apply` is built.
    #[derive(Clone)]
    pub(crate) struct Chain {
        pub records: Vec<Record>,
        pub states: Vec<State>,
    }

    impl Chain {
        /// The genesis record, with the admin's device `key(1)` and the
        /// authority `key(100)`.
        pub fn new() -> Self {
            let mut c = Self {
                records: Vec::new(),
                states: vec![State::new()],
            };
            c.push(What::System {
                act: SystemAct::Genesis {
                    top: id(0, 0),
                    admin: id(0, 1),
                    name: "admin".into(),
                    home: id(0, 2),
                    device: key(1).public(),
                    label: "laptop".into(),
                    authority: key(100).public(),
                },
                effects: Effects::default(),
            });
            c
        }

        /// A chain of `n` records of every kind that is built.
        pub fn of(n: usize) -> Self {
            let mut c = Self::new();
            while c.records.len() < n {
                c.next();
            }
            c
        }

        pub fn state(&self) -> &State {
            self.states.last().expect("the empty state is first")
        }

        pub fn push(&mut self, what: What) {
            let (pos, prev) = match self.records.last() {
                Some(r) => (
                    Pos {
                        term: r.pos.term,
                        seq: r.pos.seq + 1,
                    },
                    r.hash(),
                ),
                None => (Pos::default(), Hash::default()),
            };
            let record = Record {
                pos,
                prev,
                time: 1_000_000 + pos.seq,
                what,
            };
            let mut state = self.state().clone();
            apply(&mut state, &record);
            assert_ne!(state.digest(), State::new().digest());
            assert_ne!(state.digest(), self.state().digest());
            self.records.push(record);
            self.states.push(state);
        }

        /// A taken change of the admin's device with acts on accounts.
        pub fn taken(&mut self, acts: Vec<AccountAct>) {
            let admin = key(1);
            let number = self.state().last_number(&admin.public()) + 1;
            let change = change(&self.state().tree().expect("genesis"), number, acts);
            self.push(What::Taken {
                change,
                effects: Effects::default(),
                extras: Extras::default(),
            });
        }

        /// The next record: the kinds take turns.
        pub fn next(&mut self) {
            let i = u32::try_from(self.records.len()).expect("a small test");
            let account = id(i, 0);
            match i % 4 {
                0 => self.push(What::System {
                    act: SystemAct::Account {
                        act: AccountAct::Add {
                            account,
                            name: format!("person {i}"),
                            home: id(i, 1),
                        },
                        ceremony: Ceremony::Invite {
                            code: Hash::of(&i.to_be_bytes()),
                        },
                    },
                    effects: Effects::default(),
                }),
                1 => self.taken(vec![
                    AccountAct::Add {
                        account,
                        name: format!("person {i}"),
                        home: id(i, 1),
                    },
                    AccountAct::AddPasskey {
                        account,
                        credential: Bytes(i.to_be_bytes().to_vec()),
                        public_key: Bytes(vec![4; 65]),
                        alg: -7,
                    },
                ]),
                2 => self.push(What::System {
                    act: SystemAct::ReplicaAdded {
                        key: SecretKey::from_seed(&Hash::of(&i.to_be_bytes()).0).public(),
                        trusted: i % 8 == 2,
                    },
                    effects: Effects::default(),
                }),
                _ => {
                    let author = key(9).public();
                    let number = self.state().last_number(&author) + 1;
                    self.push(What::Refused {
                        author,
                        number,
                        change: Hash::of(&i.to_be_bytes()),
                        reason: Refusal::UnknownDevice,
                    });
                }
            }
        }
    }

    /// A change of the admin's device with acts on accounts, signed.
    pub(crate) fn change(tree: &Hash, number: u64, acts: Vec<AccountAct>) -> Change {
        let admin = key(1);
        let acts: Vec<Act> = acts.into_iter().map(Act::Account).collect();
        Change::sign(
            &admin,
            *tree,
            number,
            Header::make_of(admin.public(), number),
            Pos::default(),
            5,
            &acts,
        )
    }

    fn write_all(journal: &Journal, records: &[Record]) {
        let mut point = None;
        for r in records {
            point = Some(journal.append(r.pos.seq, &encode(r)).unwrap());
        }
        if let Some(point) = point {
            journal.wait(point).unwrap();
        }
    }

    fn read_all(journal: &Journal) -> Vec<Record> {
        journal
            .read_from(0)
            .unwrap()
            .into_iter()
            .map(|(seq, bytes)| {
                let record: Record = decode(&bytes).unwrap();
                assert_eq!(record.pos.seq, seq);
                record
            })
            .collect()
    }

    fn settings(segment_bytes: u64) -> JournalSettings {
        JournalSettings { segment_bytes }
    }

    #[test]
    fn a_cut_journal_accepts_new_records_after_restart() {
        let c = Chain::of(3);
        let second = frame(1, &encode(&c.records[1])).unwrap();
        for cut in [1, 2, 9, 4 + 8, 4 + 8 + 1, second.len() - 1] {
            let dir = tempfile::tempdir().unwrap();
            let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
            write_all(&journal, &c.records[..1]);
            let (_, path) = journal.segments().pop().unwrap();
            drop(journal);
            // The node stops while it writes the second record.
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&second[..cut]).unwrap();
            drop(file);

            let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
            assert_eq!(read_all(&journal), c.records[..1], "cut at {cut}");
            assert_eq!(journal.range(), Some((0, 0)));
            // The same number is written again, and then the next one.
            write_all(&journal, &c.records[1..]);
            drop(journal);
            let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
            let records = read_all(&journal);
            assert_eq!(records, c.records);
            let state = replay(State::new(), &records).unwrap();
            assert_eq!(state.digest(), c.state().digest());
        }

        // After a cut of old segments too.
        let c = Chain::of(40);
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path(), settings(1024)).unwrap();
        write_all(&journal, &c.records[..30]);
        let segments = journal.segments();
        assert!(segments.len() > 3, "{} segments", segments.len());
        let keep = segments[2].0;
        assert_eq!(journal.cut_before(keep + 1).unwrap(), Some(keep));
        assert_eq!(journal.segments().len(), segments.len() - 2);
        for (_, path) in &segments[..2] {
            assert!(!path.exists());
        }
        // A cut never takes the last segment.
        let last = journal.segments().last().unwrap().0;
        journal.cut_before(u64::MAX).unwrap();
        assert_eq!(journal.range(), Some((last, 29)));
        drop(journal);
        let journal = Journal::open(dir.path(), settings(1024)).unwrap();
        assert_eq!(journal.range(), Some((last, 29)));
        write_all(&journal, &c.records[30..]);
        drop(journal);
        let journal = Journal::open(dir.path(), settings(1024)).unwrap();
        let tail = read_all(&journal);
        let from = usize::try_from(last).unwrap();
        assert_eq!(tail, c.records[from..]);
        let state = replay(c.states[from].clone(), &tail).unwrap();
        assert_eq!(state.digest(), c.state().digest());
        // A number out of order is refused.
        assert!(journal.append(7, b"x").unwrap_err().is_invalid());
        assert!(journal.append(41, b"x").unwrap_err().is_invalid());
    }

    #[test]
    fn a_torn_tail_is_cut_at_every_byte_and_the_chain_still_checks() {
        let c = Chain::of(24);
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path(), settings(2048)).unwrap();
        write_all(&journal, &c.records);
        let segments = journal.segments();
        assert!(segments.len() > 1, "{} segments", segments.len());
        drop(journal);
        let (first, path) = segments.last().unwrap().clone();
        let whole = fs::read(&path).unwrap();
        // Where each frame of the last segment ends.
        let (frames, end) = scan(&whole, first);
        assert_eq!(end, whole.len());
        let mut ends = Vec::new();
        let mut rest = &whole[..];
        while take_frame(&mut rest).is_some() {
            ends.push(whole.len() - rest.len());
        }
        assert_eq!(ends.len(), frames.len());
        let first = usize::try_from(first).unwrap();

        let check = |cut: usize, journal: &Journal| {
            let records = read_all(journal);
            let whole_frames = ends.iter().filter(|&&e| e <= cut).count();
            let n = first + whole_frames;
            assert_eq!(records, c.records[..n], "cut at {cut}");
            let head = verify_chain(Hash::default(), &records).unwrap();
            assert_eq!(head, c.records[n - 1].hash());
            assert_eq!(
                replay(State::new(), &records).unwrap().digest(),
                c.states[n].digest()
            );
            n
        };
        // Every byte of every frame of the last segment.
        assert!(ends.len() > 2, "{} frames", ends.len());
        for cut in 0..=whole.len() {
            fs::write(&path, &whole[..cut]).unwrap();
            let journal = Journal::open(dir.path(), settings(2048)).unwrap();
            let n = check(cut, &journal);
            let good = ends.iter().copied().filter(|&e| e <= cut).max();
            match good {
                // A segment with no whole frame goes.
                None => assert!(!path.exists(), "cut at {cut}"),
                Some(good) => assert_eq!(fs::metadata(&path).unwrap().len(), good as u64),
            }
            drop(journal);
            // The cut is on disk: it opens the same again.
            let journal = Journal::open(dir.path(), settings(2048)).unwrap();
            assert_eq!(check(cut, &journal), n);
        }

        // A frame with a changed byte, as after a crash in the middle of a
        // write that the disk put in another order: it and what comes
        // after it go.
        let at = ends[ends.len() - 2] + 4 + 10;
        let mut bad = whole.clone();
        bad[at] ^= 1;
        fs::write(&path, &bad).unwrap();
        let journal = Journal::open(dir.path(), settings(2048)).unwrap();
        assert_eq!(check(ends[ends.len() - 2], &journal), c.records.len() - 1);
        // It goes on from there.
        write_all(&journal, &c.records[c.records.len() - 1..]);
        assert_eq!(read_all(&journal), c.records);
    }

    #[test]
    fn group_commit_writes_many_records_with_one_fsync() {
        let c = Chain::of(400);
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
        write_all(&journal, &c.records[..1]);
        let before = journal.fsyncs();
        write_all(&journal, &c.records[1..200]);
        assert_eq!(journal.fsyncs() - before, 1, "199 records, one fsync");
        assert_eq!(journal.synced(), Some(199));

        // Many writers at once: in each round, eight write a record each
        // and then each waits for its own. One fsync takes all eight.
        let next = Mutex::new(200_usize);
        let all_wrote = std::sync::Barrier::new(8);
        let before = journal.fsyncs();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..25 {
                        let point = {
                            let mut next = next.lock().unwrap();
                            let r = &c.records[*next];
                            *next += 1;
                            journal.append(r.pos.seq, &encode(r)).unwrap()
                        };
                        all_wrote.wait();
                        journal.wait(point).unwrap();
                        assert!(journal.synced() >= Some(point.0));
                        all_wrote.wait();
                    }
                });
            }
        });
        assert_eq!(*next.lock().unwrap(), c.records.len());
        assert_eq!(journal.fsyncs() - before, 25, "200 records, 25 fsyncs");
        drop(journal);
        let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
        let records = read_all(&journal);
        assert_eq!(records, c.records);
        assert_eq!(
            replay(State::new(), &records).unwrap().digest(),
            c.state().digest()
        );
    }

    #[test]
    fn records_not_on_disk_are_not_read() {
        let c = Chain::of(3);
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path(), JournalSettings::default()).unwrap();
        assert_eq!(journal.range(), None);
        assert!(journal.read_from(0).unwrap().is_empty());
        let point = journal.append(0, &encode(&c.records[0])).unwrap();
        assert!(journal.read_from(0).unwrap().is_empty());
        journal.wait(point).unwrap();
        assert_eq!(read_all(&journal), c.records[..1]);
        assert!(journal.wait(SyncPoint(5)).unwrap_err().is_invalid());
        // A second journal on the same folder is refused.
        assert!(
            Journal::open(dir.path(), JournalSettings::default())
                .unwrap_err()
                .is_unavailable()
        );
    }
}
