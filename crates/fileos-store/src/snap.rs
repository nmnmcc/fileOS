// SPDX-License-Identifier: AGPL-3.0-only

//! Snapshots on disk: the pieces in `content/`, and a small index.
//!
//! ```text
//! snap/<seq>.cbor   the index of the snapshot at record <seq> (20 digits)
//! snap/.lock        held while the index changes
//! ```
//!
//! The store does not know what a snapshot is. It keeps the signed
//! snapshot as opaque bytes, and the pieces (chunks and lists of chunks)
//! in the content store by their hash. Snapshots of states that are close
//! share most pieces, and a piece is kept once.
//!
//! **Owner, time kept, limit.** The authority owns the snapshots. The
//! newest [`SnapKeep::last`] (3 by default) are kept, and the ones that are
//! pinned (for example while a new copy reads one). An older one is
//! dropped when a new one is put or a pin is taken away: its pieces are
//! deleted, except the pieces that a kept snapshot names, and the pieces
//! that the caller says are in use (a file may have the same bytes as a
//! piece of a state). A drop marks the index first, then deletes the
//! pieces, then the index, so after a crash the next drop ends it.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::PathBuf;

use fileos_core::{Bytes, Error, Hash, decode, encode};

use crate::{Store, io_error, write_atomic};

/// How many snapshots are kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapKeep {
    /// The newest this many are kept, besides the pinned ones. 3 by
    /// default; at least 1 is always kept.
    pub last: usize,
}

impl Default for SnapKeep {
    fn default() -> Self {
        Self { last: 3 }
    }
}

/// A snapshot on disk.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SnapInfo {
    /// The number of the record the snapshot is at.
    pub seq: u64,
    /// The signed snapshot, as the caller gave it.
    pub signed: Bytes,
    /// The hashes of its pieces in the content store.
    pub pieces: Vec<Hash>,
    pub pinned: bool,
    /// The drop began: the pieces may be gone.
    dropping: bool,
}

/// The form of an index on disk: the number, the signed snapshot, the
/// pieces, pinned, and dropping.
type OnDisk = (u64, Bytes, Vec<Hash>, bool, bool);

impl SnapInfo {
    fn encode(&self) -> Vec<u8> {
        encode(&(
            self.seq,
            &self.signed,
            &self.pieces,
            self.pinned,
            self.dropping,
        ))
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (seq, signed, pieces, pinned, dropping): OnDisk = decode(bytes)?;
        Ok(Self {
            seq,
            signed,
            pieces,
            pinned,
            dropping,
        })
    }
}

impl Store {
    fn snap_dir(&self) -> PathBuf {
        self.dir.join("snap")
    }

    fn snap_path(&self, seq: u64) -> PathBuf {
        self.snap_dir().join(format!("{seq:020}.cbor"))
    }

    fn lock_snaps(&self) -> Result<fs::File, Error> {
        let dir = self.snap_dir();
        fs::create_dir_all(&dir).map_err(|e| io_error(&dir, e))?;
        let path = dir.join(".lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        file.lock().map_err(|e| io_error(&path, e))?;
        Ok(file)
    }

    /// Every index, also the ones being dropped, oldest first.
    fn snap_index(&self) -> Result<Vec<SnapInfo>, Error> {
        let dir = self.snap_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_error(&dir, e)),
        };
        let mut out = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| io_error(&dir, e))?.path();
            let is_index = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".cbor"))
                .is_some_and(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()));
            if !is_index {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| io_error(&path, e))?;
            out.push(SnapInfo::decode(&bytes).map_err(|e| e.context(path.display()))?);
        }
        out.sort_by_key(|s| s.seq);
        Ok(out)
    }

    /// The snapshots on disk, oldest first.
    ///
    /// # Errors
    ///
    /// When the index cannot be read.
    pub fn snapshots(&self) -> Result<Vec<SnapInfo>, Error> {
        let _lock = self.lock_snaps()?;
        let mut all = self.snap_index()?;
        all.retain(|s| !s.dropping);
        Ok(all)
    }

    /// Keeps a snapshot at record `seq`: its pieces first, then its index.
    /// Then it drops the snapshots that `keep` does not keep. `in_use` says
    /// if a piece is used by something else, so it stays.
    ///
    /// # Errors
    ///
    /// When a piece is not the bytes its hash names, or a file cannot be
    /// written or deleted.
    pub fn put_snapshot(
        &self,
        seq: u64,
        signed: &[u8],
        pieces: &[(Hash, Vec<u8>)],
        keep: SnapKeep,
        in_use: &dyn Fn(Hash) -> bool,
    ) -> Result<(), Error> {
        let _lock = self.lock_snaps()?;
        for (hash, bytes) in pieces {
            self.put_piece(*hash, bytes)?;
        }
        // A snapshot put again at the same record keeps its pin.
        let pinned = self
            .snap_index()?
            .iter()
            .any(|s| s.seq == seq && s.pinned && !s.dropping);
        let info = SnapInfo {
            seq,
            signed: Bytes(signed.to_vec()),
            pieces: pieces.iter().map(|(h, _)| *h).collect(),
            pinned,
            dropping: false,
        };
        write_atomic(&self.snap_path(seq), &info.encode())?;
        self.drop_snapshots(keep, in_use)
    }

    /// Pins or unpins the snapshot at `seq`. A pinned one is kept, however
    /// old it is. Then it drops what `keep` does not keep.
    ///
    /// # Errors
    ///
    /// When there is no snapshot at `seq`, or a file cannot be written.
    pub fn pin_snapshot(
        &self,
        seq: u64,
        pinned: bool,
        keep: SnapKeep,
        in_use: &dyn Fn(Hash) -> bool,
    ) -> Result<(), Error> {
        let _lock = self.lock_snaps()?;
        let mut info = self
            .snap_index()?
            .into_iter()
            .find(|s| s.seq == seq && !s.dropping)
            .ok_or_else(|| Error::not_found(format!("no snapshot at record {seq}")))?;
        info.pinned = pinned;
        write_atomic(&self.snap_path(seq), &info.encode())?;
        self.drop_snapshots(keep, in_use)
    }

    /// Drops the snapshots that `keep` does not keep, and ends drops that a
    /// crash stopped. The caller holds the lock.
    fn drop_snapshots(&self, keep: SnapKeep, in_use: &dyn Fn(Hash) -> bool) -> Result<(), Error> {
        let mut all = self.snap_index()?;
        let live = all.iter().filter(|s| !s.dropping).count();
        let newest = live.saturating_sub(keep.last.max(1));
        let mut seen = 0;
        for info in &mut all {
            if info.dropping {
                continue;
            }
            seen += 1;
            if seen <= newest && !info.pinned {
                info.dropping = true;
                write_atomic(&self.snap_path(info.seq), &info.encode())?;
            }
        }
        let kept: BTreeSet<Hash> = all
            .iter()
            .filter(|s| !s.dropping)
            .flat_map(|s| s.pieces.iter().copied())
            .collect();
        for info in all.iter().filter(|s| s.dropping) {
            for hash in &info.pieces {
                if kept.contains(hash) || in_use(*hash) {
                    continue;
                }
                let path = self.piece_path(*hash);
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_error(&path, e)),
                }
            }
            let path = self.snap_path(info.seq);
            fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use fileos_core::PublicKey;
    use fileos_dir::Contents as _;
    use fileos_tree::journal::Ceremony;
    use fileos_tree::snapshot::{make, open};
    use fileos_tree::{AccountAct, Effects, Id, Snapshot, SystemAct, What};

    use super::*;
    use crate::journal::tests::{Chain, key};

    /// A journal whose state is many chunks, and then one small change
    /// after another.
    fn chain() -> Chain {
        let mut c = Chain::of(4);
        let acts = (0..4000_u32)
            .map(|i| {
                let account = Id {
                    entry: Hash::of_value(&("account", i)),
                    index: 0,
                };
                AccountAct::Add {
                    account,
                    name: format!("person {i} of the family"),
                    home: Id {
                        index: 1,
                        ..account
                    },
                }
            })
            .collect();
        c.taken(acts);
        for i in 0..6_u32 {
            c.push(What::System {
                act: SystemAct::Account {
                    act: AccountAct::Off {
                        account: Id {
                            entry: Hash::of_value(&("account", 600 * i)),
                            index: 0,
                        },
                    },
                    ceremony: Ceremony::Pairing,
                },
                effects: Effects::default(),
            });
        }
        c
    }

    fn authority() -> PublicKey {
        key(100).public()
    }

    fn put(store: &Store, c: &Chain, i: usize, keep: SnapKeep) -> Snapshot {
        let (snapshot, pieces) = make(&c.states[i], &key(100)).unwrap();
        let seq = snapshot.pos.seq;
        store
            .put_snapshot(seq, &fileos_core::encode(&snapshot), &pieces, keep, &|_| {
                false
            })
            .unwrap();
        snapshot
    }

    fn pieces(store: &Store) -> usize {
        fs::read_dir(store.dir().join("content")).unwrap().count()
    }

    /// Opens each snapshot on disk and checks it is the state at its record.
    fn check(store: &Store, c: &Chain) -> Vec<u64> {
        let mut seqs = Vec::new();
        for info in store.snapshots().unwrap() {
            let snapshot: Snapshot = decode(&info.signed.0).unwrap();
            let state = open(&snapshot, &authority(), store).unwrap();
            let i = usize::try_from(info.seq).unwrap() + 1;
            assert_eq!(state.digest(), c.states[i].digest());
            assert!(info.pieces.iter().all(|h| store.has(*h)));
            seqs.push(info.seq);
        }
        seqs
    }

    #[test]
    fn snapshots_share_chunks_and_only_n_are_kept() {
        let c = chain();
        let n = c.records.len();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let keep = SnapKeep::default();
        assert_eq!(keep.last, 3);

        let first = put(&store, &c, n - 6, keep);
        let one = pieces(&store);
        assert!(one > 6, "{one} pieces");
        for i in n - 5..=n {
            put(&store, &c, i, keep);
        }
        // Six snapshots of close states, three kept: they share most
        // pieces.
        let seqs = check(&store, &c);
        let last = c.records[n - 1].pos.seq;
        assert_eq!(seqs, [last - 2, last - 1, last]);
        let three = pieces(&store);
        assert!(
            three <= one + 2 * 4,
            "{three} pieces for three, {one} for one"
        );
        // The pieces of the dropped ones that no kept one names are gone.
        let kept: BTreeSet<Hash> = store
            .snapshots()
            .unwrap()
            .into_iter()
            .flat_map(|s| s.pieces)
            .collect();
        assert_eq!(kept.len(), three);
        assert!(
            open(&first, &authority(), &store).is_err(),
            "the first one is dropped"
        );

        // A piece that something else uses stays.
        let (snapshot, pieces_of) = make(&c.states[n - 6], &key(100)).unwrap();
        let used = pieces_of.iter().map(|(h, _)| *h).collect::<BTreeSet<_>>();
        store
            .put_snapshot(
                snapshot.pos.seq,
                &fileos_core::encode(&snapshot),
                &pieces_of,
                SnapKeep { last: 3 },
                &|_| false,
            )
            .unwrap();
        assert_eq!(check(&store, &c).len(), 3, "an old one goes at once");
        assert!(!used.iter().all(|h| store.has(*h)), "with its own pieces");
        store
            .put_snapshot(
                snapshot.pos.seq,
                &fileos_core::encode(&snapshot),
                &pieces_of,
                SnapKeep { last: 3 },
                &|h| used.contains(&h),
            )
            .unwrap();
        assert!(used.iter().all(|h| store.has(*h)));

        // A drop that a crash stopped is ended by the next one.
        let mut stopped = store.snap_index().unwrap().remove(0);
        stopped.dropping = true;
        write_atomic(&store.snap_path(stopped.seq), &stopped.encode()).unwrap();
        assert_eq!(store.snapshots().unwrap().len(), 2);
        store.pin_snapshot(last, true, keep, &|_| false).unwrap();
        assert_eq!(store.snap_index().unwrap().len(), 2);
        assert_eq!(check(&store, &c), [last - 1, last]);
    }

    #[test]
    fn a_pinned_snapshot_is_kept() {
        let c = chain();
        let n = c.records.len();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let keep = SnapKeep::default();
        let first = put(&store, &c, n - 6, keep);
        store
            .pin_snapshot(first.pos.seq, true, keep, &|_| false)
            .unwrap();
        for i in n - 5..=n {
            put(&store, &c, i, keep);
        }
        let last = c.records[n - 1].pos.seq;
        assert_eq!(check(&store, &c), [first.pos.seq, last - 2, last - 1, last]);
        assert!(store.snapshots().unwrap()[0].pinned);
        // Unpinned, it goes.
        store
            .pin_snapshot(first.pos.seq, false, keep, &|_| false)
            .unwrap();
        assert_eq!(check(&store, &c), [last - 2, last - 1, last]);
        assert!(
            store
                .pin_snapshot(first.pos.seq, true, keep, &|_| false)
                .unwrap_err()
                .is_not_found()
        );
        // At least one is kept.
        put(&store, &c, n, SnapKeep { last: 0 });
        assert_eq!(check(&store, &c), [last]);
    }
}
