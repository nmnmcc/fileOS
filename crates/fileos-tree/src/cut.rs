// SPDX-License-Identifier: AGPL-3.0-only

//! When the journal may be cut: a policy that can be replaced, with a
//! default.
//!
//! The journal is only for sync and for getting back after a crash. Once a
//! snapshot holds the state, the records before it are not needed for that,
//! so they may go. But three things still need them for a time:
//!
//! - **Getting back after a crash.** Only a snapshot that is on disk
//!   (durable) counts. Without one, the state is made again from the
//!   records.
//! - **The standby.** A waiting node that has not yet acked a record still
//!   needs it.
//! - **Feeds.** A device that was offline asks for "changes after number
//!   n". While n is in the feed window, it gets the records. After that it
//!   gets a listing, which costs more.
//!
//! The authority asks the policy before it cuts. The policy only says yes
//! or no; the authority does the cut.

use crate::entry::Pos;

/// What the authority knows when it asks if records may be cut.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CutFacts {
    /// The place of the newest snapshot that is on disk, if there is one.
    pub snapshot: Option<Pos>,
    /// The newest record the standby acked. `None` when there is no
    /// standby.
    pub standby: Option<Pos>,
    /// How old the newest record that would be cut is, in milliseconds.
    pub age_ms: u64,
    /// The bytes of the records after the newest record that would be cut:
    /// what the feed window keeps.
    pub bytes_after: u64,
}

/// Says if the records up to a place may be cut.
pub trait CutPolicy {
    /// Says if the records up to and with `upto` may be cut.
    fn may_cut(&self, upto: Pos, facts: &CutFacts) -> bool;
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The default rule for cuts.
///
/// Records up to C may be cut only when a durable snapshot at S >= C
/// exists, the standby (if there is one) acked C, and C is out of the feed
/// window: older than [`DefaultCut::feed_age_ms`], or with more than
/// [`DefaultCut::feed_bytes`] of records after it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DefaultCut {
    /// The time the feed window keeps records. 30 days by default.
    pub feed_age_ms: u64,
    /// The most bytes the feed window keeps. 1 GiB by default.
    pub feed_bytes: u64,
}

impl Default for DefaultCut {
    fn default() -> Self {
        Self {
            feed_age_ms: 30 * DAY_MS,
            feed_bytes: 1 << 30,
        }
    }
}

impl CutPolicy for DefaultCut {
    fn may_cut(&self, upto: Pos, facts: &CutFacts) -> bool {
        let in_snapshot = facts.snapshot.is_some_and(|s| s >= upto);
        let standby_has_it = facts.standby.is_none_or(|acked| acked >= upto);
        let out_of_window =
            facts.age_ms >= self.feed_age_ms || facts.bytes_after >= self.feed_bytes;
        in_snapshot && standby_has_it && out_of_window
    }
}
