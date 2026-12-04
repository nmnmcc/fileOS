// SPDX-License-Identifier: AGPL-3.0-only

//! The rules: [`take`] judges a change against the state, and [`apply`]
//! puts a record of the journal into the state.
//!
//! `take` is pure. Its checks run in this order: the form, the device, the
//! number, the content, then the acts on a copy of the state. `apply` never
//! runs the rules: it does what the record says.
//!
//! Built now: the form and the device, and applying records of accounts,
//! keys, copies and handovers. The number, content and acts of a change
//! (packages D1 and A1), and expiry (package D3), panic with "not built
//! yet" until then.

use std::fmt;

use fileos_content::Contents;

use crate::entry::{Act, Change};
use crate::journal::{Record, SystemAct, What};
use crate::not_built;
use crate::outcome::{Effects, Extras, Refusal};
use crate::state::State;

/// How a change is judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// On the authority: the outcome is final.
    Judge,
    /// On a device, to show its own changes that wait for the authority.
    Optimistic,
}

/// What `take` needs besides the state and the change.
pub struct Ctx<'a> {
    /// The time of the authority, in milliseconds since 1970.
    pub now: u64,
    pub contents: &'a dyn Contents,
    pub mode: Mode,
}

impl fmt::Debug for Ctx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctx")
            .field("now", &self.now)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// Judges `change`: what it does, and the keys it needs, or why it is
/// refused. It changes nothing.
///
/// # Errors
///
/// The reason the change is refused.
///
/// # Panics
///
/// After the form and device checks, always, until packages D1 and A1 build
/// the number, content and act checks.
pub fn take(state: &State, change: &Change, ctx: &Ctx<'_>) -> Result<(Effects, Extras), Refusal> {
    let _ = ctx;
    // The form.
    let acts = change.open()?;
    if state.tree() != Some(change.header.tree) {
        return Err(Refusal::WrongTree);
    }
    if acts.is_empty() {
        return Err(Refusal::BadForm("a change has no acts".into()));
    }
    // The device. Acts on accounts need a device that the authority knows:
    // a new device or an invited person comes in through a record that the
    // authority writes (`SystemAct::Account`).
    let author = change.header.author;
    if state.device(&author).is_some() || acts.iter().any(|act| matches!(act, Act::Account(_))) {
        state.account_of(&author)?;
    } else {
        not_built("take: keys that are not devices, such as app keys (D1)");
    }
    not_built("take: the number, content and acts of a change (D1, A1)")
}

/// Puts `record` into the state. The caller checked the chain; the record
/// must come right after the newest one applied.
///
/// # Panics
///
/// For a record that takes acts on files, dirs, grants or groups, or that
/// expires versions: always, until packages D1 and D3 build them. Also for
/// a taken change that does not open: the journal is broken.
pub fn apply(state: &mut State, record: &Record) {
    debug_assert!(
        state.head.is_none_or(|(_, hash)| hash == record.prev),
        "the record does not follow the state"
    );
    match &record.what {
        What::Taken { change, extras, .. } => {
            let Ok(acts) = change.open() else {
                panic!("a taken change in the journal does not open");
            };
            for act in &acts {
                match act {
                    Act::Account(act) => state.apply_account(act),
                    _ => not_built("apply: acts on files, dirs, grants and groups (D1)"),
                }
            }
            for w in &extras.wraps {
                state.wraps.insert(w.to, w.clone());
            }
            state
                .numbers
                .insert(change.header.author, change.header.number);
        }
        What::Refused { author, number, .. } => {
            state.numbers.insert(*author, *number);
        }
        What::System { act, .. } => match act {
            SystemAct::Genesis {
                top,
                admin,
                name,
                home,
                device,
                label,
                authority,
            } => {
                state.tree = Some(record.hash());
                state.top = Some(*top);
                state.authority = Some(*authority);
                for act in [
                    crate::entry::AccountAct::Add {
                        account: *admin,
                        name: name.clone(),
                        home: *home,
                    },
                    crate::entry::AccountAct::Admin {
                        account: *admin,
                        on: true,
                    },
                    crate::entry::AccountAct::AddDevice {
                        account: *admin,
                        key: *device,
                        label: label.clone(),
                    },
                ] {
                    state.apply_account(&act);
                }
            }
            SystemAct::Account { act, .. } => state.apply_account(act),
            SystemAct::Expire { .. } => not_built("apply: expiry (D3)"),
            SystemAct::ReplicaAdded { key, trusted } => {
                state.replicas.insert(*key, *trusted);
            }
            SystemAct::Handover(handover) => state.authority = Some(handover.authority),
        },
    }
    state.head = Some((record.pos, record.hash()));
}
