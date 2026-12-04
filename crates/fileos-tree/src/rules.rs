// SPDX-License-Identifier: AGPL-3.0-only

//! The rules: [`take`] judges a change against the state, and [`apply`]
//! puts a record of the journal into the state.
//!
//! `take` is pure: no clock, no randomness and no I/O. Its checks run in
//! this order: the form, the device or key, the number, the `make`, the
//! content, then the acts, one by one, on a copy-on-write layer over the
//! state, so a later act sees what the earlier ones did. A change is taken
//! whole or refused whole.
//!
//! `apply` never runs the rules: it does what the record says, with the
//! same code that `take` runs after its checks (see `state::doing`). So
//! the state after `apply` is the state that `take` saw on its layer;
//! [`replays`] checks it.
//!
//! The checks of the acts are in parts: `files` (files, dirs, the trash,
//! policies and quotas), `access` (grants and groups) and `accounts`.
//! Expiry (package D3) is not built yet.

mod access;
mod accounts;
mod files;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fileos_content::content::{chunk_list, chunks};
use fileos_content::{Content, Contents};

use crate::entry::{Act, Change, Header, Id, Permission, Pos, Principal, Resource};
use crate::journal::{Record, SystemAct, What};
use crate::not_built;
use crate::outcome::{Effects, Extras, Lack, Refusal};
use crate::state::{Doing, Fx, State, Tx};

/// How a change is judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// On the authority: the outcome is final.
    Judge,
    /// On a device, to show its own changes that wait for the authority.
    /// The checks are the same; the outcome is not final.
    Optimistic,
}

/// What `take` needs besides the state and the change.
pub struct Ctx<'a> {
    /// The time of the authority, in milliseconds since 1970. It is the
    /// time of the record, and the time a node goes in the trash.
    pub now: u64,
    pub contents: &'a dyn Contents,
    pub mode: Mode,
    /// The place the record of the change gets when it is taken. Versions
    /// and dirs keep it.
    pub pos: Pos,
}

impl fmt::Debug for Ctx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctx")
            .field("now", &self.now)
            .field("mode", &self.mode)
            .field("pos", &self.pos)
            .finish_non_exhaustive()
    }
}

/// Judges `change`: what it does, or why it is refused. It changes
/// nothing, and it is pure.
///
/// The authority calls [`lacks`] first: a change after a gap in the
/// numbers of its key, or with content that is not here, waits and is not
/// judged. `take` refuses a number that is not one more than the last one
/// with [`Refusal::BadForm`].
///
/// The order of the checks:
///
/// 1. The form: the signature, the body, the tree, at least one act.
/// 2. The device or key: a device that the authority knows, is not taken
///    back and whose account is on; or a key that is not a device but has
///    a grant or is in a group (an app key). Acts on accounts need a
///    device.
/// 3. The number: one more than [`State::last_number`].
/// 4. The `make`: a `make` that is not [`Header::make_of`] the author and
///    number is a change signed again. It is taken only when the `make`
///    was first used by the same account (or the same key, for a key that
///    is not a device); else [`Refusal::IdTaken`], so no one takes IDs
///    that another account will make. Makes are kept only for changes
///    that made an ID, and only for [`MAKES_KEPT`](crate::state::MAKES_KEPT) records; after that a
///    change signed again is refused, and the device makes it again with
///    new IDs.
/// 5. The content: a single chunk is not too large, and a list of chunks
///    that is here is good.
/// 6. The acts, in order, each on what the ones before it did. An ID that
///    an act makes and that is in use already gives
///    [`Refusal::IdTaken`]. All the checks of access in the change share
///    one budget of steps and keep their answers until an act changes
///    grants, groups, accounts, devices or places; a change that needs more
///    steps is refused with [`Refusal::TooLarge`]. So the time of `take`
///    has an upper limit, whatever groups and grants others made.
///
/// The [`Extras`] are always empty: `take` has no randomness, so the
/// authority makes the new keys and wraps them (package D3).
///
/// # Errors
///
/// The reason the change is refused.
pub fn take(state: &State, change: &Change, ctx: &Ctx<'_>) -> Result<(Effects, Extras), Refusal> {
    let (acts, d) = judge_head(state, change, ctx)?;
    let (_, effects, _) = run(state, &d, &acts, true)?;
    Ok((effects, Extras::default()))
}

/// What must come before `change` can be judged.
///
/// It is the changes of its key before it (a gap in the numbers), or
/// content that `ctx.contents` does not have. `None` when nothing is
/// missing, or when the change is not good enough to wait for anything
/// ([`take`] refuses it).
pub fn lacks(state: &State, change: &Change, ctx: &Ctx<'_>) -> Option<Lack> {
    let acts = change.open().ok()?;
    if state.tree() != Some(change.header.tree) {
        return None;
    }
    let last = state.last_number(&change.header.author);
    if change.header.number > last.saturating_add(1) {
        return Some(Lack::Gap { expected: last + 1 });
    }
    let store = ctx.contents;
    let mut missing = BTreeSet::new();
    for c in contents(&acts) {
        if c.size == 0 && !c.chunks {
            continue;
        }
        if !c.chunks {
            if !store.has(c.hash) {
                missing.insert(c.hash);
            }
            continue;
        }
        match store.get(c.hash) {
            None => {
                missing.insert(c.hash);
            }
            Some(bytes) => {
                for (hash, _) in chunk_list(c, &bytes).unwrap_or_default() {
                    if !store.has(hash) {
                        missing.insert(hash);
                    }
                }
            }
        }
    }
    (!missing.is_empty()).then(|| Lack::Content(missing.into_iter().collect()))
}

/// The content that the acts name.
fn contents(acts: &[Act]) -> impl Iterator<Item = &Content> {
    acts.iter().filter_map(|act| match act {
        Act::Create {
            content: Some(c), ..
        }
        | Act::Write { content: c, .. } => Some(c),
        _ => None,
    })
}

/// The checks before the acts, and who does the change.
fn judge_head(state: &State, change: &Change, ctx: &Ctx<'_>) -> Result<(Vec<Act>, Doing), Refusal> {
    // The form.
    let acts = change.open()?;
    let header = &change.header;
    if state.tree() != Some(header.tree) {
        return Err(Refusal::WrongTree);
    }
    if acts.is_empty() {
        return Err(Refusal::BadForm("a change has no acts".into()));
    }
    // The device or key. Acts on accounts need a device that the authority
    // knows: a new device or an invited person comes in through a record
    // that the authority writes (`SystemAct::Account`).
    let author = header.author;
    let tx = Tx::new(state);
    if state.device(&author).is_some() || acts.iter().any(|act| matches!(act, Act::Account(_))) {
        state.account_of(&author)?;
    } else if !tx.known_key(author) {
        return Err(Refusal::UnknownDevice);
    }
    // The number.
    let last = state.last_number(&author);
    if header.number <= last {
        return Err(Refusal::BadForm(format!(
            "an old number: {} (the last was {last})",
            header.number
        )));
    }
    if header.number != last + 1 {
        return Err(Refusal::BadForm(format!(
            "a gap: {} after {last} (the authority asks `lacks` first)",
            header.number
        )));
    }
    // The make: no one takes the IDs of another account.
    let d = Doing::of(&tx, header, ctx.now, ctx.pos);
    if header.make != Header::make_of(author, header.number)
        && state.make_user(&header.make) != Some(d.giver)
    {
        return Err(Refusal::IdTaken);
    }
    // The content.
    for c in contents(&acts) {
        let bad = if c.chunks {
            ctx.contents
                .get(c.hash)
                .is_some_and(|bytes| chunk_list(c, &bytes).is_none())
        } else {
            chunks(c, ctx.contents).is_none()
        };
        if bad {
            return Err(Refusal::BadForm(format!("bad content {}", c.hash)));
        }
    }
    Ok((acts, d))
}

/// Runs the acts on a layer over `state`: with the checks when `judge`,
/// as [`take`] does, and with none, as [`apply`] does. Also says if the
/// change can change what someone may read.
fn run<'s>(
    state: &'s State,
    d: &Doing,
    acts: &[Act],
    judge: bool,
) -> Result<(Tx<'s>, Effects, bool), Refusal> {
    let mut tx = Tx::new(state);
    let mut fx = Fx::default();
    if judge {
        once(acts)?;
    }
    for (i, act) in acts.iter().enumerate() {
        let index = u32::try_from(i).map_err(|_too_many| Refusal::TooLarge)?;
        if judge {
            let checked = check(&tx, d, index, act);
            // A change whose checks need more than their steps is too
            // large, whatever a check said.
            if d.budget.spent() {
                return Err(Refusal::TooLarge);
            }
            checked?;
        }
        tx.exec(d, index, act, &mut fx);
        if changes_access(act) {
            d.budget.forget();
        }
    }
    let reads = fx.reads;
    let effects = fx.finish(&mut tx, d.pos, Some((d.make, d.giver)));
    Ok((tx, effects, reads))
}

/// Says if `act` can change what the grant engine answers: it changes
/// grants, groups, accounts, devices or the places of nodes. The other
/// acts only add nodes and versions, or change settings that access does
/// not look at, so the answers kept for the change stay good.
fn changes_access(act: &Act) -> bool {
    !matches!(
        act,
        Act::Create { .. }
            | Act::Write { .. }
            | Act::Ref { .. }
            | Act::Unref { .. }
            | Act::Resolve { .. }
            | Act::SetRetention { .. }
            | Act::SetPolicy { .. }
            | Act::SetQuota { .. }
    )
}

/// One place only: a change moves, deletes, restores or purges a node at
/// most once.
fn once(acts: &[Act]) -> Result<(), Refusal> {
    let mut count: BTreeMap<Id, u32> = BTreeMap::new();
    for act in acts {
        if let Act::Move { node, .. }
        | Act::Delete { node, .. }
        | Act::Restore { node, .. }
        | Act::Purge { node } = act
        {
            let n = count.entry(*node).or_default();
            *n += 1;
            if *n > 1 {
                return Err(Refusal::BadForm(format!(
                    "{node} is moved twice in one change: it has one place only"
                )));
            }
        }
    }
    Ok(())
}

fn check(tx: &Tx<'_>, d: &Doing, index: u32, act: &Act) -> Result<(), Refusal> {
    match act {
        Act::Give { .. } | Act::Take { .. } | Act::Group { .. } => access::check(tx, d, index, act),
        Act::Account(act) => accounts::check(tx, d, act),
        _ => files::check(tx, d, index, act),
    }
}

/// Refuses unless the author of the change holds `permission` on `on`.
fn need(tx: &Tx<'_>, d: &Doing, permission: Permission, on: Resource) -> Result<(), Refusal> {
    let target = tx.target(&on);
    if tx.holds_in(&d.budget, Principal::Key(d.author), permission, &target) {
        Ok(())
    } else {
        Err(Refusal::Denied {
            permission,
            on: target.id(),
        })
    }
}

/// Refuses an ID that is in use already.
fn fresh(tx: &Tx<'_>, id: Id) -> Result<(), Refusal> {
    if tx.node(&id).is_some()
        || tx.grant(&id).is_some()
        || tx.group(&id).is_some()
        || tx.account(&id).is_some()
        || tx.app_password(&id).is_some()
    {
        return Err(Refusal::IdTaken);
    }
    Ok(())
}

/// Puts `record` into the state. The caller checked the chain; the record
/// must come right after the newest one applied.
///
/// # Panics
///
/// For a record that expires versions: always, until package D3 builds
/// it. Also for a taken change that does not open: the journal is broken.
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
            let d = Doing::of(&Tx::new(state), &change.header, record.time, record.pos);
            let Ok((tx, _, reads)) = run(state, &d, &acts, false) else {
                unreachable!("acts with no checks are not refused");
            };
            let layers = tx.into_layers();
            state.absorb(layers);
            after_change(state, change, extras);
            if reads {
                state.cache.clear();
            }
        }
        What::Refused { author, number, .. } => {
            state.numbers.insert(*author, *number);
        }
        What::System { act, .. } => system(state, act, record),
    }
    state.head = Some((record.pos, record.hash()));
}

/// What a taken change leaves besides its acts: the keys the authority
/// made, and the number of the author.
fn after_change(state: &mut State, change: &Change, extras: &Extras) {
    for w in &extras.wraps {
        state.wraps.insert(w.to, w.clone());
    }
    state
        .numbers
        .insert(change.header.author, change.header.number);
}

fn system(state: &mut State, act: &SystemAct, record: &Record) {
    let mut fx = Fx::default();
    match act {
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
            state.authority = Some(*authority);
            let mut tx = Tx::new(state);
            tx.make_top(*top);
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
                    proof: None,
                },
            ] {
                tx.account_act(&act, &mut fx);
            }
            fx.finish(&mut tx, record.pos, None);
            let layers = tx.into_layers();
            state.absorb(layers);
        }
        SystemAct::Account { act, .. } => {
            let mut tx = Tx::new(state);
            tx.account_act(act, &mut fx);
            fx.finish(&mut tx, record.pos, None);
            let layers = tx.into_layers();
            state.absorb(layers);
        }
        SystemAct::Expire { .. } => not_built("apply: expiry (D3)"),
        SystemAct::ReplicaAdded { key, trusted } => {
            state.replicas.insert(*key, *trusted);
        }
        SystemAct::Handover(handover) => state.authority = Some(handover.authority),
    }
    state.cache.clear();
}

/// Checks that `record`, a taken change, does to `state` what [`take`]
/// says.
///
/// `take` on `state` with the time and place of the record takes it
/// with the same effects, and the state on its layer is the state that
/// [`apply`] makes. Records of other kinds are not checked (`true`).
///
/// It is for tests, and for debug checks on the authority. It copies the
/// state, so it is slow.
pub fn replays(state: &State, record: &Record, contents: &dyn Contents) -> bool {
    let What::Taken {
        change,
        effects,
        extras,
    } = &record.what
    else {
        return true;
    };
    let ctx = Ctx {
        now: record.time,
        contents,
        mode: Mode::Judge,
        pos: record.pos,
    };
    let Ok((acts, d)) = judge_head(state, change, &ctx) else {
        return false;
    };
    let Ok((tx, again, _)) = run(state, &d, &acts, true) else {
        return false;
    };
    if &again != effects {
        return false;
    }
    let layers = tx.into_layers();
    let mut layered = state.clone();
    layered.absorb(layers);
    after_change(&mut layered, change, extras);
    layered.head = Some((record.pos, record.hash()));
    let mut applied = state.clone();
    apply(&mut applied, record);
    layered == applied
}
