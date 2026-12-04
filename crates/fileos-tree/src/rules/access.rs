// SPDX-License-Identifier: AGPL-3.0-only

//! The checks of grants and groups.
//!
//! - A grant is given only by one who holds `access.give` on what it is on,
//!   and an allow gives only permissions the giver holds: the same or less.
//! - The giver can always take back what it gave; anyone else needs
//!   `access.take`.
//! - A group is made by one who acts as its owner. Its owner, or an admin,
//!   sets its members and owner. Owners do not make a loop. A group has at
//!   most [`MEMBERS_MAX`] members.

use super::{fresh, need};
use crate::entry::{Act, Effect, Id, Permission, Principal, Resource};
use crate::outcome::Refusal;
use crate::state::{DEPTH, Doing, MEMBERS_MAX, Tx};

pub(super) fn check(tx: &Tx<'_>, d: &Doing, index: u32, act: &Act) -> Result<(), Refusal> {
    let me = Principal::Key(d.author);
    match act {
        Act::Give {
            to,
            on,
            permissions,
            effect,
        } => {
            if permissions.is_empty() {
                return Err(Refusal::BadForm("a grant with no permissions".into()));
            }
            match on {
                Resource::Node(id) => {
                    tx.node(id).ok_or(Refusal::NotThere { id: *id })?;
                    if permissions.contains(&Permission::Member) {
                        return Err(Refusal::BadForm("member is a permission on a group".into()));
                    }
                }
                Resource::Group(id) => {
                    tx.group(id).ok_or(Refusal::NotThere { id: *id })?;
                }
                Resource::Account(_) => {
                    return Err(Refusal::BadForm(
                        "a grant is on a file, a dir or a group".into(),
                    ));
                }
            }
            exists(tx, *to)?;
            fresh(tx, d.id(index))?;
            need(tx, d, Permission::AccessGive, *on)?;
            if *effect == Effect::Allow {
                // Give only what you have: the same or less.
                for permission in permissions {
                    need(tx, d, *permission, *on)?;
                }
            }
            Ok(())
        }
        Act::Take { grant } => {
            let g = tx.grant(grant).ok_or(Refusal::NotThere { id: *grant })?;
            // The giver can always take back what it gave.
            if !tx.acts_as_in(&d.budget, me, g.giver) {
                need(tx, d, Permission::AccessTake, g.on)?;
            }
            Ok(())
        }
        Act::Group {
            group,
            members,
            owner,
        } => {
            if members.len() > MEMBERS_MAX {
                return Err(Refusal::BadForm(format!(
                    "a group has at most {MEMBERS_MAX} members"
                )));
            }
            let denied = Refusal::Denied {
                permission: Permission::AccessGive,
                on: *group,
            };
            if let Some(old) = tx.group(group) {
                if !tx.acts_as_in(&d.budget, me, old.owner) && !tx.is_admin(me) {
                    return Err(denied);
                }
            } else {
                if *group != d.id(index) {
                    return Err(Refusal::NotThere { id: *group });
                }
                fresh(tx, *group)?;
                // You make groups that you own, or that a group you are in
                // owns.
                if !tx.acts_as_in(&d.budget, me, *owner) && !tx.is_admin(me) {
                    return Err(denied);
                }
            }
            if *owner != Principal::Group(*group) {
                exists(tx, *owner)?;
            }
            no_owner_loop(tx, *group, *owner)?;
            for m in members {
                if *m != Principal::Group(*group) {
                    exists(tx, *m)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Refuses an account or group that is not there. Any key is there.
fn exists(tx: &Tx<'_>, who: Principal) -> Result<(), Refusal> {
    match who {
        Principal::Account(id) if tx.account(&id).is_none() => Err(Refusal::NotThere { id }),
        Principal::Group(id) if tx.group(&id).is_none() => Err(Refusal::NotThere { id }),
        _ => Ok(()),
    }
}

/// Refuses an owner of `group` that is `group`, or owned by it, on the
/// way up.
fn no_owner_loop(tx: &Tx<'_>, group: Id, owner: Principal) -> Result<(), Refusal> {
    let mut at = owner;
    for _ in 0..=DEPTH {
        let Principal::Group(g) = at else {
            return Ok(());
        };
        if g == group {
            return Err(Refusal::BadForm("the owners of groups make a loop".into()));
        }
        let Some(next) = tx.group(&g) else {
            return Ok(());
        };
        at = next.owner;
    }
    Err(Refusal::BadForm("the owners of groups go too deep".into()))
}
