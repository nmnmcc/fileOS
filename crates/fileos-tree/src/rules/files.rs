// SPDX-License-Identifier: AGPL-3.0-only

//! The checks of acts on files and dirs, the trash, policies and quotas.
//!
//! - Names are good and unique in a dir by the name rule; a name that is
//!   taken is handled by [`IfExists`] and the dir's policy.
//! - A dir never goes under itself, the top dir does not move, and dirs
//!   are at most [`DEPTH_MAX`] deep.
//! - A move needs `files.change` on the node, `files.delete` in the dir it
//!   is in now and `files.create` in the new dir; a rename in one dir needs
//!   `files.change` only. `files.delete` alone is not enough. So someone
//!   who may only change a file cannot take it out of the dir of its owner.
//!   The `from` of a move or a delete is only for people: the dir the node
//!   is in now is checked, and the last move wins.
//! - A write to a file in the trash brings it back only when the file was
//!   put in the trash itself. A file in a dir that is in the trash is not
//!   brought back by a write: the dir comes back with a `Restore`, which
//!   needs its own permissions.
//! - A node in the trash keeps its place, so the grants on the dirs it was
//!   in still count for it (unlike in `fileos-dir`, where only grants on
//!   the node itself counted): who could read it there can still read it,
//!   and who could delete it there can bring it back.
//! - Quotas hold on create, write, and a move in. What a device makes
//!   counts for its account; what a key that is not a device makes counts
//!   for the account that owns the dir it is made in.
//! - A write or delete from an old version follows the dir's policy.

use std::collections::BTreeSet;

use super::{fresh, need};
use crate::entry::{
    Act, DeleteStale, FileKind, Id, IfExists, Permission, Resource, StaleWrite, VersionId,
    WriteToTrashed, good_name,
};
use crate::outcome::Refusal;
use crate::state::{Child, Choice, DEPTH_MAX, Doing, Tx, nfc};

pub(super) fn check(tx: &Tx<'_>, d: &Doing, index: u32, act: &Act) -> Result<(), Refusal> {
    match act {
        Act::Create {
            kind,
            dir,
            name,
            content,
            if_exists,
        } => {
            let name = good(name)?;
            live_dir(tx, *dir)?;
            if *kind == FileKind::Dir && content.is_some() {
                return Err(Refusal::BadForm("a dir with content".into()));
            }
            need(tx, d, Permission::FilesCreate, Resource::Node(*dir))?;
            fresh(tx, d.id(index))?;
            if tx.above(dir).len() + 1 > DEPTH_MAX {
                return Err(Refusal::TooDeep);
            }
            name_free(tx, d, *dir, &name, *if_exists, None, Some(*kind))?;
            if let Some(c) = content {
                let mut dirs = vec![*dir];
                dirs.extend(tx.above(dir));
                quota(tx, &dirs, tx.payer(d, *dir), c.size)?;
            }
            Ok(())
        }
        Act::Write {
            file,
            base,
            content,
        } => {
            let node = tx.node(file).ok_or(Refusal::NotThere { id: *file })?;
            if node.kind == FileKind::Dir {
                return Err(Refusal::IsADir);
            }
            need(tx, d, Permission::FilesChange, Resource::Node(*file))?;
            let id = d.id(index);
            fresh(tx, id)?;
            if node.versions.iter().any(|v| v.id == id) {
                return Err(Refusal::IdTaken);
            }
            let policy = tx.policy(file);
            if let Some(item) = tx.trashed_item(file) {
                // Only the file itself comes back. A write does not bring
                // back a whole dir: that is a `Restore`, which needs
                // `files.delete` on the dir and `files.create` where it goes.
                if policy.write_to_trashed == WriteToTrashed::KeepInTrash || item != *file {
                    return Err(Refusal::NotThere { id: *file });
                }
                restorable(tx, item, None)?;
            }
            if !from_head(&node.heads, *base) && policy.stale_write == StaleWrite::Refuse {
                return Err(Refusal::ChangedSinceSeen {
                    file: *file,
                    now: node.heads.clone(),
                });
            }
            let mut dirs = vec![*file];
            dirs.extend(tx.above(file));
            quota(tx, &dirs, node.owner, content.size)
        }
        Act::Move {
            node,
            to,
            name,
            if_exists,
            ..
        } => {
            let n = tx.node(node).ok_or(Refusal::NotThere { id: *node })?;
            if tx.top == Some(*node) {
                return Err(Refusal::TopDir);
            }
            if tx.in_trash(node) {
                return Err(Refusal::NotThere { id: *node });
            }
            let name = good(name)?;
            live_dir(tx, *to)?;
            no_cycle(tx, *node, *to)?;
            need(tx, d, Permission::FilesChange, Resource::Node(*node))?;
            // The dir the node is in now, not the `from` of the act.
            let from = n.place.as_ref().map(|p| p.0);
            if from != Some(*to) {
                if let Some(from) = from {
                    need(tx, d, Permission::FilesDelete, Resource::Node(from))?;
                }
                need(tx, d, Permission::FilesCreate, Resource::Node(*to))?;
            }
            not_too_deep(tx, *node, *to)?;
            name_free(tx, d, *to, &name, *if_exists, Some(*node), Some(n.kind))?;
            moved_in(tx, *node, from, *to)
        }
        Act::Ref { dir, child, name } => {
            let name = good(name)?;
            live_dir(tx, *dir)?;
            let c = tx.node(child).ok_or(Refusal::NotThere { id: *child })?;
            need(tx, d, Permission::FilesCreate, Resource::Node(*dir))?;
            // A reference gives nothing, so it needs a read of the child.
            need(tx, d, Permission::FilesRead, Resource::Node(*child))?;
            if c.refs.contains_key(dir) {
                return Err(Refusal::BadForm(format!(
                    "{child} is shown in {dir} already"
                )));
            }
            name_free(tx, d, *dir, &name, IfExists::Rename, None, None)
        }
        Act::Unref { dir, child } => {
            if !tx.node(child).is_some_and(|c| c.refs.contains_key(dir)) {
                return Err(Refusal::NotThere { id: *child });
            }
            need(tx, d, Permission::FilesDelete, Resource::Node(*dir))
        }
        Act::Delete { node, base, .. } => {
            let n = tx.node(node).ok_or(Refusal::NotThere { id: *node })?;
            if tx.top == Some(*node) {
                return Err(Refusal::TopDir);
            }
            if tx.in_trash(node) {
                return Err(Refusal::NotThere { id: *node });
            }
            need(tx, d, Permission::FilesDelete, Resource::Node(*node))?;
            match n.kind {
                FileKind::Dir if base.is_some() => {
                    Err(Refusal::BadForm("a delete of a dir with a version".into()))
                }
                FileKind::File
                    if !from_head(&n.heads, *base)
                        && tx.policy(node).delete_stale == DeleteStale::Refuse =>
                {
                    Err(Refusal::ChangedSinceSeen {
                        file: *node,
                        now: n.heads.clone(),
                    })
                }
                _ => Ok(()),
            }
        }
        Act::Restore { node, to } => {
            tx.node(node).ok_or(Refusal::NotThere { id: *node })?;
            need(tx, d, Permission::FilesDelete, Resource::Node(*node))?;
            let dest = restorable(tx, *node, *to)?;
            need(tx, d, Permission::FilesCreate, Resource::Node(dest))
        }
        Act::Purge { node } => {
            tx.node(node).ok_or(Refusal::NotThere { id: *node })?;
            if !tx.in_trash(node) {
                return Err(Refusal::NotThere { id: *node });
            }
            need(tx, d, Permission::FilesDelete, Resource::Node(*node))
        }
        Act::Resolve { file, keep } => {
            let n = tx.node(file).ok_or(Refusal::NotThere { id: *file })?;
            if n.kind == FileKind::Dir {
                return Err(Refusal::IsADir);
            }
            if !n.heads.contains(keep) {
                return Err(Refusal::NotThere { id: *keep });
            }
            need(tx, d, Permission::FilesChange, Resource::Node(*file))
        }
        Act::SetRetention { dir, .. } | Act::SetPolicy { dir, .. } => {
            let n = tx.node(dir).ok_or(Refusal::NotThere { id: *dir })?;
            if n.kind != FileKind::Dir {
                return Err(Refusal::NotADir);
            }
            need(tx, d, Permission::RulesSet, Resource::Node(*dir))
        }
        Act::SetQuota { on, .. } => {
            let id = match on {
                Resource::Node(id) => {
                    let n = tx.node(id).ok_or(Refusal::NotThere { id: *id })?;
                    if n.kind != FileKind::Dir {
                        return Err(Refusal::NotADir);
                    }
                    *id
                }
                Resource::Account(id) => {
                    tx.account(id).ok_or(Refusal::NotThere { id: *id })?;
                    *id
                }
                Resource::Group(_) => {
                    return Err(Refusal::BadForm("a quota is on a dir or an account".into()));
                }
            };
            if !tx.is_admin(crate::entry::Principal::Key(d.author)) {
                return Err(Refusal::Denied {
                    permission: Permission::RulesSet,
                    on: id,
                });
            }
            Ok(())
        }
        Act::Give { .. } | Act::Take { .. } | Act::Group { .. } | Act::Account(_) => Ok(()),
    }
}

/// The name in NFC, when it is a good name.
fn good(name: &str) -> Result<String, Refusal> {
    let name = nfc(name);
    if good_name(&name) {
        Ok(name)
    } else {
        Err(Refusal::BadName)
    }
}

/// Says if a write or delete from `base` is from a newest version.
fn from_head(heads: &[VersionId], base: Option<VersionId>) -> bool {
    match base {
        Some(b) => heads.contains(&b),
        None => heads.is_empty(),
    }
}

/// Refuses unless `dir` is a dir in the tree.
fn live_dir(tx: &Tx<'_>, dir: Id) -> Result<(), Refusal> {
    let n = tx.node(&dir).ok_or(Refusal::NotThere { id: dir })?;
    if n.kind != FileKind::Dir {
        return Err(Refusal::NotADir);
    }
    if tx.in_trash(&dir) {
        return Err(Refusal::NotThere { id: dir });
    }
    Ok(())
}

/// Refuses to put a dir under itself.
fn no_cycle(tx: &Tx<'_>, node: Id, to: Id) -> Result<(), Refusal> {
    if tx.is_dir(&node) && (node == to || tx.above(&to).contains(&node)) {
        return Err(Refusal::Cycle {
            dir: to,
            child: node,
        });
    }
    Ok(())
}

/// Refuses a move of `node` into `to` that puts something under it too
/// deep.
fn not_too_deep(tx: &Tx<'_>, node: Id, to: Id) -> Result<(), Refusal> {
    let depth = tx.above(&to).len() + 1;
    if depth > tx.above(&node).len() && depth + tx.height(&node) > DEPTH_MAX {
        return Err(Refusal::TooDeep);
    }
    Ok(())
}

/// Refuses a name that is taken, as `if_exists` and the dir's policy say.
fn name_free(
    tx: &Tx<'_>,
    d: &Doing,
    dir: Id,
    name: &str,
    if_exists: IfExists,
    moving: Option<Id>,
    kind: Option<FileKind>,
) -> Result<(), Refusal> {
    match tx.name_choice(dir, name, if_exists, moving) {
        Choice::Free(_) => Ok(()),
        Choice::Taken => Err(Refusal::NameTaken {
            dir,
            name: name.to_string(),
        }),
        Choice::Replace(old) => replaceable(tx, d, dir, &old, kind),
    }
}

/// Refuses to put away what has a name, for [`IfExists::Replace`]: as
/// `rename` does on Unix, a file does not take the place of a dir, a dir
/// does not take the place of a file, and a dir takes the place of an
/// empty dir only.
fn replaceable(
    tx: &Tx<'_>,
    d: &Doing,
    dir: Id,
    old: &Child,
    kind: Option<FileKind>,
) -> Result<(), Refusal> {
    if !old.place {
        return need(tx, d, Permission::FilesDelete, Resource::Node(dir));
    }
    let old_kind = tx.node(&old.id).map(|n| n.kind);
    match (kind, old_kind) {
        (Some(FileKind::File), Some(FileKind::Dir)) => return Err(Refusal::IsADir),
        (Some(FileKind::Dir), Some(FileKind::File)) => return Err(Refusal::NotADir),
        (Some(FileKind::Dir), Some(FileKind::Dir)) if tx.has_children(old.id) => {
            return Err(Refusal::NotEmpty);
        }
        _ => {}
    }
    need(tx, d, Permission::FilesDelete, Resource::Node(old.id))
}

/// Refuses unless `node` can come out of the trash, to `to` or to its old
/// dir. Gives the dir it goes to.
fn restorable(tx: &Tx<'_>, node: Id, to: Option<Id>) -> Result<Id, Refusal> {
    let n = tx.node(&node).ok_or(Refusal::NotThere { id: node })?;
    // With no `to`, only what was put in the trash itself goes back to its
    // dir; with `to`, anything in the trash can come out.
    let in_trash = if to.is_none() {
        n.trashed.is_some()
    } else {
        tx.in_trash(&node)
    };
    if !in_trash {
        return Err(Refusal::NotThere { id: node });
    }
    let (old, name) = n.place.clone().ok_or(Refusal::NotThere { id: node })?;
    let dest = to.unwrap_or(old);
    live_dir(tx, dest)?;
    no_cycle(tx, node, dest)?;
    not_too_deep(tx, node, dest)?;
    if tx.name_choice(dest, &name, IfExists::Rename, Some(node)) == Choice::Taken {
        return Err(Refusal::NameTaken { dir: dest, name });
    }
    moved_in(tx, node, Some(old), dest)?;
    Ok(dest)
}

/// Refuses a move of `node` from `from` to `to` that a quota on a dir it
/// comes into does not hold.
fn moved_in(tx: &Tx<'_>, node: Id, from: Option<Id>, to: Id) -> Result<(), Refusal> {
    if from == Some(to) {
        return Ok(());
    }
    let bytes = tx.node(&node).map_or(0, |n| n.bytes);
    let mut old: BTreeSet<Id> = BTreeSet::new();
    if let Some(from) = from {
        old.insert(from);
        old.extend(tx.above(&from));
    }
    let mut dirs = vec![to];
    dirs.extend(tx.above(&to));
    dirs.retain(|d| !old.contains(d));
    quota(tx, &dirs, None, bytes)
}

/// Refuses `add` more bytes in `dirs` and for `account` over a quota.
fn quota(tx: &Tx<'_>, dirs: &[Id], account: Option<Id>, add: u64) -> Result<(), Refusal> {
    if add == 0 {
        return Ok(());
    }
    let over = |on: Resource, used: u64| match tx.quota(&on) {
        Some(&limit) if used.saturating_add(add) > limit => {
            Err(Refusal::QuotaFull { on, used, limit })
        }
        _ => Ok(()),
    };
    for dir in dirs {
        over(Resource::Node(*dir), tx.node(dir).map_or(0, |n| n.bytes))?;
    }
    if let Some(a) = account {
        over(
            Resource::Account(a),
            tx.account_used(&a).copied().unwrap_or(0),
        )?;
    }
    Ok(())
}
