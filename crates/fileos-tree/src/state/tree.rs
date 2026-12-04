// SPDX-License-Identifier: AGPL-3.0-only

//! The tree: where each file and dir is, names in dirs, the trash, and the
//! policies that dirs give to what is under them.

use std::collections::BTreeSet;

use super::layer::Tx;
use super::{Child, DEPTH_MAX};
use crate::entry::{Conflicts, FileKind, Id, IfExists, NameTaken, Retention, good_name, name_key};

/// The name in Unicode NFC: the form names are kept in.
pub(crate) fn nfc(name: &str) -> String {
    icu_normalizer::ComposingNormalizerBorrowed::new_nfc()
        .normalize(name)
        .into_owned()
}

/// The most names tried for a free name, as "a (2).txt".
const FREE_TRIES: u32 = 1000;

/// What happens to a name in a dir.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Choice {
    /// The name is free (it may be a new name the policy picked).
    Free(String),
    /// The name is taken by this entry, which is put away first.
    Replace(Child),
    /// The name is taken, and the change is refused.
    Taken,
}

impl Tx<'_> {
    /// The dirs above `id`, its own dir first and the top dir last. A node
    /// in the trash keeps the place it had, so it has dirs above it too.
    pub(crate) fn above(&self, id: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        let mut at = *id;
        while let Some((dir, _)) = self.node(&at).and_then(|n| n.place.as_ref()) {
            if out.len() > DEPTH_MAX || *dir == *id {
                break;
            }
            out.push(*dir);
            at = *dir;
        }
        out
    }

    /// The node in the trash that holds `id`: itself, or the nearest dir
    /// above it that is in the trash.
    pub(crate) fn trashed_item(&self, id: &Id) -> Option<Id> {
        if self.node(id)?.trashed.is_some() {
            return Some(*id);
        }
        self.above(id)
            .into_iter()
            .find(|d| self.node(d).is_some_and(|n| n.trashed.is_some()))
    }

    pub(crate) fn in_trash(&self, id: &Id) -> bool {
        self.trashed_item(id).is_some()
    }

    /// Says if `id` is in the tree: it is there, not in the trash, and the
    /// top dir is above it.
    pub(crate) fn in_tree(&self, id: &Id) -> bool {
        let Some(top) = self.top else {
            return false;
        };
        if self.node(id).is_none() {
            return false;
        }
        if *id == top {
            return true;
        }
        !self.in_trash(id) && self.above(id).last() == Some(&top)
    }

    /// Where `id` is in the tree, or `None` when it is not in the tree.
    pub(crate) fn visible_place(&self, id: &Id) -> Option<(Id, String)> {
        if !self.in_tree(id) {
            return None;
        }
        self.node(id)?.place.clone()
    }

    pub(crate) fn is_dir(&self, id: &Id) -> bool {
        self.node(id).is_some_and(|n| n.kind == FileKind::Dir)
    }

    /// The entry with this name in `dir`, by the name rule.
    pub(crate) fn child_named(&self, dir: Id, name: &str) -> Option<&Child> {
        self.name_entry(&(dir, name_key(name)))
    }

    /// Says if `dir` has anything in it: places, references, or nodes in
    /// the trash whose place is in it.
    pub(crate) fn has_children(&self, dir: Id) -> bool {
        self.entries(dir).next().is_some()
            || self.trash_items().any(|(id, _)| {
                self.node(&id).and_then(|n| n.place.as_ref()).map(|p| p.0) == Some(dir)
            })
    }

    /// The nodes whose place is in `dir` and that are not in the trash
    /// themselves.
    pub(crate) fn placed_in(&self, dir: Id) -> impl Iterator<Item = Id> + '_ {
        self.entries(dir)
            .filter(|(_, c)| c.place)
            .map(|(_, c)| c.id)
    }

    /// `dir` and everything placed under it, `dir` first, in the order of
    /// the name keys.
    pub(crate) fn walk(&self, dir: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        if self.node(dir).is_none() {
            return out;
        }
        let mut stack = vec![*dir];
        while let Some(at) = stack.pop() {
            out.push(at);
            let mut under: Vec<Id> = self.placed_in(at).collect();
            under.reverse();
            stack.extend(under);
        }
        out
    }

    /// The most levels of dirs under `dir` (0 when it has no dirs in it).
    pub(crate) fn height(&self, dir: &Id) -> usize {
        let mut most = 0;
        let mut stack = vec![(*dir, 0_usize)];
        while let Some((at, level)) = stack.pop() {
            most = most.max(level);
            if level > DEPTH_MAX {
                continue;
            }
            for child in self.placed_in(at) {
                if self.is_dir(&child) {
                    stack.push((child, level + 1));
                }
            }
        }
        most
    }

    /// The path of `id` from the top dir, by places: `None` when it is not
    /// in the tree.
    pub(crate) fn path(&self, id: &Id) -> Option<Vec<String>> {
        if !self.in_tree(id) {
            return None;
        }
        let mut parts = Vec::new();
        let mut at = *id;
        while let Some((dir, name)) = self.node(&at)?.place.as_ref() {
            parts.push(name.clone());
            at = *dir;
            if parts.len() > DEPTH_MAX + 1 {
                return None;
            }
        }
        parts.reverse();
        Some(parts)
    }

    /// The node that `dir` takes its policies from: `dir`, or the nearest
    /// dir above it.
    fn rules_from(&self, node: &Id) -> impl Iterator<Item = Id> + use<> {
        let mut dirs = Vec::new();
        if self.is_dir(node) {
            dirs.push(*node);
        }
        dirs.extend(self.above(node));
        dirs.into_iter()
    }

    /// The conflict policy for `node`: the one set on it (a dir) or on the
    /// nearest dir above it, or the default.
    pub(crate) fn policy(&self, node: &Id) -> Conflicts {
        self.rules_from(node)
            .find_map(|d| self.policy_set(&d).copied())
            .unwrap_or_default()
    }

    /// The retention for `node`, found as [`Tx::policy`] is.
    pub(crate) fn retention_for(&self, node: &Id) -> Retention {
        self.rules_from(node)
            .find_map(|d| self.retention_set(&d).copied())
            .unwrap_or_default()
    }

    /// A name like `name` that is free in `dir`: "photo (2).jpg", then
    /// "photo (3).jpg", and so on.
    pub(crate) fn free_name(&self, dir: Id, name: &str) -> Option<String> {
        let (stem, ext) = match name.rfind('.') {
            Some(at) if at > 0 => name.split_at(at),
            _ => (name, ""),
        };
        (2..=FREE_TRIES).find_map(|n| {
            let candidate = format!("{stem} ({n}){ext}");
            (good_name(&candidate) && self.child_named(dir, &candidate).is_none())
                .then_some(candidate)
        })
    }

    /// What happens to `name` in `dir`, for a node that comes in
    /// (`moving`: a node that is already there may keep its own name).
    pub(crate) fn name_choice(
        &self,
        dir: Id,
        name: &str,
        if_exists: IfExists,
        moving: Option<Id>,
    ) -> Choice {
        let Some(taken) = self.child_named(dir, name) else {
            return Choice::Free(name.to_string());
        };
        if taken.place && Some(taken.id) == moving {
            return Choice::Free(name.to_string());
        }
        match if_exists {
            IfExists::Fail => Choice::Taken,
            IfExists::Replace => Choice::Replace(taken.clone()),
            IfExists::Rename => match self.policy(&dir).name_taken {
                NameTaken::Refuse => Choice::Taken,
                NameTaken::Rename => self
                    .free_name(dir, name)
                    .map_or(Choice::Taken, Choice::Free),
            },
        }
    }

    /// The nodes under `node` that go when it is deleted for good: what is
    /// placed under it, and what is in the trash with a place under it.
    pub(crate) fn subtree_for_purge(&self, node: &Id) -> Vec<Id> {
        let mut seen: BTreeSet<Id> = BTreeSet::new();
        let mut out = Vec::new();
        let mut todo = vec![*node];
        while let Some(at) = todo.pop() {
            for id in self.walk(&at) {
                if seen.insert(id) {
                    out.push(id);
                }
            }
            // Nodes put in the trash on their own, from a dir that goes now.
            for (id, _) in self.trash_items() {
                if !seen.contains(&id)
                    && self
                        .node(&id)
                        .and_then(|n| n.place.as_ref())
                        .is_some_and(|(d, _)| seen.contains(d))
                {
                    todo.push(id);
                }
            }
        }
        out
    }
}
