// SPDX-License-Identifier: AGPL-3.0-only

//! The tree rule: which places of files and dirs take effect.
//!
//! A file or dir has exactly one parent. With no ordering node, two devices can move
//! one dir to two places at the same time, or move A into B while another
//! moves B into A. So the live places are taken in the order of their act
//! IDs, and a place takes effect only when its child has no parent yet and
//! it makes no cycle with the places kept before it. A dir that has live
//! places but none that takes effect is placed in the top dir, so it never
//! goes to the trash by accident.
//!
//! The rule uses only the set of links, never a clock, so every node gets
//! the same tree from the same causal graph. The idea of a fixed order for
//! moves comes from Kleppmann and others, "A highly-available move operation
//! for replicated trees"; act IDs take the place of their timestamps.

use std::collections::{BTreeMap, BTreeSet};

use crate::entry::Id;

/// The dirs of a log and their parents, at one point in the causal graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Tree {
    top: Option<Id>,
    /// The parent of each dir that has one.
    parent: BTreeMap<Id, Id>,
    /// The child dirs of each dir, in the order of their IDs.
    dirs: BTreeMap<Id, Vec<Id>>,
    /// The files in each dir, in the order of their IDs.
    files: BTreeMap<Id, Vec<Id>>,
    /// The dirs that a chain of parents leads to from the top dir, with the
    /// top dir itself.
    inside: BTreeSet<Id>,
}

impl Tree {
    /// The tree that the live places `links` make, as (the ID of the act,
    /// the dir, the child). The children in `files` are files.
    pub(super) fn build(top: Id, mut links: Vec<(Id, Id, Id)>, files: &BTreeSet<Id>) -> Self {
        links.sort();
        let mut parent: BTreeMap<Id, Id> = BTreeMap::new();
        let mut linked = BTreeSet::new();
        for (_, dir, child) in links {
            // The top dir never has a parent in its own log.
            if child == top {
                continue;
            }
            linked.insert(child);
            if parent.contains_key(&child) || above(&parent, dir).any(|d| d == child) {
                continue;
            }
            parent.insert(child, dir);
        }
        // Dirs whose links all lost (moves at the same time that would make
        // a loop) go into the top dir.
        for dir in linked {
            parent.entry(dir).or_insert(top);
        }
        let mut dirs: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        let mut in_dirs: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for (child, dir) in &parent {
            if files.contains(child) {
                in_dirs.entry(*dir).or_default().push(*child);
            } else {
                dirs.entry(*dir).or_default().push(*child);
            }
        }
        let mut inside = BTreeSet::from([top]);
        let mut stack = vec![top];
        while let Some(dir) = stack.pop() {
            for child in dirs.get(&dir).into_iter().flatten() {
                if inside.insert(*child) {
                    stack.push(*child);
                }
            }
            inside.extend(in_dirs.get(&dir).into_iter().flatten().copied());
        }
        Self {
            top: Some(top),
            parent,
            dirs,
            files: in_dirs,
            inside,
        }
    }

    /// The parent of a dir, if it has one.
    pub(super) fn parent(&self, dir: Id) -> Option<Id> {
        self.parent.get(&dir).copied()
    }

    /// The dirs whose parent is `dir`.
    pub(super) fn child_dirs(&self, dir: Id) -> &[Id] {
        self.dirs.get(&dir).map_or(&[], Vec::as_slice)
    }

    /// The files whose parent is `dir`.
    pub(super) fn child_files(&self, dir: Id) -> &[Id] {
        self.files.get(&dir).map_or(&[], Vec::as_slice)
    }

    /// Says if a file or dir is the top dir or under it.
    pub(super) fn contains(&self, dir: Id) -> bool {
        self.inside.contains(&dir)
    }

    /// `dir`, and each dir above it, up to the top dir or to a dir in the
    /// trash with no parent.
    pub(super) fn above(&self, dir: Id) -> impl Iterator<Item = Id> + '_ {
        above(&self.parent, dir)
    }

    /// Every dir in the tree, each after its parent, from the top dir.
    pub(super) fn top_down(&self) -> Vec<Id> {
        let Some(top) = self.top else {
            return Vec::new();
        };
        let mut out = vec![top];
        let mut i = 0;
        while let Some(dir) = out.get(i).copied() {
            out.extend_from_slice(self.child_dirs(dir));
            i += 1;
        }
        out
    }
}

/// `dir` and the dirs above it in `parent`, which has no cycle.
fn above(parent: &BTreeMap<Id, Id>, dir: Id) -> impl Iterator<Item = Id> + '_ {
    std::iter::successors(Some(dir), |d| parent.get(d).copied())
}

#[cfg(test)]
mod tests {
    use fileos_core::Hash;

    use super::*;

    fn id(n: u8) -> Id {
        Id {
            entry: Hash([n; 32]),
            index: 0,
        }
    }

    #[test]
    fn the_link_with_the_lowest_id_wins_and_cycles_have_no_effect() {
        let (top, a, b, c) = (id(0), id(1), id(2), id(3));
        // a and b in the top dir; then a is put into b (link 10) and b into
        // a (link 11) at the same time: link 10 wins, link 11 would make a
        // loop.
        let none = BTreeSet::new();
        let tree = Tree::build(
            top,
            vec![
                (id(4), top, a),
                (id(5), top, b),
                (id(10), b, a),
                (id(11), a, b),
                (id(12), c, c),
            ],
            &none,
        );
        assert_eq!(tree.parent(a), Some(top), "the first link of a kept it");
        assert_eq!(tree.parent(b), Some(top));
        // With only the two moves: the first wins, the second has no effect.
        let tree = Tree::build(top, vec![(id(10), b, a), (id(11), a, b)], &none);
        assert_eq!(tree.parent(a), Some(b));
        assert_eq!(tree.parent(b), Some(top), "a lost dir goes to the top");
        assert!(tree.contains(a) && tree.contains(b));
        assert_eq!(tree.above(a).collect::<Vec<_>>(), [a, b, top]);
        assert_eq!(tree.top_down(), [top, b, a]);
        // A dir in a dir that is in no dir is in the trash.
        let tree = Tree::build(top, vec![(id(10), b, a)], &none);
        assert!(!tree.contains(a) && !tree.contains(b));
        // The top dir never gets a parent.
        let tree = Tree::build(top, vec![(id(1), a, top)], &none);
        assert_eq!(tree.parent(top), None);
    }
}
