---
title: "Files and dirs: one tree"
description: The planned model. Files have IDs, a dir is a file, and every node has one tree. Logs are hidden. Spaces, mounts and views go away.
---

:::note[Status: built in part]
This is the design for the next changes. The steps of the work are in
[Order of work](#order-of-work). Steps 2 and 3 are built, in `fileos-dir`:
files and dirs with IDs, places and references (`Link` and `Unlink`), the
tree rule, the trash, grants and keys by ID, and dirs that get a log of their
own (`Genesis { dir }`, `Moved`, `Adopt`) with moves between logs. The split
is an API of the node in `fileos-dir` (`Node::share`, `Node::split`,
`Node::move_to`); `fileos-node` does not call it yet. The node, the command
line and the gateway still say "space" for now: a space is a log, mounted at
a path of the node, and the node walks paths in it from its top dir. Steps 4
to 7 (one tree on a node, apps, the command line and `/by-id`) are still
planned; for those parts, the other pages say how the code works today. This
page is the plan that each step follows; when a step makes it more exact,
the step changes this page too.
:::

:::caution[The plan is changing]
The new direction in
[Self-hosting: the authority, access and accounts](../selfhost/)
will change these parts of this page: the log split and moves between logs (step 3), and the plan for steps 4 to 7.
:::

## The goal

People and apps see **one normal file system**: dirs, files, moves, links
and shares, as on any computer. The word "space" goes away: from the code,
the command line and the docs.

The model goes from seven ideas to five:

| Idea          | What it is                                                                     |
| ------------- | ------------------------------------------------------------------------------ |
| **Content**   | Bytes that never change, in chunks named by their BLAKE3 hash (no change)      |
| **File**      | Something with a fixed ID, a name of its own and versions. **A dir is a file** |
| **Principal** | A person, a device, a group or an app (no change)                              |
| **Grant**     | Access given to a principal, on a file or a dir and everything under it        |
| **Event**     | What wakes an app (no change)                                                  |

A view is no longer an idea of its own. **A view is a dir**: a person sees
their root dir, and an app sees its own root dir.

## What each old idea becomes

| Today                                                           | Planned                                                             |
| --------------------------------------------------------------- | ------------------------------------------------------------------- |
| A space (the unit of sync, owner, keys, checkpoints)            | A **log**. It belongs to one dir, its top dir. People never see it  |
| Crate `fileos-space`                                            | Crate `fileos-dir`                                                  |
| A name with `/` in it, such as `2026/cat.jpg`                   | A name of one part, `cat.jpg`, in a dir                             |
| A directory: only a prefix of names                             | A dir: a file of kind `dir`; its content is the IDs of its children |
| `Change` with no content (a delete)                             | `Unlink` from its dir; a file with no place is in the trash         |
| A rename to another directory (a new name)                      | `Unlink` + `Link` in one entry (a move), keeping the ID             |
| `Resource::Prefix(String)` and `Resource::File(Id)`             | `Resource::Node(Id)`: a file, or a dir and everything under it      |
| `KeyRef::Root(epoch)` and `KeyRef::Prefix(epoch, String)`       | `KeyRef::Dir(epoch, Id)`; the top dir's key is the epoch root key   |
| `Wrapped.prefix`                                                | `Wrapped.dir`: the ID of the dir whose key wraps it                 |
| Prefix keys made from names, one part at a time                 | A random key for each dir, wrapped under its parent dir's key       |
| The home space                                                  | The root dir: the top dir of the home log                           |
| A mount file `.mounts/<at>` with a space hash                   | A `Link` that names another log                                     |
| `resolve()` with the longest mount prefix                       | A walk from the root dir, one part at a time, by IDs                |
| `settle_names`: `photos~1a2b3c4d`                               | The display rule: `photos (Ming)`                                   |
| `.views/<app>/<name>` files                                     | The app's root dir, with links in it                                |
| `/granted/<12-hex handle>`                                      | `/granted/<name>`, the dir's own name                               |
| `.appdata/<id>`                                                 | `/system/appdata/<id>`                                              |
| `.requests/`, `.work/`, `.always-on/`, `.done/`, `.links/`      | `/system/requests/`, `/system/work/`, and so on                     |
| Three lists of hidden names (`list`, `kernel_name`, `app_file`) | One test: is it under `/system`?                                    |
| Files copied into the identity's home when a node joins         | Links: the old root's entries are linked into the new root          |
| The permission `space.checkpoint`                               | `data.checkpoint`                                                   |
| `fileos space new`, `mount`, `grant`, `grants`, `take`          | `fileos fs mkdir`, `ln`, `share`, `shares`, `unshare`               |
| `fileos space checkpoint`                                       | Automatic, after every 1000 entries (a policy, as today)            |
| mkdir that keeps nothing, rmdir that does nothing               | Real dirs in `wasi:filesystem`                                      |

## Files and dirs

### IDs and names

Files are kept **flat, by ID**, as today. An ID is the place of the act that
made the file: the hash of its entry and its index in that entry. An ID never
changes: not on a rename, not on a move, not when the file goes to another
log.

A file's **name is its own**: one part, with no `/` in it. It is kept on its
versions, as today, so a rename is a new version. Names are UTF-8 and
case-sensitive. A name is not empty, is not `.` or `..`, has no `/` or NUL in
it, and is at most 255 bytes. Names are to be in NFC form, but this is not
checked yet: the check needs a new dependency.

A file has a **kind**, set when it is made, which never changes:

```rust
pub enum FileKind {
    File,
    Dir,
}
```

A **dir** is a file of kind `Dir`. Its content is the set of the IDs of its
children. That set is not stored as bytes: it is made from the `Create`,
`Link` and `Unlink` acts in the log. The versions of a dir carry its name and
the empty content, and a `Change` of a dir has no key.

```
/                        the root dir                 (top dir of the home log)
├── Photos/              dir    3kPa…:0
│   └── 2026/            dir    9xQe…:2
│       ├── cat.jpg      file   7Hq2…:0
│       └── beach.jpg    file   7Hq2…:1
└── Notes/               dir    Bv4c…:0
    └── cat.jpg          file   7Hq2…:0    the same file: a reference
```

Here `/Photos/2026/cat.jpg` and `/Notes/cat.jpg` are one file, `7Hq2…:0`.
Its place is `/Photos/2026`. `/Notes/cat.jpg` is a reference to it by ID, as
a symlink is. A change to one is a change to the other. A grant on `Notes`
gives nothing on the file: only the grants on its place, and on the file
itself, count.

### The acts

The acts of files change to these. The other acts (`Give`, `Take`, `Group`,
`Vouch`, `Unvouch`, `Recipient`, `Keys`, `Checkpoint`) stay as they are,
with the changes to resources and keys below.

```rust
pub enum Act {
    /// The first act of a log. Its entry's hash is the ID of the log.
    Genesis {
        owner: Principal,
        nonce: u64,
        /// None: a new top dir, with the ID `Id { entry: <this entry>, index: 0 }`.
        /// Some(x): this log takes over the dir `x`, which is already in
        /// another log (a split, see below).
        dir: Option<Id>,
    },
    /// Makes a file or a dir in the dir `dir`, which is in this log. The ID
    /// is the place of this act in the log. This act is also the first
    /// place of the new file: its parent is `dir`. `dir` may also be a dir
    /// that an earlier `Create` of the same entry makes, named
    /// `Id::this_entry(index)` (the hash of the entry is not known before
    /// it is signed), so a whole tree can be made in one entry.
    Create {
        kind: FileKind,
        dir: Id,
        name: String,
        /// The empty content for a dir.
        content: Content,
        /// For a file: its data key, wrapped under the key of `dir`.
        /// For a dir: its own key, wrapped under the key of `dir`.
        /// Its `to` is `For::New(author)`. This act says what the key is.
        key: Option<Wrapped>,
    },
    /// A new version of a file or a dir, after the versions in `parents`.
    /// It can change the name (one part), the content, or both. A rename in
    /// the same dir is only this act.
    Change {
        file: Id,
        parents: Vec<Id>,
        name: String,
        content: Content,
        key: Option<Wrapped>,
    },
    /// Puts `child` into `dir` (a dir of this log).
    ///
    /// With `place`, this is where `child` is: its parent (a move, or
    /// putting it back from the trash). Every file and dir has at most one
    /// place, and its rights and keys follow it. Without `place`, it is a
    /// reference by ID, like a symlink: it shows `child` in `dir`, and gives
    /// no rights and no key.
    Link {
        dir: Id,
        child: Id,
        /// The log that holds `child`, when it is not this log.
        log: Option<Hash>,
        /// A place, not a reference.
        place: bool,
        /// For a place: the key of `child` (a dir's key, or a file's data
        /// key) wrapped under the key of `dir`, with the commitment that
        /// the act that made the key says. None for a reference, and for a
        /// mover who does not hold the key.
        key: Option<Wrapped>,
    },
    /// Takes `child` out of `dir`: every link of `child` into `dir` that is
    /// in the causal past of this act. Out of the place that has effect,
    /// it also takes `child` out of every other place, in the same entry.
    Unlink { dir: Id, child: Id },
    /// Brings the files and dirs under one dir into this log (see "Logs").
    Adopt { /* below */ },
    /// Takes the files and dirs under `node` out of this log (see "Logs").
    Moved { node: Id, to: Hash },
    // Give, Take, Group, Vouch, Unvouch, Recipient, Keys, Checkpoint: as today.
}
```

The field of `Create` is named `dir`, not `in`, because `in` is a keyword in
Rust. Until step 3, only `Genesis { dir: None }` and `Link { log: None }` are
valid.

`Change` always has content. The old delete (a `Change` with no content) is
gone, so **there is one way to remove a file: unlink it**.

### Places and references

**Every file and dir has at most one place**: the dir it is in, its parent.
`Create` is its first place. A `Link` with `place: true` gives it a new place:
that is a move, or putting it back from the trash.

A `Link` with `place: false` is a **reference**: it puts the child's ID in a
dir, as a symlink does, but by ID, not by path. A reference gives **no
rights** and carries **no key**. To read through a reference, the reader
needs `files.read` on the child of their own: from the dirs above its place,
or from a grant on the child itself. A reference to a file that the reader
may not read is listed in the dir, but cannot be opened. Later, links to
other logs will be references too, so links in one log and links between
logs follow one rule.

### Moves

A **move** is a place `Link` into the new dir and an `Unlink` from the old
dir **in one entry**, so it is atomic: no node ever sees the file in both
places, or in none. A move with a new name has a `Change` in the same entry
too. In that entry, the `Link` must `Unlink` **every** live place of the
child, also places with no effect (see the tree rule), so a place that lost
does not come back later.

A **delete** is the same: an entry that takes a file or dir out of the place
that has effect must take it out of every live place it has, in the same
entry. Else, after two moves at the same time, a delete of the place that
won would let the place that lost come back. `fileos fs rm` does this. A
place that is written truly at the same time as the delete (not in its
causal past) can still bring the file back, because the set is add-wins, as
with any `Link` at the same time as an `Unlink`.

### Dir membership is an add-wins set

The children of a dir are an **add-wins set**, kept by the kernel with no new
dependency (no Loro):

- Every `Link` act (a place or a reference), and every `Create` act (the
  first place), is one element, named by its act ID.
- An `Unlink { dir, child }` takes out every link of `child` into `dir` that
  is in its causal past.
- A `Link` at the same time as an `Unlink` (not in its past) stays. So when
  one device adds a file and another removes it at the same time, the file
  stays: nothing is lost in secret.

A link is **live** when no `Unlink` has it in its past. An `Unlink` takes out
places and references in the same way.

### The trash

A file or dir is **in the tree** when a chain of places that take effect
leads from the top dir of its log to it. Otherwise it is **in the trash**: it
has no live place, or it is under a dir that is in the trash. References do
not keep anything in the tree.

Nothing is lost at once. A file can come back from the trash with a place
`Link`.
The time a file or dir went to the trash is the time of the newest `Unlink`
entry of it (the summary keeps this time for each one). A file or dir under a
dir in the trash has the trash time of that dir. At a checkpoint, what has
been in the trash for longer than `retention.deleted_days` is dropped, with
its versions. The top dir is never dropped. A dir in the trash is not
dropped while a file or dir that is kept has a live place in it (also a
place with no effect), and so on up: so the place of everything that is
kept is the same after compaction as before it, also after the place that
has effect now is taken away. `Log::digest` has the tree (every live
place of each file and dir in the tree, and every live reference between
two in the tree, as child, dir and act ID), so nodes that do not agree on it
show it.

## The tree rule

**A file or dir has one place, its parent.** A link that is not a place is a
reference by ID, as a symlink is, and gives no rights.

Writers check this when they write. But with no ordering node, two devices
can move one dir to two places at the same time, or move A into B while
another moves B into A. So the state uses this rule:

1. Take every live place of the files and dirs of this log, **in the order
   of their act IDs** (the hash of the entry, then the index). (A `Create`
   is the first place.)
2. Keep a place only when the child has **no parent yet**, and the place
   **makes no cycle** with the places kept before it.
3. The other places are kept in the log but **have no effect**.
4. A dir that has live places but none that takes effect (this needs two
   moves at the same time that would make a loop) is placed **in the top dir
   of its log**, so it never goes to the trash by accident. The person can
   move it again.

References are not part of the tree rule.

The top dir of a log never has a parent in its own log. A `Link` whose child
is the top dir of this log is not valid.

The rule uses only the set of live places and their act IDs, never a clock,
so it is the same after compaction, and **every node gets the
same tree from the same causal graph**, in any order. The state made step by
step (`extend`) and the state worked out from all entries (`work_out`) must
agree, as today. The idea of a fixed order for moves, with moves that would
make a cycle having no effect, comes from Kleppmann and others, "A
highly-available move operation for replicated trees" (see
[Projects to learn from](../prior-art/)). We use act IDs in place of their
timestamps, and keep each place in the set in place of undo and redo.

Links to other logs (`log: Some(..)`) are not part of the tree rule: each log
has its own tree. A walk of paths does not follow a link to another log into
a dir that is already on the path. It gives the error "loop" (as `ELOOP` in
Unix).

### Checking a write

A write is checked against the tree **in its causal past**, as grants are
today. So a write into a dir that someone moved out of a shared dir at the
same time is valid, if it was valid where the dir was when it was written.

These writes are not valid:

- A place `Link` that does not, in the same entry, `Unlink` every live place
  of the child (a file or dir has one place).
- An entry with two place `Link`s of one child.
- A reference `Link` with a key.
- An `Unlink` from the place that has effect that does not, in the same
  entry, `Unlink` every other live place of the child.
- Two `Unlink`s of one child from one dir, or two references of one child in
  one dir, in one entry.
- A key in a `Create`, `Change`, place `Link` or `Keys` act that breaks the
  rules in [Keys](#keys).
- A place `Link` of a dir that makes a cycle in the tree of its causal past.
- A `Link` whose child is the top dir of the log.
- A `Create` or `Change` of a dir with content that is not empty, or a
  `Change` of a dir with a key.
- A name that breaks the rules in [IDs and names](#ids-and-names).

### Costs

`work_out` builds the tree again for each entry, to check it against the
tree in its causal past: O(n · links) for n entries. `extend` (one new entry
at a time) does not. Making `work_out` build it step by step is for later.

Moves between logs add more. `View::away()` (which IDs moved out, at each
point) costs O(moved IDs) for each view. What `settle` checks after each
change to a log costs O(moves × entries of this node) in every log that has a
move, and O(entries) to find the `Again` acts. Both grow with the number of
moved IDs and entries until a checkpoint takes the old entries away.

### Finding files

`Log` has no list of files by name. It has `children(dir)`, the files and
dirs placed in a dir and those it has references to; `parent(id)`;
`linked_in(id)`, every dir where it has a live place; `refs_in(dir)`, the
references in a dir; `paths(id)`, the path of a file through its places;
`walk()`, every path in the tree; `trash()`; and `lookup(path)`, which walks
a path from the top dir. `paths` and `walk` follow places only, not
references; `lookup` follows names through children, so through references
too. Two dirs in one dir can have the same name, after two creates at the
same time, so `lookup` follows every dir with that name. The display rule
for names that repeat is for references too.
The name of a file with more than one head version is the name of its first
head, until the display rule is built.

## Grants

```rust
pub enum Resource {
    /// A file, or a dir and everything under it in the tree of this log.
    Node(Id),
    /// A group, as today.
    Group(Id),
}
```

- **Grants follow places only.** A grant on a **dir** covers the dir and
  everything placed under it, through places that take effect, **in the
  tree of the same log**. It does not follow references, and it does not
  follow links to other logs: those have their own grants.
- A grant on a **file** covers only that file, wherever it is.
- **A reference gives nothing.** A person who may only read a file can put a
  reference to it in a dir of their own, but gets no right on the file from
  it, and so cannot give any.
- A `Give` on a node that is not in this log is not valid.
- The old bug where the prefix `2026` also matched `2026x/…` goes away,
  because grants no longer match text.

Permissions for the acts of files:

| Act                              | Needs                                                                                          |
| -------------------------------- | ---------------------------------------------------------------------------------------------- |
| `Create { dir }`                 | `files.create` on `dir`                                                                        |
| `Link { place: true }` (a move)  | `files.create` on the new dir, and `files.change` on the child                                 |
| `Link { place: false }`          | `files.create` on the dir, and `files.read` on the child                                       |
| `Unlink { dir }`                 | `files.delete` on `dir` (and on each other dir it takes the child out of)                      |
| `Change { file }` (a rename too) | `files.change` on the file                                                                     |
| A move                           | `files.delete` on the old dir, `files.create` on the new dir, and `files.change` on what moves |
| Listing a dir                    | `files.list` on the dir                                                                        |
| Reading a file                   | `files.read` on the file, and a key for it                                                     |

A reference needs `files.read` on the child, so that no one can make a
reference to a file that they cannot read. A move needs `files.change` on
what moves, as a rename does: a move changes where the file is, and so who
may use it. Delete is not change. These are checked in the causal past of
the entry. So a move split over two entries (a reference and then an
`Unlink`, or the other way) gives nothing: the reference gives no rights,
and the file goes to the trash. For a child in the trash, only grants on the
child itself (and the owner) count, because it is under no dir. The node
still lets `files.read` stand in for `files.list` when it lists a dir.

Strong removal, deny wins, giving on only the same or smaller, and taking
back what was given on: no change. The permission `space.checkpoint` is
renamed `data.checkpoint`, and the "Space" group of permissions becomes part
of the "Keep" group. `data.checkpoint` is needed on the top dir of the log.

## Keys

- In every epoch, **each dir has its own random key**. It is wrapped under the
  key of its parent dir: a chain of wrapped keys, not keys made from names.
- The key of the **top dir** of a log is the **epoch root key**.
- A file's **data key** is wrapped only under the key of its parent dir (and
  sealed as `KeyRef::File` for direct grants). References carry no key.
- **Holding a dir's key opens everything below it**: the keys of its child
  dirs, and the data keys of its files.
- **Moving a dir** in its log wraps only that dir's key again, under its new
  parent's key (the `key` of the new `Link`). It is O(1), whatever the size
  of the dir. A mover who does not hold the key gives no key (`key: None`),
  and a node that holds it wraps it later (see `wrap_gaps` below).

```rust
pub enum KeyRef {
    /// The key of a dir in an epoch, and of all under it.
    /// `Dir(epoch, top dir)` is the epoch root key.
    Dir(Hash, Id),
    /// The data key of one file, as it is in an epoch.
    File(Id, Hash),
}

pub enum For {
    /// The file or dir with this ID.
    Node(Id),
    /// The file or dir that a `Create` by this author makes: its ID is not
    /// known before the entry is signed.
    New(PublicKey),
}

pub struct Wrapped {
    pub epoch: Hash,
    /// The dir whose key wraps this key.
    pub dir: Id,
    /// The file or dir whose key this is.
    pub to: For,
    /// The commitment to the key: BLAKE3 of the key, with the purpose
    /// "fileOS key commit". It is public and shows nothing of the key.
    pub commit: Hash,
    pub nonce: Bytes,
    pub sealed: Bytes,
}
```

The AAD of a wrapped key is `("fileOS wrapped key", epoch, dir, to)`, so a
wrap cannot be copied to another file or dir.

**Key commitments.** Only some acts say what a key is: the `Create` of a dir
(its key in that epoch), the `Keys` act that starts an epoch (the keys of
the epoch), and the `Create` or `Change` that makes a version of a file (its
data key). Every other wrap (the `key` of a place `Link`, and
`Keys { epoch: None, rewrap }`) must be for that file or dir, in a newest
epoch, and have a commitment that one of those acts made: for a dir, in the
same epoch; for a file, of a newest version, or of the start of the epoch.
Every node checks this with no keys. A reader also checks the key it
unwraps against the commitment, and leaves out a wrap that does not match.
So no one can make the key of a dir be a key they copied from another file
or dir, or one they made up. A wrap can still have the right commitment and
bytes that do not open. A node that holds the key of the dir it is under
finds this, counts it as a gap (`Log::wrap_gaps_with`), and writes a new
wrap. More than one wrap of one key under one dir in one epoch is valid, and
readers use any wrap that opens. When the only key of a dir does not open (a
creator with no key made it up), the node starts a new epoch, which gives the
dir a key.

The key in a `Change` is wrapped under the parent of the file in the causal
past of the entry, or under the dir that a place `Link` in the same entry
moves it into. So no writer can put a key under a dir the file is not in,
which would force new keys. A file counts as keyed under its parent only
when the data key of each newest version is there (the same commitment).
After a change at the same time as a move, the new data key is under the old
dir only: that is a gap, and a node that holds the keys wraps it under the
new dir. The summary keeps these commitments for the
newest epochs. In a new
epoch, every dir gets a new key, from the top dir down (dirs in the trash go
under the top dir), and `Keys { rewrap }` wraps again the keys of dirs (under
their parent) and the data keys of files (under their parent).

- Moving a file wraps its data key under the new dir (the `key` of the place
  `Link`).
- **A key counts only under the dir a file or dir is in now**: a wrap under
  its parent (the top dir for one in the trash with no parent). In the
  newest epochs, keyrings follow only these wraps. To open old versions,
  keyrings follow every wrap of older epochs, also under a dir that a dir
  left: who held the key of the old dir in that epoch could open it anyway.
  So after a dir moves, the owner and readers of the old dir still open its
  old versions. **Readers who come in through a move do not get the keys of
  epochs before the move**, as people who join later do not. They open the
  versions whose keys are under the dir's keys while it is there (the
  newest version, and the data keys that each new epoch wraps again); an
  older key of the dir stays only under the old dir. A move made at the same time as a new epoch can
  leave the key of a file or dir in the new epoch only under the dir it
  left. `Log::wrap_gaps` lists such keys, and a node that holds both keys
  and may change the file or dir wraps them again under the dir they are in
  now, with `Keys { epoch: None, rewrap }`. A rewrap with no epoch wraps a
  key only under the dir that the file or dir is in at that point, and needs
  `files.change` on it.
- When a dir has no key under its parent in the newest epoch (for example,
  it was made by a writer who had no key, and no node could wrap it again),
  the node starts a new epoch.
- **Moving a file or dir out of a dir can start a new epoch.** When a key of
  the newest epoch is wrapped under a dir that its file or dir is no longer
  in, and a device that holds the key of that dir (sealed to it, or under a
  key sealed to it) may not read the file or dir now, the node starts a new
  epoch. Else that device could open what is written there from then on.

HPKE recipients, epochs, a new epoch when someone loses access, and
destroying keys at checkpoints: no change.

## Logs

A **log** is what a space is today: the signed logs of every writer in one
causal graph, with an owner, keys, epochs, checkpoints and retention. Only the
name and the inside change:

- **Every log holds exactly one top dir.** `Genesis { dir: None }` makes a new
  top dir with the ID `Id { entry: <genesis hash>, index: 0 }`. A new top dir
  has the empty name until a `Change` gives it one (the kernel gives one when
  it needs it, such as the ID of an app).
- In code the type is `Log`, and it **belongs to a dir**. People never see the
  word. `fileos node status` may list "shared dirs".
- The ID of a log is the hash of its genesis entry, as today.
- A node keeps a log only when its key has `data.keep` or `files.read` on the
  log's top dir (the whole log), as today.

### Which dirs have their own log

A dir made with mkdir is kept in the log of the **nearest dir above it that
has its own log**. Most dirs never get a log of their own. A dir gets one when
it is **shared**: when a `Give` on it names a principal that cannot already
keep the log. These can already keep it, so a grant to them does not split:

- the owner of the log, and principals with `files.read` or `data.keep` on its
  top dir;
- the apps of the owner, because they run on the owner's nodes.

A grant to another person, or to a group, does split.

### Split on share

When someone shares a dir `x` that has no log of its own, the kernel gives it
one (`Node::share`, which calls `Node::split`). The node does these steps, in
this order, and adds the entries of both logs only when both are good:

1. **Genesis** of a new log `N`: `Genesis { owner, nonce, dir: Some(x) }`. The
   owner is the owner of the old log `O`. The top dir of `N` is `x`, with the
   same ID; there is no new top dir.
2. **Moved** in `O`: `Moved { node: x, to: N, genesis: Some(<the genesis of
N>) }`, alone in its entry. From this act on, `x` and everything under it
   are **out of the state of `O`**: their versions, their links, their keys,
   and the grants on them. Every link in `O` to a node under `x` (the link of
   `x` in its parent too) now names the log `N`, as a `Link` with
   `log: Some(N)` does. So the person's paths do not change: `/Photos/2026` is
   still there, but now it is in its own log.
3. The keys of `N`: a `Recipient` and a `Keys` act that starts the first
   epoch, as for any new log.
4. **Adopt** in `N`: the state of everything under `x`, **as it is in the
   causal past of the `Moved` act**:

```rust
Moved {
    node: Id,
    to: Hash,
    /// For a split: the first entry of `to`. With none, a move to another log.
    genesis: Option<Box<Entry>>,
}

Adopt {
    /// The old log.
    from: Hash,
    /// The Moved act in the old log.
    moved: Id,
    /// Every file and dir under the node that moved, the node first.
    nodes: Vec<Adopted>,
    /// The grants on them in the old log, given again here.
    grants: Vec<AdoptedGrant>,
    /// For a split: the groups that the grants name, with the same IDs.
    groups: Vec<AdoptedGroup>,
}

pub struct Adopted {
    pub id: Id,
    pub kind: FileKind,
    /// The newest versions. They have no parents here.
    pub heads: Vec<Head>,
    /// The dir among `nodes` that it is placed in: one, or none for the
    /// first node. The place counts as made by the `Adopt` act.
    pub dirs: Vec<Id>,
    /// For a dir: its new key, wrapped under the key of its place dir, in a
    /// newest epoch of this log. Empty for a file, and for the top dir of a
    /// split (its key is the root key of the epoch).
    pub keys: Vec<Wrapped>,
}

pub struct Head {
    /// The ID of the version in the old log.
    pub version: Id,
    pub name: String,
    pub content: Content,
    /// Who wrote it, and when, as the old log says. Only a split keeps
    /// them (the owner vouches). In a move they are only a note: the
    /// version counts as written by the author of the Adopt, at its time.
    pub author: PublicKey,
    pub time: u64,
    /// The data key, wrapped under the key of its place dir, in a newest
    /// epoch of this log.
    pub key: Option<Wrapped>,
}

pub struct AdoptedGrant {
    /// The ID of the grant in the old log.
    pub was: Id,
    /// Who gave it in the old log. For a move, the author of the Adopt.
    pub giver: Principal,
    pub to: Principal,
    pub effect: Effect,
    pub permissions: Vec<Permission>,
    /// The node it was on (or the first node, when it was on a dir above
    /// it), or a group that comes in (a grant that makes a member).
    pub on: Resource,
}

pub struct AdoptedGroup {
    pub id: Id,
    pub owner: Principal,
}

/// Marks acts as written again, so that no node writes them twice.
Again {
    log: Hash,
    of: Vec<Id>,
}
```

An `Again` act names at most 1024 acts. It is written only by a key that may
write something in the log (it acts for the owner, or has a grant to create,
change, delete, give or take), and the acts of this log that it names must
be of the same author. So no one can fill a log with marks, or mark the acts
of another person as done.

Then the kernel writes the `Give` that the person asked for in `N`, and seals
the keys of the epoch to the new recipients, as it does for any grant.

- **IDs do not change**, so links and grants in other logs that name these
  IDs keep working.
- **Old history stays in the old log.** Nodes that could read `O` see nothing
  new about `x`. People given `N` get only `N`: they never see the history
  from before the split, or anything else in `O`.
- **Keys in `N` are new.** Every adopted dir gets a new random key, wrapped
  under its place dir in the newest epoch of `N`, and every data key is
  wrapped again under those keys. Every wrap says whom it is for, so a key
  wrapped for one file cannot be given to another.
- An adopted grant is a new grant with the ID
  `Id { entry: hash("fileOS adopted grant", <Adopt act>, n), index: 0 }`.
  Taking back the old grant in `O` does not take back the adopted one.
- **Givers stay.** In a split, each adopted grant has the giver it had in
  `O`; the owner, who writes the `Adopt`, vouches for that. A grant gives
  only what its giver still has, so the givers' own grants come in too, and
  taking back Bob's adopted grant also takes back what Bob gave Carol, as in
  `O`.
- A split adopts the grants that are in effect on the subtree and on the dirs
  above `x` (these go on `x`). It also brings the **groups** that they name,
  with the same IDs, their owners, and the grants that make their members,
  so the members keep their access; taking a member out in `N` takes it
  away.
- A move adopts only the grants on what moves. Their giver is the author of
  the `Adopt`, as no one else vouches for them in `N`. So **a move that would
  take a grant its author cannot give again in `N` is refused**, with an
  error that says to ask someone who can give access there, or the owner. A
  move also needs every group that its grants name to be in `N` already.
  Then no grant is lost without a word. This is a rule for honest nodes
  only: `N` cannot see which grants were on the node in `O`, so an `Adopt`
  made by hand can leave grants out. That gives the mover nothing new: one
  who may move a node may also copy it and delete it.
- A split also brings the **`Vouch` and `Unvouch` acts** of the identities
  that its grants and groups name (as givers, as the ones given to, or as
  owners). A vouch proves itself (the certificate is signed by the key in
  the DID log), so grants to and from an identity work in `N` at once, also
  before a node of that identity comes by. An `Unvouch` is checked with the
  DID log that a `Vouch` in the same entry shows, so a revoked node does not
  stop the split. Tests:
  `a_split_shows_the_identities_of_its_grants_so_they_work_at_once`,
  `a_split_brings_a_revoked_node_of_an_identity_its_grants_name`.
- **Why `Moved` carries the genesis:** so that every node of `O` checks that
  `N` has the same owner and takes over `x`. Nothing else in `O` says what
  `N` is.

**Who may write these acts:**

- The `Moved` of a split and the `Adopt` in the new log of a split are written
  by **only a key that acts for the owner** (the owner, or a node of the
  owner's identity). The plan said a principal with `data.checkpoint` could do
  it too. It may not. `N` cannot check `O`, so it believes the `Adopt` of a
  split: which files come in, and which grants, with which givers. Only the
  owner may be believed that far. A holder of `data.checkpoint` who could
  write it could give itself any right in `N`.
  A person who can give access on `x` but cannot split it gets an error that
  says that only the owner can share the dir with someone who cannot keep
  the whole log.
- A split needs `x` to be a dir in the tree, not the top dir, and the
  genesis to be of the same owner, to take over `x`, and to hash to `to`.
- A `Moved` of the top dir means "this log goes on there". Only the owner
  writes it, alone in its entry, and it carries the first entry of the log it
  goes to: that log must have the same owner and must have taken over the
  same dir (it is the split that won). Without this, anyone who could write
  it would take all the files out of the log.
- The top dir of `N` comes in only as the first node of the `Adopt` of the
  split, as a dir, once. In any other `Adopt` it is refused, so no one can
  change its kind or its name that way. A file or dir that comes back to a
  log it left must have the kind it had.
- Inside `N`, each adopted ID is **checked to be unique**: an `Adopt` that
  brings an ID that is already in `N` is not valid. To bring back an ID that
  left `N` before, while links to it are still in `N`, the author needs
  `files.delete` on each dir with such a link: else anyone who may create
  files could take a shared dir out of someone's tree.
- Adopted heads must have names that are good, unique version IDs, and dirs
  have no content. Every key is for the node it is with, under its place dir,
  in a newest epoch.
- `N` trusts the owner's `Adopt`. A node that keeps only `N` cannot read `O`,
  so it does not check `O`.
- `N` does **not** trust the `Adopt` of a move: anyone who may create files
  in a dir of `N` can write one, with any IDs and any content. So every
  version that it brings counts as written by the author of the `Adopt`, at
  the time of its entry. The author and time in `Head` are kept only as a
  note, which the API says is not checked. A false `Adopt` can make a file
  look like it was moved, but never look like someone else wrote it.

When the last grant that made the split is taken back, the dir keeps its own
log. A new epoch starts, as it does today when someone loses access.

### Moves between logs

Moving one file or dir into a dir of another log, or out of one, is **the
same `Moved` and `Adopt`, smaller** (`Node::move_to`):

1. In the old log: `Moved { node, to, genesis: None }` and an `Unlink` of
   every live place of the node, in one entry. Needs `files.read` and
   `files.change` on the node (as a move in one log does) and `files.delete`
   on each old dir, through the `Unlink`s.
2. In the new log: `Adopt` of the node and everything under it, and a place
   `Link` of the node into its new dir, in one entry. Needs `files.create` on
   the new dir. The key of the node is in `Adopted.keys`, under the new dir.

The node checks both entries before it adds either. A node can come back to a
log it left: the old IDs come back too.

Moving a dir that has its own log needs none of this: it moves the link to
its log, in the log of the dir it is in.

### At the same time as a split

These rules are in step 3 of the check, as strong removal is. They use the
`Moved` and `Adopt` acts that pass step 1:

- Of two `Moved` acts at the same time on sets of nodes that overlap, the one
  with the lowest act ID takes effect; the other has no effect. The same for
  two `Adopt` acts of one ID.
- An `Adopt` of an ID has no effect when a file or dir **made here** has an
  ID from the same entry. Made here means made by a `Create` of this log
  (not brought by an `Adopt`), and counted as the summaries count it: each
  checkpoint keeps, in `Summary::made_here`, the files and dirs it keeps
  that were made here (by a `Create` since the checkpoint before, or kept
  by that one). For the entry of the `Adopt`, the set is that of the newest
  checkpoint in its past, and every `Create` after that checkpoint, also at
  the same time as the entry. So it is the same on every node with the same
  entries, in any order and in any batches, and on a node that started
  from a snapshot (an entry can say it was made at the same time as any
  other). The one case it allows is an ID that a `Moved` of this log took
  out: it comes back. An ID of a file that a checkpoint dropped can be
  adopted, on every node alike: every node compacts at that checkpoint
  when it comes in (see "After compaction" below), so nothing in this log
  names it any more. A second file from one entry of another log comes in
  as the first did. Tests:
  `an_adopt_of_an_id_that_an_entry_of_the_log_made_has_no_effect`,
  `nodes_compacted_at_different_times_agree_on_an_adopt_of_an_old_id`,
  `a_second_file_of_one_entry_of_another_log_comes_in_on_every_node`,
  `every_node_keeps_a_copy_its_makers_however_compacted`,
  `a_file_comes_back_to_the_log_it_was_made_in_after_the_move_is_forgotten`.
- `Id::this_entry` may name a dir only in a `Create` (and the wrap of its
  key), and only a dir that an earlier `Create` of the entry makes. In
  every other place (an `Adopt`, a `Link`, an `Unlink`, a `Change`, a
  `Moved`, a `Give`, a `Take`, a group, `Keys`) an entry with it is not
  valid. Test:
  `an_act_of_its_own_entry_may_be_named_only_as_the_dir_of_a_create`.
- An entry at the same time as a `Moved` that takes effect, and that is about
  a node that moved (or a grant on one), has no effect in the old log. A
  link of the moved node in a dir that stays is not about it.

What nodes do then (`Log::unsettled`, done on every change of a log, and by
`Node::resume` when a node starts):

- What is left to do is worked out **from the logs alone**. When a node writes
  an act again, the entry ends with an `Again { log, of }` act that names the
  acts it writes again, and the old log then gets an `Again` act alone that
  says they are done. A node that stops before it writes them finds them
  again when it starts. One that stops after finds the `Again` acts, and does
  not write them twice. Both marks are needed: a checkpoint can take away the
  mark in one log while the old act is still in the other.
- Acts are never written again into a log of another owner. They stay out
  of it, the old log says so with an `Again` act, and the person is told
  (`Event::NotCarried`).

- **Two splits of one dir at the same time** (two devices of the owner share
  `x` while offline). In `O`, the `Moved` act with the lowest act ID takes
  effect. The node that wrote the other writes, in the log that lost,
  `Moved { node: <its top dir>, to: <the log that won>, genesis: <its first entry> }`, and its acts in
  the log that lost (such as the `Give` to Mom) again on top in the log that
  won. It tells the person (`Event::MoveLost`). A node that keeps the lost
  log follows to the new one when it has access there. Test:
  `of_two_splits_of_one_dir_at_the_same_time_one_wins_and_the_other_log_goes_on_in_it`.
- **A write in the old log at the same time as the split.** The author's node
  writes it again on top, in `N`, when it has access there, and tells the
  person. Acts in the same entry that are not about `x` are written again in
  `O`. This is the same as the stale entries at checkpoints. Test:
  `a_write_in_the_old_log_at_the_same_time_as_the_split_is_written_again_in_the_new_one`.
- **A move between logs at the same time as a take-back.** A `Take` in `O`
  that is not in the causal past of `Moved` did not reach `Adopt`, so the
  grant is in `N` again. The node of the author of the `Take` writes it again
  on top in `N`, on the adopted grant (found by `AdoptedGrant.was`). Until
  then, strong removal in `N` does not know of it. Every node gets the same
  result, and the access goes in the end. Test:
  `a_take_back_at_the_same_time_as_a_move_between_logs_reaches_the_new_log`.
- A move that had no effect in the old log: the node takes its copy out of
  the tree in the new log, if it may.
- **An `Adopt` of a move that had no effect, while its `Moved` took effect.**
  This is when it was made at the same time as a checkpoint, or when an
  `Adopt` of the same IDs at the same time came first. The second can be a
  false one: Eve, who may write in `N` and read `O`, writes an `Adopt` of
  Ming's file with other content, and gets a lower act ID by trying entry
  hashes. The data must never be in neither tree, so the mover's node does
  one of these, in order:

  1. When the IDs are free in `N`, it writes the `Adopt` again, with new
     keys.
  2. Else it writes a **copy** in the same dir of `N`, made of plain
     `Create` acts in **one entry**, so all of it takes effect or none
     (a `Create` names a dir made earlier in the entry by
     `Id::this_entry`). A file with more than one newest version becomes
     one file for each. Each new ID is the place of its own `Create`, so it
     belongs to that entry, and no one can take it (see above).
  3. When it may not write in `N` (its access went at the same time), it
     writes the copy **back in `O`**, in the dir the node was in (or the top
     dir, when that dir is gone).

  A copy brings no grants. The person is told (`Event::MoveLost`). Each ends
  with an `Again` act that names the lost entry. It is done only when such
  an entry takes effect: when it loses to something at the same time (such
  as a take-back of the mover's access), the node tries the ways again, on
  each change, also after a restart. When Ming's node knew of the false `Adopt` before the
  move, the move is refused and the file stays where it is. Tests:
  `a_move_whose_adopt_loses_to_a_false_one_is_not_lost`,
  `a_move_whose_adopt_loses_and_cannot_be_copied_goes_back`,
  `a_false_adopt_written_before_a_move_keeps_the_data_where_it_is`,
  `a_copy_that_loses_is_tried_again_another_way`,
  `a_dir_whose_move_loses_to_a_false_adopt_is_copied_with_what_is_in_it`.

- **A split that loses to a move into a log of another owner.** Eve moves
  `x` into her own log at the same time as Ming splits it, with a lower act
  ID. The log that lost cannot go on in Eve's log (a `Moved` of the top dir
  goes only to a log of the same owner). So it **stays a log of its own**,
  with the copy of `x` that it has. Ming's node writes an `Again` act in `O`
  that says it knows, and tells the person once. Test:
  `a_split_that_loses_to_a_move_into_a_log_of_another_owner_stays_a_log_of_its_own`.
- **Compaction at once.** When a checkpoint signed by the owner comes into
  a log (made on this node or another), and it is the newest one that
  every entry here is ordered with, the log compacts to it at once, in
  `fileos-dir`, on every node. It is not a choice of the node. So on every
  node the state after a checkpoint is its summary and the entries after
  it, and no node keeps a full log that could differ (for example about a
  file that the checkpoint dropped). What is needed to help other nodes
  stays: the snapshot and the entries after it. The entries made at the
  same time as it (stale) have no effect, so they go too, and a compaction
  never fails because of them. Their acts that were not put on top again
  yet are given to the node first. Only their hashes stay, for as long as
  the checkpoint keeps deleted files, so that one a peer sends again is not
  taken (and not written again). A node keeps them in the file of the log,
  written in one step with the base and the entries (they are of this node
  only, not in the signed summary), with the stale entries it put on top
  already and the acts it did not put on top yet (`LocalState`): so after
  a crash it never loses those acts and never writes them two times. An
  entry right after a stale entry (one that is not a checkpoint) is stale
  too, on every node, and so are the entries after it. A node that has the
  stale entry keeps it as stale. A node that dropped the stale entry drops
  it too and keeps its hash with the dropped ones, so it does not send it
  on, does not ask for it again, and entries after it do not wait for it.
  An entry is never refused and then forgotten for this. Adding an entry
  stays one step (no full work again) when it comes after every entry
  here, also when there are stale entries. A stale entry does not stand for its number in what a
  node says it has, so peers still send the entry its author wrote at that
  number on top; it only counts when the node decides to ask for more. The
  summary does not count stale entries in the last entry of each author,
  as the check of the checkpoint does not. `Log::compact` changes nothing
  on a log that is already at its newest checkpoint; it is there for logs
  saved before. Tests:
  `nodes_compacted_at_different_times_agree_on_an_adopt_of_an_old_id`,
  `a_checkpoint_after_strong_removal_makes_entries_stale_in_every_order`,
  `a_stale_entry_does_not_stop_later_compactions`,
  `an_entry_after_a_stale_one_has_no_effect_on_any_node`,
  `an_entry_at_the_number_of_a_stale_one_still_comes`,
  `an_entry_after_a_dropped_stale_one_is_dropped_too`,
  `entries_after_stale_ones_resolve_on_every_node_in_every_order`.
- **After compaction.** A checkpoint keeps the moves out of the log in its
  summary (`Summary::moves`: what went, where, the `Moved` act, and when),
  as long as it keeps deleted files. It also keeps the `Again` marks of entries
  that took effect (`Summary::again`) as long, so a node that starts again
  after a compaction does not write a copy twice. So an entry made at the same time as a
  move, which comes after `O` was compacted, still has no effect in `O`, and
  its author's node still writes it again in `N`. On every node, the
  entries that a checkpoint covers are in its past: those a compaction
  drops, and those that come to a node that started from the snapshot
  (after their signatures are checked). So an entry after them, made at the
  same time as the checkpoint, gets in, stale, on every node alike, and is
  written again. Tests:
  `a_write_at_the_same_time_as_a_move_is_not_lost_when_the_old_log_is_compacted`,
  `a_write_at_the_same_time_as_a_log_goes_on_in_another_is_found_after_compaction`,
  `an_entry_after_a_covered_one_gets_in_on_a_node_that_starts_from_a_snapshot`,
  `a_copy_of_a_dir_is_all_or_nothing_and_is_made_once_also_after_compaction`.
- Random histories with splits and moves between logs check that the state
  made step by step is the state worked out from all entries, that every
  node agrees with the owner on every log, and that logs made from every
  entry any node had (in one batch, one by one in a random order, or
  backwards, and from each snapshot a node had) have the same state,
  places, rights and links to other logs as each other and as every node
  with that state.

**Limits that stay for now:**

- When a split's `Moved` has no effect and the dir went to a log of another
  owner, the lost log keeps its copy as a log of its own.
- The first epoch of `N` uses the data keys of the files again (they are
  wrapped again, not made again), so a person who had a data key in `O`
  still has it. New versions get new keys.
- A write in `O` about a node that moved, made at the same time as the
  move, is written again in `N` only while the checkpoints of `O` keep the
  move (as long as they keep deleted files).
- Two checkpoints made at the same time (one by the owner, one by a holder
  of `data.checkpoint`, neither in the past of the other). Each makes the
  entries made at the same time as it stale, so a node that has both finds
  the state of one of them wrong. A node that got only that one first took
  it as its base, and can have another state until a later checkpoint. The
  random histories skip only this case, and check that it is this case.

## One tree on a node

A node has **one root dir**: the top dir of its home log. Every path is a
walk from the root, one part at a time.

```
/                          the root dir (top dir of the home log)
├── Photos/
│   └── 2026/              its own log, shared with Mom
│       └── cat.jpg        7Hq2…:0
├── from Mom/
│   └── Recipes/           Mom's dir, placed here with a Link to her log
├── apps/
│   └── Photos.app/
├── identity/              the identity dir, its own log
└── system/                kernel data
    ├── requests/
    ├── work/
    ├── always-on/
    ├── done/
    ├── links/
    ├── app-seed
    └── appdata/
        └── photos/        a Link to the top dir of the photos app's data log
```

- **A dir that someone else shared** is placed in the tree with a `Link` that
  names its log: `fileos fs ln <dir> <path>`. The node then syncs that log.
- **Kernel data is in `/system`.** The three lists of today (what `list`
  hides, what apps never hear of in `kernel_name`, and what moves with apps
  in `app_file`) become one test: **is it under `/system`?** People see
  `/system`, as on other systems; apps never see it, and watches of apps never
  send changes from it.
- Mount files, `.views`, `resolve()` and `settle_names` go.
- `/cache` stays as today: files on this node only, for apps, not in the
  tree.

### The display rule: names that repeat, and conflicts

Two files in one dir can have the same name: two people added `cat.jpg` at the
same time, or a link brought in a file with a name that was there. A file can
also have more than one head version, after changes at the same time. There
is **one rule for both**:

- When names repeat in a dir, the file with the **lowest ID** shows its name.
  The others show as **`name (author)`**, where the author is who made the
  file (for a link to another log: the owner of that log).
- A file with more than one head version shows **one entry for each head**,
  in the same way: the head with the lowest version ID shows the name, the
  others `name (author)`, with the author of that version.
- When the name has an extension, the author goes before it, so the file
  still opens in the right app: `cat (Mom).jpg`. When two entries would still
  have the same name, the first 4 letters of the ID are added:
  `cat (Mom 7Hq2).jpg`.
- The author is the name the node knows for that principal (a contact's
  name), or else a short form of its DID or key.

This is **only display**: the data does not change. Paths use the names that
are shown, so `/Photos/cat (Mom).jpg` opens that file. **Deleting one entry
settles it**: deleting a file that repeats a name unlinks it; deleting a head
entry writes a `Change` after all heads, with the content of the head that
stays. Every node shows the same names, because the rule uses only IDs and
the names of principals.

## Identity

- The identity dir is at **`/identity`**, the top dir of its own log, as the
  identity space is today.
- When a node **joins an identity**, the node's root becomes **the identity's
  root**. The entries of the old root (not `/system` and not `/identity`) are
  **linked into the new root**, with links that name the old home log. No
  file is copied. The node gives the identity `files.read` and `data.keep` on
  the old home log, so the identity's other nodes can keep it and open the
  links. Names that repeat follow the display rule.
- The data of apps moves as today: from the old app keys to the new ones.

## Apps

- **An app's view is its root dir**: the top dir of its data log. The log is
  owned by the app's key. It is linked at `/system/appdata/<app id>` in the
  root of the person's tree.
- **A permission in the manifest and a grant at run time are the same
  thing**: a `Give` on the ID to the app's key, and a `Link` of that ID into
  the app's root dir.
  - For `[[permissions]] path = "/photos"`, the link is at the same path in
    the app's root: the kernel makes the dirs above it in the app's log. If
    the person has no `/photos`, the kernel makes it at install.
  - For a grant at run time (the picker, `fileos app answer` or
    `fileos app grant`), the link is at **`granted/<name>`**, where name is
    the dir's own name.
- The app sees the granted dir's own name, and **nothing above it**: not the
  path, not the dirs above, not the log.
- A grant to the owner's apps does not split the dir (see [Which dirs have
  their own log](#which-dirs-have-their-own-log)).
- **Watches are on dir IDs.** A change to a file fires the watches on every
  dir above it, through its place and through references to it, also from
  other logs (such as `granted/Photos` in the app's log, to the person's dir).
- **`wasi:filesystem`** becomes a real file system:

| Call                   | Planned                                                            |
| ---------------------- | ------------------------------------------------------------------ |
| `create-directory-at`  | `Create { kind: Dir }`                                             |
| `remove-directory-at`  | `Unlink` of an empty dir (`not-empty` when it is not)              |
| `unlink-file-at`       | `Unlink` of a file                                                 |
| `rename-at`            | A move (files and dirs), or a `Change` of the name in the same dir |
| `link-at`              | A reference to a file in a dir; for a dir it is `not-permitted`    |
| `metadata-hash`        | From the file's ID, so it is the same through every reference      |
| `link-count` in `stat` | 1: a file has one place, and references are not counted            |

A rename into a dir of another log does `Moved` and `Adopt`. The WIT does not
change.

## The command line and the gateway

The `space` group goes. `fileos fs` gets the rest:

```
fileos fs ls [<path>]                    the entries of a dir, with the display rule
fileos fs cat <path>
fileos fs put <path> [<file>]
fileos fs append <path> <text>
fileos fs rm <path>                      unlink (a place goes to the trash; a reference just goes)
fileos fs mkdir <path>
fileos fs mv <from> <to>                 a move; between logs, Moved and Adopt
fileos fs ln <dir> <path>                put a reference to a dir (or a file) into the dir at <path>
fileos fs share <path> <who> read|write|manage
fileos fs shares <path>                  the grants that cover <path>
fileos fs unshare <path> <who|grant id>
```

- `fs ln` with a path in this node's tree makes a link in the same log, or a
  link to another log. With `<dir>` as `fs share` prints it (the log and the
  ID, `<log>/<id>`; the log alone means its top dir), it places a dir that
  someone else shared.
- `fs share` splits the dir when it must, makes the grant, and prints what the
  other person gives to `fs ln`.
- Checkpoints are automatic: after every 1000 entries, as the policy is today.
- `fileos app grant <app> <path> <permissions>` uses the same `Give` and
  `Link` as the picker.

The gateway follows the command line:

- `/v0/space`, `/v0/mount` and `/v0/checkpoint` go.
- `/v0/fs/<path>` gets `POST ?mkdir`, `POST ?mv=<to>` and `POST ?ln=<dir>`.
  `DELETE` unlinks.
- `/v0/grants/<path>` is for `share`, `shares` and `unshare`.
- `/v0/apps/<app>/view` lists the app's root dir in place of the view files.

## Generated views

`/by-id/<id>` is made by the kernel. It is **read only and not stored**:
`/by-id/7Hq2…:0` opens the file with that ID, in any log that the node keeps,
when the reader may read it. Listing `/by-id` shows nothing, because it would
be every file. Apps see `/by-id` too, for the files in their own view.

Other `by-*` folders (`by-type`, `by-tag`, `by-date` from the EXIF of photos)
are **made by apps, as normal dirs with links**. The kernel gives the
mechanism (dirs, links, watches); which views to make is policy, so it is in
apps. This is like udev's `/dev/disk/by-id` and `/dev/disk/by-uuid`: one
thing, many places to find it.

## What does not change

Signed logs, the causal graph, strong removal, checkpoints, compaction,
retention, content in chunks, HPKE, epochs, identity and DID, sign-in, the
network, the node lists of events, and the WIT.

The formats of entries and of the store change, and nothing is released yet,
so **a node made before these changes must be made again**. There is no
migration.

## Order of work

Each step is one pull request. `main` is green after each one.

1. **This page.**
2. **`fileos-dir`** (done): rename the crate `fileos-space` to
   `fileos-dir`, and `Space` to `Log`. Dirs, `FileKind`, `Create { dir }`,
   `Link` (places and references), `Unlink`, the tree rule, the trash,
   `children()`. The `Summary` (`links` for live places, `refs` for live
   references), snapshots and the digest include kinds and membership (the
   digest counts links with both ends in the tree, and says if each is a
   place). Grants and keys by ID in the same step,
   so that no code is written for prefixes on a tree only to be taken out
   again: `Resource::Node`, `KeyRef::Dir`, `Wrapped.dir`, a key for each dir,
   `files.list` checked, `data.checkpoint`. The node keeps working with
   paths: it walks a path in a log, and makes the dirs that are not there. A
   remove is an `Unlink`; a rename to another dir is a `Change` with a place
   `Link` and an `Unlink` of every live place in the same entry (the node
   makes no references yet); the home names `.mounts/…` and
   `.views/…` are dirs inside each other. Simulation tests: concurrent moves,
   cycles, add-wins, grants and keys after moves, and the state made step by
   step against the state worked out from all entries.
3. **Split and moves between logs** (done): `Genesis { dir }`, `Adopt`,
   `Moved`, and the simulation tests in [At the same time as a
   split](#at-the-same-time-as-a-split). The split is an API of the node in
   `fileos-dir`; step 4 makes `fileos-node` use it.
4. **The node**: one root tree, `/system`, links in place of mounts, joining
   an identity with links, and a split before a grant to someone who cannot
   keep the log.
5. **Apps and `files.rs`**: app root dirs, `granted/<name>`, watches on dir
   IDs, real dirs in `wasi:filesystem`.
6. **The command line and the gateway.**
7. **`/by-id` and the display rule**, and no "space" left in the docs.
