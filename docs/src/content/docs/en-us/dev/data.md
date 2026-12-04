---
title: "Data: sync, conflicts, storage and keys"
description: How data is kept and synced with no ordering node, how conflicts are settled, how storage stays bounded, and how data is encrypted.
---

:::note[Status: built in part]
Most of this page is built, in `fileos-dir`, and the node runs on it: the
data model, conflicts, strong removal, content in chunks, checkpoints,
retention and [encryption](#encryption). Not built yet: checks on writes,
bookmarks, the authority path, budgets and CRDT files.
:::

:::caution[The plan is changing]
The new direction in
[Self-hosting: the authority, access and accounts](../selfhost/)
will change these parts of this page: no ordering node, the rules for a take-back at the same time as a write, "final" history at checkpoints, and epoch keys sent between members with HPKE.
:::

## Why there is no ordering node

In a network of people, we cannot take it that any node is always online
and never moves. A laptop sleeps, a phone changes networks, a box at home
loses power. If one node put all writes in one order, nobody could write when
it was away.

There is no way round this: with no node that is always there, and no
majority of nodes online, a system cannot both take writes at any time and
give every reader the newest data (the CAP theorem). We pick writes at any
time. Data is made correct by merging, not by an owner:

- **Every node can write at any time, also when offline.**
- **All nodes come to the same state** when they have the same operations,
  in any order.
- **An owner is only an aid** (for speed and less work), never what makes data
  correct.

## The data model

### Signed logs in a causal graph

- Every writer (a node or an app, by its key) has its own **append-only log**.
  Each entry is signed by the writer, names the entry before it in the same
  log by its hash, and names the entries of other logs that it depends on.
- Together the logs make a **causal graph** (a DAG): an entry comes after
  everything it names.
- An entry has a small **header** (writer, signature, place in the log,
  dependencies, the hash of the body) and a **body**. They are kept apart, so
  a body can be deleted and the chain of hashes stays good.

This is close to the format of [p2panda](https://p2panda.org): Ed25519,
BLAKE3, CBOR, one log for each author, and headers apart from bodies. We take
its format as our model.

### A space is a tree of dirs

Inside a space, files are kept **flat, by ID**, and a **tree of dirs** is on
top of them. The plan for this tree is in [Files and dirs](../dirs/).

- A **dir** is a file of kind dir. Its children are the files and dirs that
  are linked into it, by `Create`, `Link` and `Unlink` acts. A dir's children
  are an add-wins set: a link made at the same time as an unlink of it stays.
- A **name** is one part, such as `a.jpg`. A path such as `/photos/2026/a.jpg`
  is a walk from the top dir of the space, one part at a time.
- A **move** is an `Unlink` from the old dir and a `Link` into the new dir, in
  one entry. The file keeps its ID, and no data is copied.
- **A file or dir has one place: its parent dir.** Any other link is a
  reference by ID, as a symlink is: it gives no rights and carries no key. A
  file or dir with no live place is in the trash.
- Names are case-sensitive. They are not empty, not `.` or `..`, have no `/`
  or NUL in them, and are at most 255 bytes. (NFC form is not checked yet.)

Moves at the same time are the hard part of a tree: two moves can make a cycle
(A into B while B goes into A), or put one dir in two places. Every node uses
one fixed rule for this: the live places of files and dirs are taken in the
order of their act IDs, and a place takes effect only when the child has no
parent yet and the place makes no cycle. A dir whose places all lose goes
into the top dir. The
rule uses no clock, so every node gets the same tree. A write and a grant are
checked against the tree **in their causal past**, so a move made later does
not make an old write not valid.

People still see a tree, made by views: a holder mounts the grants it has at
names it picks. A space is the large unit of sync, owners and keys, like an S3
bucket, and it changes seldom.

### Each key merges by itself

- Writes to different keys never conflict.
- Concurrent writes to the same file are kept as **versions side by side**.
  No winner is picked without the user knowing (see
  [Conflicts](#conflicts-what-people-and-developers-see)).
- A file whose content is a CRDT (see [What the kernel gives apps](#what-the-kernel-gives-apps))
  is merged by the kernel, not kept as versions.
- There are no streams and no key-value store: everything is a file. A stream
  of records (a chat, a feed) is a directory with one small file for each
  record, named so that names sort by time and never meet. Different files
  never conflict.

## Access: grants, with strong removal

### Grants of exact permissions on files and dirs

Access is a **grant** of exact permissions (such as `files.read` or
`access.give`) on one file, or on one dir and everything under it in the tree
of its space, by ID, to an app, a person, a device or a group. A grant on a
dir goes with the dir when it moves. A grant can be given on to others, but only
made smaller. Every node can check a write with no network. There is no
authorization engine: rules are made by apps that manage files. The whole
model (content, files, spaces, principals, grants, views and events) is in
[The model: spaces, grants and views](../access/).

### When a removal and a write happen at the same time

This is the hardest question in access control with no ordering node. We use
the rule that [p2panda-auth](https://p2panda.org/2025/07/28/access-control.html)
calls **strong removal**:

- When someone's access is taken away, every operation they made
  **concurrently** with the removal is not valid. It stays in the graph, but it
  has no effect. Operations that depend on it are not valid either.
- It uses only causal order. No clocks, and every node gets the same answer.

Strong removal has one bad case: two managers who remove each other at the
same time are both removed, and the group may have no manager. So every
identity has an **owner root key**: the rotation key with the highest
priority in its [`did:fileos`](../identity/) DID. It can never be removed, and it
wins any conflict. Family and friends get access through groups, under it.

Strong removal is the one rule of the kernel, the same on every node.
Different rules for a set of files come from the app that manages them (see
[The model](../access/)).

**Times are never used for access.** A clock that is wrong, or a node that
lies about the time, must not be able to take or keep access.

## Consistency

### What is promised

- **All nodes come to the same state** (strong eventual consistency).
- **In one session, you always see your own writes, and you never see older
  data than you saw before** (read-your-writes, monotonic reads).
- **Between devices, a write is seen in seconds** when they are online, but
  not at once.

### Stickiness and bookmarks

We take the way of [Cloudflare D1's Sessions API](https://developers.cloudflare.com/d1/best-practices/read-replication/):

- **Stickiness:** a session stays on one node, usually the node on your
  device. That node puts its own writes into its view at once, so you see
  them.
- **Bookmarks:** each answer has a `FileOS-Bookmark` header: the heads of the
  graph that the answer was made from. The app sends it back with its next
  request. A node that has not yet seen those entries waits for them, or
  sends the request to a node that has.

### Rules that need agreement

Some rules cannot be kept by merging, because each node decides alone: a name
that must be unique, a booking that must not be made two times, a number that
must not go below zero. For these few cases there is an **authority path**:
the app says that a write must be agreed by one named node (by default, a
node of the owner). If that node cannot be reached, the write fails. It is
never kept in secret and merged later.

## Conflicts: what people and developers see

A CRDT promises that all devices end with the same data. It does not promise
that the data is what anyone wanted. A conflict is not taken away; it is
settled by a fixed rule. These still happen:

- **The same value written at the same time.** With "last writer wins", one
  write is lost. With a multi-value register, both are kept and the app
  chooses.
- **Text written at the same place at the same time.** Some algorithms mix the
  letters of the two writes. Newer ones such as
  [Fugue](https://arxiv.org/abs/2305.00583) keep this very small.
- **Moves.** Concurrent moves in a list can make two copies, and in a tree they
  can make a cycle. (fileOS settles this with a fixed rule: see
  [A space is a tree of dirs](#a-space-is-a-tree-of-dirs).)
- **A delete at the same time as an edit.** Most often the delete wins, and the
  edit is lost.
- **Rules about meaning** (unique names, two bookings, below zero). A CRDT
  cannot see these. See [Rules that need agreement](#rules-that-need-agreement).

### Defaults

| Data                  | Default                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------- |
| Whole files           | Keep all versions. Never pick a winner in secret. The system shows "N versions" and lets you choose           |
| Data files of apps    | As for files; or a CRDT file (such as a map with last writer wins for each field) where the app wants merging |
| Documents (rich text) | A text CRDT (Fugue-based), with full history; drafts and review for written work                              |
| Rules about meaning   | The authority path, or a fix that the user can see                                                            |

### What people see: a simple page and an advanced page

The kernel's interface (`fileos.localhost`) shows conflicts and rollbacks in the
same way for every app and file:

- **The simple page** says what to do: for versions side by side, "keep mine",
  "keep theirs" or "keep both"; when data was rolled back, one sentence on why
  ("3 changes by Ann were undone because her access was taken back"); when
  changes made offline were put on top again, one sentence and a link.
- **The advanced page** is for people who want to know what happened: the full
  history and timeline of a file, by author and device; the difference between
  any two versions; going back to any version; the causal graph; and why a
  checkpoint or strong removal made an action not valid.

### What the kernel gives apps

- **Files whose content is a CRDT**, which the kernel merges: registers (last
  writer wins, and multi-value), maps, counters, text, movable lists and
  movable trees. A CRDT file is a kind of file, not a separate store. They are
  built on one library, [Loro](https://github.com/loro-dev/loro) (MIT), which
  has movable lists and trees and can cut old history. Its cost is to be
  measured before it is taken.
- **History that keeps everything** (inside the retention policy), so a write
  that "lost" can always be found.
- **One conflict interface and one system view** of versions, not one for each
  app.
- **Checks on writes** before a write is taken, and **watch events** after a
  merge, where an app can fix what its rules do not allow (see
  [The model](../access/#checks-on-writes)).
- **The authority path**, as a policy that can be changed.

## Storage that does not grow without end

Data that grows with time, and not with what people care about, is a main
reason why software is hard to run yourself. So this is a rule:
**no kind of data grows without a limit by default.** Every kind of data has
an owner, a time it is kept, and a plan for when space runs out.

| Data                   | How it is kept bounded                                                                                                             |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Content now            | Grows only with what people add                                                                                                    |
| Old versions           | Retention policy, thinner with age                                                                                                 |
| Logs, headers, deletes | Made smaller at checkpoints                                                                                                        |
| Caches and indexes     | A budget; the least used go first; never backed up; can be made again                                                              |
| Data kept for others   | A quota for each person; relay and mailbox data ends after a time                                                                  |
| Address records        | In memory only; each ends after a day; at most 256 on a node                                                                       |
| Rendezvous records     | In memory only; they end; limits on records, places, and on writes and records for each IP address                                 |
| The `make` of changes  | On the authority; only for changes that made an ID; kept for the last 16384 records, then a change signed again with it is refused |

### Retention: thinner with age

As in Time Machine, restic's `forget --keep-…` and Syncthing's staggered
versions. The default:

- the last 24 hours: one version each hour;
- the last 30 days: one version each day;
- older: one version each week, with a limit.

It is a policy for each space. A file or dir with no live place is in the
trash. The time it went there is the time of the latest `Unlink` of it, or of
a dir above it. At a checkpoint, what has been in the trash longer than the
retention (`deleted_days`) is dropped. The top dir is never dropped.

### Chunks named by content

Files are cut into chunks at points that the content decides
(content-defined chunking, as in restic and borg), and each chunk is named by
its BLAKE3 hash. A new version keeps only the chunks that changed. The same
content in two files is kept once. Sync sends only the chunks that are
missing. So old versions cost about as much as the bytes that changed, not
the size of the file.

### Checkpoints: smaller logs and final history

The owner of a space (at the end of its chain of owners), or a principal
with `data.checkpoint` on its top dir, signs a **checkpoint** from time to time (a policy:
for example once a day, when a device of the owner is online). When nobody who
may sign is online for a long time, checkpoints wait, and so does compaction:
data is right, it only takes more space for a time. A checkpoint says:
"the state up to these heads is final".

- **Compaction.** History before an owner-signed checkpoint becomes a
  snapshot, on every node, at once when the checkpoint comes in. So on every
  node the state after a checkpoint is its summary and the entries after
  it. Other checkpoints keep the log that shows the right to sign.
  Only the entries that the retention policy keeps stay, deletes
  ("tombstones") go, and access control keeps only the members at that point,
  as Kafka does for each key. New nodes can start from the snapshot. Old bodies can be
  deleted first, and the small headers at the next checkpoint. Loro can cut
  history in the same way (shallow snapshots).
  Entries made at the same time as the checkpoint have no effect: they go
  too, and only their hashes stay, as long as deleted files do.
- **Limit for now: two checkpoints at the same time.** When the owner and a
  holder of `data.checkpoint` make checkpoints at the same time (neither in
  the past of the other), a node that has both finds the state of one of
  them wrong. A node that got only that one first took it as its base, and
  can have another state until a later checkpoint.
- **Finality.** An entry that comes after a checkpoint but says it is older is
  not taken. Without this, a stolen device could make writes that say they
  are old, and nobody could tell them from a late honest write.
- **A device that was offline for a long time.** Its changes that are older
  than the checkpoint are put on top again as new entries, as `git rebase`
  does, and the user is told. Where they meet other changes, the result is
  versions side by side. Nothing is lost, but nothing is merged in secret.

### A budget that people can see

- `fileos node status` says where the space goes: content, old versions,
  metadata, caches, and data kept for others.
- People can set a budget. When it is nearly full, the kernel makes room in
  this order: caches first, then thinner old versions, then no new data for
  others. Last, it tells the person. Content that the person has now is never
  deleted by the kernel.
- An app's data to keep is files in the home space; its derived data is cache
  files on each node (`/cache` in its view). Cache files count against the
  budget and can be deleted at any time: each app has a cache budget on each
  node (256 MiB by default), and when it is full the files used least
  recently go first.

## Encryption

### Forward secrecy, and where it means something

Forward secrecy means: if a key is stolen today, older data stays safe. For
data that is **still kept**, this is not possible: whoever has today's key
can read what you can read. Systems with CRDTs, such as Keyhive, give it up
for this reason. Forward secrecy means something in three other places, and
we keep it there:

| Where                     | How                                                                                                          |
| ------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Deleted or compacted data | **The key is destroyed** with the data, so copies anywhere are of no use                                     |
| Moving over the network   | libp2p's Noise already gives it                                                                              |
| "Burn after reading" chat | A double ratchet for that conversation, if the person wants it (new devices then cannot read older messages) |

### Keys that follow dirs

A grant can be on a dir deep in a space, or on one file. A read grant must
give the keys of that part only. So keys follow the tree of dirs, in the way
of Cryptree (Grolimund and others) and Tahoe-LAFS:

1. **Each chunk is encrypted with a random data key.** A file's data key is
   kept encrypted with the key of its parent dir (key wrapping). References
   carry no key.
2. **In each epoch, every dir has its own random key**, wrapped under the key
   of its parent dir. The key of the top dir is the root key of the epoch.
   Whoever has the key of `2026/` in space `S1` can open the keys of
   everything under it, but not the key of the whole space or of `private/`.
3. **A read grant gives the key of what it is on.** Mom, with a grant on
   `2026/`, gets the key of `2026/`; an app with a grant on one file gets the
   data key of that file only.
4. **A move wraps one key again.** Moving a dir wraps only its own key under
   its new parent's key, whatever its size. Moving a file wraps its data key
   under the new dir. When a move at the same time as a new epoch leaves a
   key only under the dir it left, a node wraps it again under the dir it is
   in now, in a `Keys` act with no epoch (this needs `files.change` on it). When a dir has no key in the
   newest epoch, the node starts a new epoch.
5. **When a device loses access** (a take-back, a device taken away from an
   identity, a new signing key, a member taken out of a group), the space
   gets a new **epoch**: every dir gets a new random key, from the top dir
   down (dirs in the trash go under the top dir), and the data key of each
   file is wrapped again under its parent dir (the data is not encrypted
   again). A new version of a file gets a new data key. The new keys go to
   everyone who still has a read grant: this is post-compromise security.
   Today the whole space changes epoch; changing only the part that the
   grant reached can come later.
6. **Delete means destroy the key** (crypto-shredding). A checkpoint keeps
   only the sealed keys that the files it keeps still need. When a file is
   dropped from the trash, or an old version leaves the retention
   policy, its data key and the keys of old epochs that nothing uses are
   dropped with it. Copies of the ciphertext on friends' nodes and in backups
   are then only bytes. We cannot make a friend's node delete your data;
   this makes it not matter.

Who may give access to a part may give its keys. A device that may read a
part may also give its keys to another device that may read it, such as
another node of the same person; this leaks nothing, and so a person's nodes
pass keys to each other when the owner is offline.

Which device has which key is in the open: every node can see it, and the
owner's node uses it to send the keys that readers do not have yet. The keys
are not. **Not encrypted:** the names of files, their sizes, and who wrote
what and when; a node that keeps a space checks every entry, so it must see
them. A node that only keeps a space (`data.keep`) gets no keys and sees only
ciphertext.

### Giving out keys: HPKE

The device that makes or changes a read grant sends the key of what it is on
with **HPKE** (RFC 9180) to each device of each principal that has a read grant
on it.

- With two changes at the same time, both keys are good for reading, and new
  writes use one of them by a fixed rule. No ordering node is needed.
- The cost is one HPKE message for each device. A family space of 10 people
  with 3 devices each is 30 messages, for a change that seldom happens.
- **Each device has a recipient key**, an X25519 key that it uses only to
  get keys, and shows it in each space it may read (`Act::Recipient`). Keys
  are sealed to the newest recipient key of a device, never to its ed25519
  key: that key cannot be changed, so whoever stole it later could open
  every key ever sealed to it.
- **A device changes its recipient key every 30 days** (a policy) and keeps
  only the one before it, so older secrets are destroyed. Other nodes seal
  the keys again to the new one.
- **Each epoch lasts at most 30 days** (a policy), the time deleted files
  stay in the trash. So keys of deleted data, and keys sealed to old
  recipient keys, stop being of use: a deleted file cannot be opened
  anywhere, even from copies, about 60 days at most after it was deleted.

We looked at three group key agreements:

| Protocol                                    | Why not now                                                                       |
| ------------------------------------------- | --------------------------------------------------------------------------------- |
| MLS (RFC 9420)                              | Needs exactly one commit in each epoch, so it needs an ordering node              |
| DCGKA (Weidner, Kleppmann and others, 2021) | The best fit, but its only Rust code (p2panda's) has open findings from its audit |
| BeeKEM (Keyhive)                            | A good fit, but it is not ready ("do not use in production"), with no audit       |

HPKE is simple, uses standard parts, and is enough for small groups. When
DCGKA or BeeKEM is ready and audited, we can move to it for stronger forward
secrecy. The crate is [`hpke`](https://github.com/rozbb/rust-hpke) 0.15
(pure Rust, builds for WebAssembly). There will be an outside security audit
before this is used for real data.

## Still open

- How the interface tells people that data they already had was rolled back
  (by strong removal, or by a rebase after a checkpoint).
- How direct file writes (the command line) and app writes fit the same rules.
- A space shared by several identities: who signs its checkpoints, and whose
  nodes handle its events.
- The cost of Loro, measured with `budget`.

## Projects we learn from

| Project                                                                                       | What we take                                                    |
| --------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| [p2panda](https://p2panda.org)                                                                | The log format; strong removal (p2panda-auth)                   |
| [Keyhive](https://www.inkandswitch.com/keyhive/notebook/)                                     | The Relay access; why forward secrecy is given up for history   |
| [Willow and Meadowcap](https://willowprotocol.org)                                            | Access by path prefix; why time must not decide access          |
| [Matrix state resolution](https://spec.matrix.org/latest/rooms/v2/)                           | A rule for access in a graph, proven at scale, and its problems |
| [Cloudflare D1](https://developers.cloudflare.com/d1/best-practices/read-replication/)        | Bookmarks for consistency in a session                          |
| [Loro](https://github.com/loro-dev/loro), [Automerge](https://github.com/automerge/automerge) | CRDTs for app data                                              |
| [Upwelling](https://www.inkandswitch.com/upwelling/)                                          | Automatic merge is necessary but not enough; people review      |
| restic, borg, Time Machine, Syncthing                                                         | Chunks, and retention that gets thinner with age                |
