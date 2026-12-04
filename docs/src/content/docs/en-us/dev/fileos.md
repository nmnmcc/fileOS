---
title: "Architecture: fileOS"
description: The kernel is a file system that syncs between nodes, with no ordering node, and with access in grants. Every feature is a WebAssembly app.
---

:::note[Status: built in part]
The kernel on this page is built: spaces, files, grants, sync with no
ordering node, checkpoints, and the node, store, network, runtime and
gateway on top of it. [What is built](#what-is-built) says what is not yet.
The name "fileOS" is a working name.
:::

:::caution[The plan is changing]
The new direction in
[Self-hosting: the authority, access and accounts](../selfhost/)
will change these parts of this page: sync with no ordering node.
:::

:::tip[Planned: one tree of files and dirs]
The next changes replace spaces, mounts and views with one normal tree: a
dir is a file, every file has an ID, and logs are hidden. The design is in
[Files and dirs: one tree](../dirs/). This page says how the code works
today.
:::

## In one sentence

**The kernel keeps only facts: data, signatures, grants and transport. Every
feature is WebAssembly code that the user picks, as an app.**

## Why one base

When a system has many separate ideas (groups, items, grants, tokens,
replicas, relays, plugins), each new feature brings one more idea. Each idea
needs its own code, its own tests and its own rules for sync.

fileOS has one base, and everything is made on top of it. It took its first
idea from IPFS: content is named by its hash. But it is much smaller than
IPFS, because it is made for the computers of people and families, not for a
global network:

- No global DHT for content. Nodes find each other through people.
- Nothing is public by default.
- A node does not keep anything that it did not agree to keep.

## The model

The model has seven ideas: **content, files, spaces, principals, grants,
views and events**. Each is on [The model](../access/), with what is made one
and what is kept apart, and why. In short:

| What you see               | What it is                                                    |
| -------------------------- | ------------------------------------------------------------- |
| A shared album or drive    | A space, with grants for the family                           |
| A chat                     | A directory with one small file for each message              |
| A group of people          | A group: a principal with members, owned by a key or a group  |
| A person with many devices | An identity (`did:fileos`) and its nodes                      |
| A backup or a relay        | A node with `data.keep` on a space                            |
| Installing an app          | Putting the app into a space mounted at `/apps/<name>`        |
| What an app may do         | Grants to the app's key, from the permissions in its manifest |
| Taking access back         | A take-back; what was given on from it goes too               |
| Moving to a new server     | Letting a new node keep your spaces                           |

## Layers

```
┌───────────────────────────────────────────────────┐
│ Apps (WASM)  photos chat …                        │
├───────────────────────────────────────────────────┤
│ WIT: wasi:filesystem, wasi:http, fileos:app       │
├───────────────────────────────────────────────────┤
│ Kernel: spaces · grants · sync · checkpoints ·    │
│         app runtime · gateway                     │
├───────────────────────────────────────────────────┤
│ wasmtime · libp2p · disk                          │
└───────────────────────────────────────────────────┘
```

The kernel has no "should" in it about data. It does not know what a photo,
a chat or a password is. Where it must decide (when to make a checkpoint,
which old versions to keep), it has a policy with a default that can be
changed.

## The kernel

### Spaces and their logs

A **space** is the unit of sync, owners, keys, checkpoints and retention.
Its ID is the hash of its first entry, so it proves itself.

- Every writer (a node or an app, by its key) has its own **signed log** in a
  space. Each entry names the entries it comes after, so the logs make one
  **causal graph**. There is no ordering node: every node writes at any
  time, also offline, and every node with the same entries gets the same
  state, in any order.
- Inside, a space is a **tree of dirs**, from its top dir. A dir is a file
  of kind dir; its children are the files and dirs linked into it. A file or
  dir has one place, its parent. Any other link is a reference by ID, like a
  symlink, and gives no rights. When two moves at the same time
  would make a cycle, every node settles them with the same fixed rule. The
  node and the command line still use paths in a space, walked from the top
  dir.
- A **file** has a fixed ID: the place of the act that made it. A rename is a
  new version, and a move is an `Unlink` and a `Link` in one entry; both keep
  the ID. When two devices change a file at the same
  time, both versions are kept, side by side.
- **Content** is cut into chunks at points that the content picks, and each
  chunk is named by its hash. A new version keeps the chunks that did not
  change, and sync sends only what is missing.

Details: [Data](../data/).

### Grants

Access is a **grant**: allow or deny, exact permissions (`files.read`,
`access.give`, `data.keep`, …), on one file, or on one dir and everything
under it, by ID, to a key or a group. A grant on a dir goes with the dir when
it moves. A grant is given on only the same or smaller.
Taking one back takes back what was given on from it. A deny wins.

With no ordering node, a take-back and a write can happen at the same time.
The kernel uses **strong removal**: what someone did at the same time as their
access was taken back has no effect. Every node gets the same answer from the
causal graph alone, with no clock.

A node may keep a space only when its key has `data.keep` or `files.read` on
the whole space, so a space never goes to a node that was not given it.

Details: [The model](../access/).

### Checkpoints

The owner of a space, or a principal with `data.checkpoint`, signs a
**checkpoint**: the hash of the state in its past. Then:

- at an owner-signed checkpoint, every node **compacts** at once when the
  checkpoint comes in. It keeps the state at that point as a base and drops
  the entries before it;
- a new node can start from an owner-signed **snapshot**. It needs the log
  to check the right to sign a checkpoint made with a grant;
- old versions get **thinner with age**, as the retention in the checkpoint
  says, and files in the trash (with no link to them) go after a time;
- changes made offline at the same time as a checkpoint are **written again
  on top** by the author's node, and the person is told.

A node makes a checkpoint of a space it owns after 1000 entries (a policy).

### Paths on a node

A node has a **home space**. Other spaces are mounted in it at names, so
`/photos/2026/a.jpg` is the name `2026/a.jpg` in the space mounted at
`photos`. A mount is a small file in the home space, under `.mounts/`. When
two nodes of a person mount at one name at the same moment, the mount file
with the lowest ID keeps the name, and the other is at a second name such as
`/photos~1a2b3c4d` (see [Apps as workers](../workers/)). The node keeps
the mounts in memory, and reads them again only when the home space changes.

```
/photos/...            a space, mounted
/apps/Photos.app/...   the space of an app
/identity/...          the identity space: the DID log and node certificates
```

## Sync and the network: libp2p

We use [libp2p](https://libp2p.io) for the network and do not make our own.

| What we need                       | What libp2p gives                                |
| ---------------------------------- | ------------------------------------------------ |
| Node identity                      | PeerId, made from the ed25519 key of the node    |
| Encrypted transport                | TCP with Noise and Yamux                         |
| No public IP address and no domain | AutoNAT, DCUtR (hole punching), Circuit Relay v2 |
| Finding nodes on the home network  | mDNS                                             |
| Our own sync protocol              | request-response                                 |

We do not use the IPFS parts: no bitswap and no DHT. Nodes are found through
rendezvous nodes and the nodes of people you know (see
[Identity and finding nodes](../identity/)).

How sync works:

- Two nodes say how long each log of each space is, and send each other the
  entries that the other does not have, only for spaces the other may keep.
- They also send their heads (the entries that no entry comes after). A log
  can have two entries with one number, when its node wrote the acts of a
  stale entry again on top; the heads bring the one that numbers do not.
  When entries wait for entries that still do not come, the node asks that
  peer for them by hash (`WantEntries`), once each and at most 64 at a time.
  It never asks for the whole space for this, because anyone can send an
  entry that waits for ever.
- New entries go to every connected node that may keep the space, and are
  sent on from there.
- A node that is far behind can start from the last owner-signed snapshot.
- A node asks for content by hash. If the request fails or takes too long,
  the node can ask again.
- The sync protocol is sans-IO. `fileos-net` connects it to libp2p, and
  `fileos-sim` to a simulation in memory.
- `fileos-net` carries only bytes. A line to another end is a link (a
  number), and bytes go on numbered channels of a link. The node puts its
  messages into bytes itself: sync messages go on channel 1. The network
  does not know what the bytes mean, so the same edge stays when the inside
  changes to WebRTC. Signaling through rendezvous nodes comes then.

## The app runtime: wasmtime

We use [wasmtime](https://wasmtime.dev) and do not make our own. An app is a
component of the `app` world in `wit/fileos.wit`:

| Interface                | What it does                                                                                 |
| ------------------------ | -------------------------------------------------------------------------------------------- |
| `wasi:filesystem`        | The app's view as files, checked against the grants; cache files on this node under `/cache` |
| `fileos:app/log`         | Messages for people                                                                          |
| `fileos:app/access`      | Ask the person for access through the picker; share a file with another app                  |
| `wasi:clocks/wall-clock` | The time, for names that sort by time                                                        |
| `wasi:http` (out)        | The requests for the app's own origin, `<app-id>.localhost`, schedules and watches           |

Rules for apps:

- Apps are **workers**: each event and each request gets a new instance,
  with limits on memory and fuel, and nothing stays in memory between them.
- **Apps work together only through files.** One app writes; another app
  watches. There is no other way for apps to talk.
- Our own apps and other people's apps use the same interface and the same
  sandbox.

The next steps for apps (workers, `wasi:filesystem`, watch options, the
picker) are in [Apps as workers](../workers/) and [The model](../access/).

## App bundles

An app is a folder, as on macOS: `manifest.toml`, components in `bin/`, the
web interface in `ui/`, and `resources/`. To move it as one file,
`fileos app pack` makes an `.app` file: a zip with no compression, the manifest
as it is, and the rest in `payload.tar.zst`.

```toml
id       = "photos"
name     = "Photos"
kind     = "app"
version  = "1.4.0"
build    = 142
requires = "fileos:app@0.1.0"
main     = "bin/app.wasm"

[[permissions]]               # the most the app may get
path   = "/photos"
access = "read-write"         # a template: read, read-write, manage
reason = "reason.photos"      # the text is in resources/locales/

[[watch]]
path = "/photos"
```

When an app is installed, it goes into a space mounted at `/apps/<name>`,
and its key gets the grants that its manifest asks for. Its key comes from
the node key and the ID in the manifest, so an update does not need access
again.

## The gateway

The gateway is one HTTP port on this machine. Sync between nodes does not use
it. It gives the kernel API at `fileos.localhost`, and each app's requests at
its own origin, `<app-id>.localhost`. Apps get no cookies and never handle
keys. See [HTTP and the browser](../http/).

## Everyday features are apps

| App        | What it uses                                     | What it gives                             |
| ---------- | ------------------------------------------------ | ----------------------------------------- |
| **photos** | Watches `/photos`, keeps an index in cache files | Sizes of photos, a gallery, upload        |
| **chat**   | One file for each message, in `/chat/<room>/`    | Chat                                      |
| **search** | Watches what it may read                         | Full-text search                          |
| **dav**    | `/contacts`, `/calendar`, `/files`               | CardDAV, CalDAV, WebDAV                   |
| **vault**  | Files under `/vault`                             | The Bitwarden API                         |
| **backup** | Only `data.keep`                                 | Backups to a directory or a friend's node |

Photos and chat are built now. The others will come. They use the same
interface and sandbox as everyone else's apps.

## Crate layout

```
crates/
  fileos            the program; only joins the parts together
  fileos-node       puts the kernel together into one node
  fileos-gateway    the gateway
  fileos-runtime    the app runtime (wasmtime): .app files and apps
  fileos-net        libp2p
  fileos-store      disk: the node key, logs and bases of spaces, content
  fileos-dir        logs (spaces): files and dirs, grants, keys, checkpoints, sync (sans-IO, portable)
  fileos-id         identities: did:fileos, node certificates, links (portable)
  fileos-wire       frames on WebRTC data channels (portable; not used yet)
  fileos-core       hashes, keys, signatures, CBOR (portable)
  fileos-sim        a simulation of many nodes, for tests
apps/
  fileos-app        the Rust SDK for apps (MIT OR Apache-2.0)
  photos, chat      the apps that come with fileOS
wit/fileos.wit      the app interface
```

Dependencies go down only. Apps depend only on `fileos-app`.

## What is built

| Part                                                                         | Built                                      |
| ---------------------------------------------------------------------------- | ------------------------------------------ |
| Signed logs in a causal graph, with no ordering node                         | Yes (`fileos-dir`, tested in `fileos-sim`) |
| Files with fixed IDs, versions side by side, content in chunks               | Yes                                        |
| Files and dirs with IDs: moves, links, the trash, one tree                   | Yes (`fileos-dir`, tested in `fileos-sim`) |
| Grants: permissions, on files and dirs, give on, take back, deny             | Yes                                        |
| Strong removal                                                               | Yes                                        |
| The state made step by step for new entries on top                           | Yes (`fileos-dir`, tested in `fileos-sim`) |
| Groups, owned by keys or by groups                                           | Yes                                        |
| Checkpoints, compaction, snapshots, retention                                | Yes                                        |
| The node, store, network and gateway                                         | Yes                                        |
| Identities: `did:fileos`, node certificates, an identity space               | Yes                                        |
| Apps over `wasi:http`, with the photos and chat apps                         | Yes                                        |
| Encryption: keys that follow dirs, HPKE, crypto-shredding                    | Yes                                        |
| People as principals (an identity acts for its devices)                      | Yes                                        |
| Views for apps, private app data, grants given at run time                   | Yes                                        |
| The picker, sharing between apps                                             | Yes                                        |
| Apps as workers: a new instance for each event                               | Yes                                        |
| Schedules: a request from the kernel to the app                              | Yes                                        |
| Watch options: recursive, kinds, filter, include, batch, since               | Yes                                        |
| Apps that belong to the identity, the same on every node                     | Yes                                        |
| Apps of a node move to the identity when it joins                            | Yes                                        |
| Two mounts at one name: settled the same way on every node                   | Yes                                        |
| Changes and schedules on the first online node, with fallback and heartbeats | Yes (`fileos-dir`, tested in `fileos-sim`) |
| Addresses `<app>.localhost`, on the node that gets the request               | Yes                                        |
| `wasi:filesystem` for apps (`std::fs` works)                                 | Yes                                        |
| Sign-in for people (OAuth with PKCE and DPoP)                                | Yes                                        |
| Signed URLs (URI Signing, RFC 9246)                                          | Yes                                        |
| The kernel as an OpenID Provider (ID tokens, Discovery, JWKS)                | Yes (`EdDSA` only)                         |

## Costs and open questions

1. **The state is made step by step** when new entries come after every
   entry that a node has: that is the common case, when a node writes on top
   of what it has. Entries made at the same time as others (after a node was
   offline) make the node work the state out again from all entries;
   checkpoints keep that small. A test in `fileos-sim` makes sure that the
   two ways give the same state for random histories. With 5000 files, 5000
   writes take 0.7 s (they took 17 s when every change worked out all of the
   state).
2. **Names and sizes are not encrypted.** Content is; names, sizes and who
   wrote what are in the open, because every node checks every entry. Each
   device gets keys with a recipient key that it changes every 30 days (see
   [Data](../data/)).
3. **Reading part of a space** (one dir or one file) is not yet sent to
   other nodes: a node keeps a whole space or none.
4. **Asking for content** looks over all the content of a space each time
   content comes, so the first sync of a large space is slow (5000 files:
   2.4 s).
5. **Two entries at one number** in one log are taken, and both are kept;
   nothing marks the log as forked, and a node can make as many as it likes.
   A stale entry can also become valid again: a checkpoint that was not made
   by the owner can stop being valid through strong removal, after the node
   wrote the acts of the stale entry again on top and after other nodes
   compacted it away. Then nodes can have different states. The state named
   in a checkpoint is checked in step 3 only, as it is the state after strong
   removal: so a checkpoint with a wrong state still makes the entries made
   at the same time as it stale, and their authors write them again. Entries
   that wait for entries that never come are kept, with no limit yet.
6. Speed of WASM and of the kernel on home hardware is not measured yet.

## Next steps

1. The result of an event and its "done" mark written as one batch.
2. Files in chunks through `wasi:filesystem`, with no full copy in memory.
