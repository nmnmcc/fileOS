---
title: "Apps as workers"
description: Apps belong to an identity and sync with it, are found by the identity, and run as event-driven workers on the nodes that people choose.
---

:::note[Status: built in part]
Built: a new instance for each event and each HTTP request, all the watch
options (named watches with `include`, `batch` and `since`), schedules,
`wasi:filesystem`, apps that belong to the identity and sync, lists of nodes
for each event with fallback and heartbeats, requests sent between nodes, and
the address `<app>.localhost`. Not built yet: `diff` for CRDT files, and the shared
domain.
:::

## Apps belong to the identity, not to a node

Files sync between the nodes of an identity, so apps must too. Otherwise each
device has its own copy of an app, with its own address, its own access and
its own data, and the person does not get one experience.

- **Every identity has a home space** that syncs to all of its nodes. It keeps
  the person's apps, their settings and the view of the person: which grants
  are mounted at which names (`/photos`, …). A node keeps only what is about
  that machine apart: its caches and settings.
- **An app is installed into the home space.** Every node of the identity gets
  the same app.
- **An app has one name in an identity**, and its address is the same on every
  device: `http://photos.localhost:7341/`.
- When a name is used again by a different app, the kernel sends
  `Clear-Site-Data` on its first answer, so that the browser data of the old
  app is not given to the new one.
- On a device with no node, an app is at `<app>.<identity>.<shared domain>`,
  and the request goes to a node of the identity that is online, found
  through [rendezvous](../identity/).
- **An app acts with one key on every node.** The home space keeps a seed
  for app keys (encrypted, as all content is, so only the nodes of the
  identity read it), and app keys come from it. So access is given once, not
  once for each node.

How it is built:

- The home space is **owned by the identity** (`did:fileos`), so every node of
  the person may write in it, as the `Vouch` in it shows. Its ID is the file
  `/home` in the identity space.
- **A node that has the home space uses it as its home**: its mounts, the
  views of its apps and its apps are there. A node that joins brings the
  mounts it had. So `/photos` mounted on one node is there on every node.
- **Apps that a node had before it joined move with it**, when it uses the
  home space of the identity and the seed of app keys is there: their space,
  their private data space and the mounts in their views. In the home space
  of the identity, an app acts with a key from the seed there, not with the
  key it had, so the old key (the owner of the private data space) gives the
  new key every permission on that space, and each grant in the view is
  given again to the new key, and the old one is taken back. What has moved
  goes from the node's own home, and each step first looks at what is done,
  so a move that stopped part way goes on later and does nothing two times.
  The app keeps what it had, and every node of the person runs it. When the
  identity has the same app (by the ID in its manifest) already, the node
  uses that one; what the app had on the node stays in its old space, and
  the node says so in its log.
- **A limit:** app keys come from the seed that every node of the person
  reads, and the old key of a moved app comes from the node key. A node that
  is taken out of the identity still has them, so it can still act as the
  app, and as the owner of a moved app's data space. Giving apps new keys
  when a node is taken out is not built yet.
- **Two nodes that mount at the same name at the same moment**, when they
  are not in touch, both make a mount file with that name. Every node
  settles it the same way, from all the mount files, also the ones whose
  content is not here yet: the mount file with the lowest ID (the hash of
  the entry that made it, then the place of the act in it) keeps the name.
  Each other one is at the name with `~` and the first 8 characters of its
  file ID, such as `/photos~1a2b3c4d`, or with more characters when that
  name is taken too. No two mounts have one name, no mount is lost,
  `fileos node status` shows both, and the node says so in its log once.
  Take one away with `fileos fs rm /photos~1a2b3c4d`, or mount it again at
  another name. A moved app whose name is taken gets a second name by the
  same rule.
- **When an app is in the home space and not running on a node**, the node
  gets the app's space and starts it, with the same ID and key. The app's
  files and its private data space are shared with the identity (the private
  data only to keep: only the app reads it).
- Every node that runs an app holds its key; keys for it are sealed to a
  recipient key that comes from the app key, the same on every node.

## Apps are workers, not servers

An app does not run all the time. It wakes up for an event, does its work,
and stops. This is the model of Cloudflare Workers and of the service workers
of browsers.

**There are three kinds of event**:

| Event      | When                                       | Interface                               |
| ---------- | ------------------------------------------ | --------------------------------------- |
| `fetch`    | An HTTP request comes for its origin       | `wasi:http/incoming-handler` (standard) |
| `watch`    | A file or a prefix it watches changes      | `fileos:app/events`                     |
| `schedule` | A time given in the manifest, as cron does | `fileos:app/events`                     |

Time is not data, so it is not a file: a `schedule` is listed in the manifest,
as Cloudflare's Cron Triggers are. Every other "event" is a watch on files:

| What the app waits for | What it watches                                                                               |
| ---------------------- | --------------------------------------------------------------------------------------------- |
| Changes to data        | The files or directories                                                                      |
| Grants coming or going | `/granted/` in its view (see [The model](../access/))                                         |
| Messages               | Its inbox prefix: a message is a file that the sender writes there, with `files.create` on it |

So subscribing is only `files.watch` on a path, and the person sees and gives
it as any other permission.

**A watch takes options when the app subscribes**, as a callback does (as with
CouchDB's `_changes` and Kubernetes' watch):

| Option      | What it does                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------------ |
| `recursive` | Also the directories under the path                                                                    |
| `kinds`     | Which changes: made, changed, deleted                                                                  |
| `filter`    | Only names or types that match, such as `*.jpg` or `image/*`                                           |
| `include`   | `none` (paths only), `meta` (size, author, version), `content` (with a limit), `diff` (for CRDT files) |
| `batch`     | How many changes, or how long to wait, before one call                                                 |
| `since`     | Go on from a position given before                                                                     |

They are in `[[watch]]` in the manifest. `recursive` (on when not given),
`kinds` and `filter` (patterns with `*` and `?`, on the last part of the
name) work on every watch. A watch with no `name` calls `on-change` once for
each path.

A watch with a **`name`** may also have `include`, `limit`, `batch` and
`since`. Its changes do not come through `on-change` but, as with schedules,
as a request to the app's own `wasi:http` handler. So it needs nothing new in
the app interface, and the SDK reads the request (`fileos_app::watch::parse`):

```toml
[[watch]]
name      = "photos"            # POST /.well-known/fileos/watch/photos
path      = "/photos"
filter    = ["*.jpg", "*.png"]
kinds     = ["made", "changed", "deleted"]
include   = "content"           # none (the default), meta or content
limit     = 262144              # with content: the most bytes (1 MiB when not given)
batch     = { changes = 50, wait = "100ms" }  # 100 changes and no wait when not given
since     = "last"              # last (the default) or now
```

```text
POST /.well-known/fileos/watch/photos
fileos-event: watch
fileos-position: <the position after these changes>
content-type: multipart/mixed; boundary=<boundary>
```

The body is `multipart/mixed` (RFC 2046), with one part for each change.
Each part has the headers `fileos-path` (with `%` escapes) and
`fileos-change` (`made`, `changed` or `deleted`). With `meta` or `content`, it
also has `fileos-size`, `fileos-version`, `fileos-author` and `fileos-time`.
With `content`, `fileos-content: yes` says that the body of the part is the
content of the file, and `fileos-content: too-large` says that the file is
larger than the limit, so the app reads it when it needs it.

**The position.** For each named watch, the kernel keeps the version of each
file that the app last heard of. To make a call, it compares the files that
the watch sees now with the position, and sends what is different, sorted by
path, at most `changes` at a time (at most 1000), with at most 64 MiB of
content in one call. So:

- Each call gets a batch of changes and a new position. When the app answers
  with a status below 400, the position moves on; when it does not, the same
  batch comes again after a short time (at least once). The time doubles with
  each failure in a row, from 10 seconds up to 10 minutes.
- Many changes to one file in a short time come as one. With `wait`, the
  kernel waits that long after a change, for more, before a call.
- With `since = "last"`, the position is kept on the node, over restarts.
  Changes made while the app or the node was not running come when it runs
  again: nothing is missed. The first time, every file that is there comes
  as `made`. With `since = "now"`, the watch starts from the files that are
  there when the app starts, and nothing is kept.
- With `include = "content"`, a change to a file whose content is not all on
  the node yet comes once it is, so the app gets what it asked for. Only that
  file waits; the other changes come.
- Calls for one watch never run at the same time, so changes come in order.

The position is node data: it is kept with the app's caches
(`local/<app>.<name>.watch`), and its size grows with the number of files the
watch sees, not with time. When an app starts, the positions of watches that
its manifest no longer has are deleted. Like other change events, the changes are sent by
the first online node of the list of nodes for `change` of the app. Each node
keeps its own position, so a node that takes over sends what it has not sent
yet: a change may come two times, but none is missed. `diff` comes with CRDT
files.

### Files: `wasi:filesystem`

Apps use the standard `wasi:filesystem` of WASI 0.2, with WASI preopened
directories as their view (see [The model](../access/#what-an-app-sees)).

- Reading at a position and reading as a stream are the WASI calls
  (`read`, `read-via-stream`), on top of `wasi:io`, which HTTP uses too.
- **A write makes a new version**, as the `createWritable` of the browser's
  File System Access API does: the app can write at any position, chunks that
  do not change are shared with the old version, and the new version takes the
  place of the old one at once when the file is closed or synced. Others see
  the old version until then.
- fileOS adds only what WASI does not have: watch, old versions, the versions
  of a conflict, and asking for links.

Built today: the kernel gives one preopened directory, `/`, which is the
root of the app's view, with the same paths as `fileos:app/fs`. Every call
goes through the same checks with the app's key; when a file is opened for
writing, the kernel also checks the permission and that the node has the key
to write there, so the app hears "no" early. A file is written when the app
closes it or syncs it, and never when the instance stops first. A directory
is a prefix of names, so an empty one is not kept. A rename keeps the file's
ID and needs the permission to delete the old name. An open file is kept in
memory while it is open; the open files of one instance keep at most the
memory of one instance, all together. Reading and writing in chunks, with no
full copy, comes later. There are no links, and times come from the kernel. Apps are
built for `wasm32-wasip2`, so `std::fs` works; the photos app uses it.

### Schedules

An app lists its schedules in its manifest, as Cloudflare's Cron Triggers:

```toml
[[schedule]]
name  = "reindex"
every = "1d"        # s, m, h or d; at least one minute
```

At those times the kernel sends `POST /.well-known/fileos/schedule/<name>`,
with the header `fileos-event: schedule`, to the app's own `wasi:http` handler.
So a schedule needs nothing new in the app interface. Requests from outside
never reach paths under `/.well-known/fileos/`, and the gateway takes
`fileos-event` away from them. The times are counted from 1970 in UTC (a
schedule of `1d` runs at 00:00 UTC), so every node of the person has the same
times, and one node of the list for `schedule` runs each time (see below).
Times missed while the nodes were off are not made up, as with cron.

### Sending a file as the answer

As nginx's `X-Accel-Redirect` (X-Sendfile): to answer a request with a file,
an app tells the kernel which file. The kernel sends it as a stream, and does
`Range`, `ETag` and conditional requests. The app does not read large files
into memory, and `Range` is made once, in the kernel, with the same code that
gives `ui/`.

- **A new instance for each event**, with limits on fuel, memory and time. An
  app that is not working takes no memory.
- **The interface of an app (`ui/`) is given by the kernel**, as files named by
  their hash, which browsers can keep for a long time. No app runs for these
  requests, so most requests run no WebAssembly.
- **An app's data is files** (see [Data](../data/)):
  - data to keep is under its private root (really `/appdata/<app>/`), synced,
    merged, with versions;
  - derived data (indexes, thumbnails) is cache files on each node, which the
    kernel may delete at any time;
  - data that many people edit at the same time is a file whose content is a
    CRDT, which the kernel merges.

## Where an event is handled

### A list of nodes for each event

Each event has an **ordered list of nodes** that may handle it:

- People can set the list for each event of each app, or let only some nodes
  handle an event. The settings are in the home space, so every node reads
  the same ones. The kernel follows them (mechanism); the person's settings are
  the policy.
- With no setting, the default is:
  - `fetch`: the node that got the request first, because it is fastest and
    works offline;
  - `change` and `schedule`: the nodes that are always on first (a VPS, a box
    at home), then the others.
- When no node in the list is online, the event waits. It is not lost.
- When a request comes to a node that is not in the list, the kernel sends it
  over libp2p to the first node in the list that is online, and sends the
  answer back. For example, all requests for the photos app can go to the box
  at home, where the photos are.

### Every node watches, and the next takes over

This is the way of SMTP's backup mail servers, of Amazon SQS's visibility
timeout, and of Temporal's heartbeats:

1. **Every event has an ID** that every node can work out: the hash of the log
   entry and the handler, or the app, the job and the time slot.
2. **The first node in the list handles the event.** The others wait. The k-th
   node waits k × T after it sees the event. If it sees no completion in that
   time, it handles the event itself.
3. **A long job sends heartbeats** ("I am working on it, done in T seconds")
   as messages between nodes, so that the others wait. Heartbeats are not kept
   in a log.
4. **The result and a "done" mark are written as one batch.** The output of an
   app is CRDT data or writes that can be done two times with the same result.
   So if two nodes handle an event (one was slow, or the network split), the
   two results merge into the same state. Only computing is wasted.
5. **Effects outside fileOS** (later: notices, outgoing requests) get the event
   ID as an idempotency key, so that they happen once.

There is no special "local" kind of handler: data that an event makes is
synced, so it is handled once and every node gets the result.

### How it is built

- **The settings** are files in the home space of the identity:
  `.work/<app>/<kind>` has the list for one kind of event (`fetch`,
  `change` or `schedule`), one node key on each line. Set them with
  `fileos app nodes photos change <node> <node>`, see them with
  `fileos app nodes photos change`, and go back to the default with
  `--default`. Only nodes of the person may be in a list, and a node taken
  away from the identity drops out of every list; when none is left, the
  default is used.
- **Nodes that are always on** say so with `fileos node always-on yes`
  (`.always-on/<node>` in the home space). The default lists for `change` and
  `schedule` have them first, then the others, each group in the order of
  their keys, so every node works out the same list.
- **Event IDs**: for a change, the hash of the app, the path in the app's
  view and the newest versions of the file (also a version that deletes it),
  not the kind of change, so a node that gets two changes in one batch works
  out the same ID as a node that saw both; for a schedule, the hash of the
  app, the name and the time slot. Changes to the settings and marks of the
  kernel (`.work/`, `.always-on/`, `.done/`) are no events for apps.
- **T is 5 seconds** (a policy, with a default). The k-th node waits k × T,
  where k counts only the nodes before it that are online.
- **Heartbeats**: a node that handles an event sends "done in 2 × T" at once
  and then every T / 2 to the other online nodes of the list. A node keeps a
  heartbeat for an event it has not seen yet (at most 1000, until their time
  is over), because the other node may see the event first. They go over the libp2p protocol
  `/fileos/work/0.1.0`, which takes requests only from nodes of the person.
- **The "done" mark** is `.done/<event ID>` in the home space. Today it is
  written just after the result, not in the same batch: a node that stops
  between the two leaves the event to the next node, which handles it again.
  This is safe because results can be made two times. Marks are kept for one
  day and then deleted by one node: the first online node of the default list
  for `change`. With only one node in the list, no mark is written.
- **Requests**: the gateway sends a request on to the first online node of
  the list for `fetch` that runs the app (when one does not, the next is
  tried), with a body of at most 16 MiB, over the same protocol, and the
  whole answer comes back. When no node in the list is online, the answer is
  `503`: a request cannot wait.
- **Addresses**: the ID of an app is the ID in its manifest, so its address
  is `http://photos.localhost:7341/` on every node. IDs that start with
  `app-` are for the kernel: `fileos` becomes `app-fileos`. An app whose ID
  another app has already (such as `Photos` and `photos`) is not installed.
  When an ID is used by another app space than before, the next answer of the
  gateway of each node has `Clear-Site-Data`, also when the answer came from
  another node; the node keeps this on disk until then.

## What changes from today

| Part             | Today                                                             | New                                                           |
| ---------------- | ----------------------------------------------------------------- | ------------------------------------------------------------- |
| Where apps are   | A space in the home space of a node; each device installs its own | The home space of the identity; synced                        |
| Address          | By node: `photos-<hash>.localhost` (before)                       | By identity: `photos.localhost` on every device (built)       |
| How apps run     | One instance kept for events; HTTP per request                    | A worker: a new instance for each event                       |
| Where events run | The node that gets the event (before)                             | The list of nodes the person sets, with fallback (built)      |
| App state        | `kv` on one node only                                             | Files: synced in the home space, and cache files on each node |
| App keys         | From the node key                                                 | From the shared app seed of the identity                      |

## Order of work

1. Workers: a new instance for each event, the kernel gives `ui/`, the manifest
   lists events.
2. The home space: apps and their data (files, in place of `kv`) move into it; cache files are added;
   the shared app seed.
3. Lists of nodes for each event, with fallback and heartbeats.
4. Addresses `<app>.localhost`, and sending requests between nodes.
5. Sign-in (see [HTTP and the browser](../http/)).
