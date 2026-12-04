---
title: Writing apps
description: The interfaces, the SDK, .app files and the manifest.
---

:::note[What comes next]
This page is the app interface of today. Apps see their view, not real paths
(see [The model](../access/)), and are workers that wake up for `fetch`,
`watch` and `schedule` events (see [Apps as workers](../workers/)). The
interface only gets new things: apps made today keep working.
:::

Apps are WebAssembly components. The kernel runs them with
[wasmtime](https://wasmtime.dev). They talk to the core only through the
interfaces in [`wit/fileos.wit`](https://github.com/nmnmcc/fileOS/blob/main/wit/fileos.wit).

## Apps

An app is a component of the `app` world.

| The core gives (imports)  | What it does                                                                                         |
| ------------------------- | ---------------------------------------------------------------------------------------------------- |
| `wasi:filesystem`         | The app's view as standard files: one preopened directory, `/`; cache files under `/cache`           |
| `log`                     | Messages for the node's status and log                                                               |
| `wasi:clocks/wall-clock`  | The time, for names that sort by time                                                                |
| `access`                  | `ask`: ask the person for a file or folder, through the picker; `share`: offer a file to another app |
| `wasi:cli`, `wasi:random` | What the standard library needs: no arguments, no environment, standard streams that go nowhere      |

| The app gives (exports)             | When the core calls it                                                           |
| ----------------------------------- | -------------------------------------------------------------------------------- |
| `wasi:http/incoming-handler.handle` | An HTTP request for the app's origin came in; a schedule; the changes of a watch |

There is one way to do each thing: files through `wasi:filesystem`, and
every event (a request, a schedule, the changes of a watch) as an HTTP
request.

Every file call is made with the **app's own key**, which the node makes
from its own key. Each call into an app has limits on fuel and memory.

**Paths are in the app's view**, not on the node:

- Each permission in the manifest is mounted in the view at the path the
  manifest gives: the photos app asks for `/photos`, and sees `/photos`.
- The person can give more at run time (`fileos app grant`); it comes at
  `/granted/<handle>/`, or at a name the person picks. The person can also
  point a name at another place: the app's `/photos` can be the space at
  `/pictures`. The app never sees where a mount really is.
- `/cache` has the app's **cache files** (see below).
- Every other path is in the app's **private data**: a space that the app's
  key owns, which no other app and no person can read unless given.
- Watches give paths in the view too.

The kernel checks every call against the grants of the app's key in the
space that the path stands for.

Apps work together only through files: one app writes, another watches.

Keep data in files, and keep records in small files: a chat is a directory
with one file for each message, named so that the names sort by time and
never meet (the chat app uses the time and a hash). Two people can then write
at the same time on different nodes, and nothing is lost. When two nodes
change the same file at the same time, both versions are kept; a read gives
the newest. See [Data in apps](../app-data/).

A small app, with the Rust SDK in `apps/fileos-app`. Its watch `sizes` sends
the changes in `/photos`, and it keeps the size of each file in a cache file:

```rust
use fileos_app::app::exports::wasi::http::incoming_handler::Guest as Http;
use fileos_app::app::wasi::http::types::{IncomingRequest, ResponseOutparam};
use fileos_app::http::{Request, Response};

struct Sizes;

impl Http for Sizes {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        fileos_app::http::serve(request, out, route);
    }
}

fn route(req: &Request) -> Response {
    if let Some(batch) = fileos_app::watch::parse(req) {
        for change in &batch.changes {
            let note = format!("/cache/sizes{}", change.path);
            match std::fs::read(&change.path) {
                Ok(bytes) => std::fs::write(&note, bytes.len().to_string()).unwrap_or(()),
                Err(_) => std::fs::remove_file(&note).unwrap_or(()),
            }
        }
        return Response::text(200, "done\n");
    }
    Response::text(404, "not found\n")
}

fileos_app::app::export_app!(Sizes);
```

### Files with the standard library

Build the app for `wasm32-wasip2`, and the standard library of the language
works on the app's view through `wasi:filesystem`. The kernel gives one
preopened directory, `/`, so `std::fs::read("/photos/a.jpg")` reads the file
at `/photos/a.jpg` in the view, and the kernel checks every call:

```rust
std::fs::write("/photos/cat.png", &bytes)?;      // needs files.create or files.change
for entry in std::fs::read_dir("/photos")? { /* ... */ }
std::fs::rename("/photos/cat.png", "/photos/best/cat.png")?; // the file keeps its ID
std::fs::remove_file("/photos/old.png")?;
```

- **A write makes a new version when the app closes the file or syncs it**,
  as the `createWritable` of the browser's File System Access API does. Until
  then, others see the old version. When the instance stops first (a trap, or
  no more fuel or time), the changes are dropped: no file is left half
  written.
- **Errors.** When a file is opened for writing, the kernel checks the
  permission and that the node can write there now, so most errors come
  early. Closing a file gives no errors (the error goes to the log), so call
  `File::sync_all` to be sure, as the photos and chat apps do. "Permission
  denied" is a "no" from the kernel. "Resource busy" says that the node cannot
  write there yet, because the keys of the space are not here yet: try again
  soon (an HTTP app can answer 503 with `Retry-After`).
- **`rename`** keeps the file's ID. It needs the permission to delete the old
  name, and to make the new one (and to delete a file that is there). The
  kernel checks all of them first, so a rename that may not happen changes
  nothing.
- **A directory is a prefix of names.** `create_dir` says yes and keeps
  nothing; the directory is there once a file is in it.
- There are no links, and the kernel sets the times. An open file is kept in
  memory. The open files of one instance keep at most 256 MiB, all together
  (one handle, one copy), and an instance has at most 256 files open.

The photos and chat apps use `std::fs` for all their files.

### Cache files

Data that the app can make again, such as an index or a thumbnail, goes into
**cache files**: the files under `/cache` in its view. They are files like
the others (`std::fs::write("/cache/index.db", …)`), with these differences:

- They are on this node only. They do not sync, have no versions, and no
  watch sees them. Each node of the person makes its own.
- They count against the **cache budget** of the app on the node: 256 MiB
  when the node sets no other (`Node::set_cache_budget`). When a write goes
  over it, the kernel deletes the cache files that were used least recently,
  until the cache is inside the budget again. A file larger than the budget
  is not written. Each file counts as a whole number of blocks of 4 KiB, so
  many small or empty files also fill the budget.
- The kernel may delete them at any time, so an app must work without them.
- No permission is needed: only the app sees its own cache.

The name `/cache` is kept for this: no mount can have it.

### HTTP

Every app is an HTTP server for its own origin,
`http://<app-id>.localhost:7341/`, with the standard `wasi:http` (WASI 0.2).
`fileos app install` prints the address. The URL of every request has the
scheme and the host of this origin, with the port of the gateway, so an app
can make whole URLs from it. Each request gets a new instance of
the app, with limits on fuel, memory and time (30 seconds). The kernel takes
the `cookie`, `authorization` and `fileos-user` headers away from requests,
puts in `fileos-user` with the DID of the person when someone is signed in, and
takes `set-cookie` away from responses. An app has no sockets or outgoing
HTTP of its own. Its files are its view, through `wasi:filesystem`.

The SDK reads the request and writes the response for you:

```rust
use fileos_app::app::exports::wasi::http::incoming_handler::Guest as Http;
use fileos_app::app::wasi::http::types::{IncomingRequest, ResponseOutparam};
use fileos_app::http::Response;

impl Http for Sizes {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        fileos_app::http::serve(request, out, |req| {
            Response::text(200, format!("hello, {}", req.user().unwrap_or("no one")))
        });
    }
}
```

See "HTTP and the browser" in the architecture for the reasons.

## .app files

You make an app as an `.app` folder:

```text
Photos.app/
  manifest.toml        what the app is and what it asks for
  bin/app.wasm         the component
  resources/locales/   text for people: en-us.toml, zh-cn.toml
```

```toml
id = "photos"
name = "Photos"
kind = "app"
version = "0.1.0"
build = 1
requires = "fileos:app@0.1.0"
main = "bin/app.wasm"

[[permissions]]           # given to the app's key when it is installed
path = "/photos"
access = "read"           # a template (read, read-write, manage) or exact
                          # permissions such as "files.read,files.watch"
reason = "reason.photos"  # a key in resources/locales/

[[watch]]                 # changes come in batches to
name = "photos"           # POST /.well-known/fileos/watch/photos
path = "/photos"
filter = ["*.jpg", "*.png"] # optional: names to hear of
kinds = ["made", "changed", "deleted"] # optional
recursive = true          # optional: also paths under it (the default)
include = "content"       # optional: none (the default), meta or content
limit = 262144            # with content: the most bytes of one file
batch = { changes = 50, wait = "100ms" } # optional
since = "last"            # last (the default: also changes missed while
                          # not running) or now

[[schedule]]              # the kernel sends POST /.well-known/fileos/schedule/reindex
name = "reindex"          # with fileos-event: schedule, once a day
every = "1d"
```

To give the app to others, pack the folder into an `.app` file:
`fileos app pack Photos.app/ out/Photos.app`. It needs no running node. An
`.app` file is a zip with no compression in the zip itself:

| Entry             | What it is                                                     |
| ----------------- | -------------------------------------------------------------- |
| `manifest.toml`   | The metadata, as it is, so tools can read it with no unpacking |
| `payload.tar.zst` | Every other file, in a tar, compressed with zstd               |

The same folder always gives the same file: the tar has no times or owners.
`fileos app install` takes an `.app` file, or an `.app` folder while you make
it.

When an app is installed, its files go into a new space mounted at
`/apps/<name>.app`, and its key gets the grants that its manifest asks for.

## Building

Put the crate in `apps/`, with a `<Name>.app/` folder next to its
`Cargo.toml`. Then run `apps` (`scripts/apps.py`). It builds every crate in
`apps/` for `wasm32-wasip2` (the linker makes the component), checks it with
`wasm-tools validate`, and puts the `.app` folder in `target/apps/`.
`fileos app pack` makes an `.app` file of it.
