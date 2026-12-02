---
default: major
---

# One way for apps to use files and hear of changes

The app interface has only one way to do each thing now. Apps made for the old parts must change.

- **Files.** Apps use files only through `wasi:filesystem` (`std::fs` in Rust). The `fileos:app/fs` interface is gone.
- **Cache files** take the place of `fileos:app/kv`. The files under `/cache` in the view of an app are on this node only: they do not sync, no watch sees them, and the kernel may delete them. Each app has a cache budget on each node, 256 MiB when the node sets no other (`Node::set_cache_budget`). Each file counts as a whole number of blocks of 4 KiB. When a write goes over it, the cache files used least recently are deleted first. No mount may have the name `/cache`.
- **Watches.** Every `[[watch]]` in a manifest needs a `name` now. Its changes come to the app's own HTTP handler at `POST /.well-known/fileos/watch/<name>`, as before for named watches. The `fileos:app/events` interface and its `on-change` are gone, so an app gives only `wasi:http/incoming-handler`.
- The photos and chat apps use `std::fs`, cache files and watches. The photos app also gets photos under `/granted` with their content.
- On disk, the node keeps its own small files as `local/<name>.cbor` and the cache files of apps in `local/cache/<app>/`. The old `local/*.kv` files are not read, and `GET /v0/kv/<app>` of the gateway is gone.
