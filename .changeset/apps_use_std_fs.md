---
default: minor
---

# Apps use their files with the standard library

Apps now see their view as standard `wasi:filesystem`, with one preopened directory, `/`, and the same paths as `fileos:app/fs`. Build an app for `wasm32-wasip2`, and `std::fs` in Rust reads, writes, lists, renames and deletes its files. The kernel checks every call against the grants of the app's key, also when a file is opened for writing. A file that is written gets its new version when the app closes it or syncs it; when the instance stops first, nothing half-written is kept. When a node does not have the keys of a space yet, a write there gives "resource busy", so the app can try again. The open files of one instance keep at most 256 MiB. The photos app now uses `std::fs`, and can delete and rename a photo; the chat app writes its messages with `std::fs`, and answers 503 when the node cannot write yet. Apps made before this keep working.
