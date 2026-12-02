---
default: minor
---

# Apps use their files with the standard library

Apps now see their view as standard `wasi:filesystem`, with one preopened directory, `/`, and the same paths as `fileos:app/fs`. Build an app for `wasm32-wasip2`, and `std::fs` in Rust reads, writes, lists, renames and deletes its files. The kernel checks every call against the grants of the app's key, also when a file is opened for writing. A file that is written gets its new version when it is closed or synced. The photos app now uses `std::fs`, and can delete a photo. Apps made before this keep working.
