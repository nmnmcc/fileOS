---
default: minor
---

# Changes in batches, with their content, from where the app got to

A `[[watch]]` with a `name` sends its changes to the app's own HTTP handler, `POST /.well-known/fileos/watch/<name>`, in batches. It may have `include` (`none`, `meta` or `content`), `limit`, `batch` (how many changes, and how long to wait for more) and `since` (`last` or `now`). The kernel keeps the position of each named watch on the node, so changes made while the app or the node was not running are not lost. When the app fails, the same changes come again, with a longer wait each time. One call has at most 1000 changes and 64 MiB of content. The SDK reads the request with `fileos_app::watch::parse`. The photos app gets new photos with their content this way.
