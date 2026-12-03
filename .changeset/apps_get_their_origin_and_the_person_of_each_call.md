---
default: patch
---

# Apps get their origin, and the kernel knows the person of each call

Every request now comes to an app with the scheme and host of the app's origin in its URL: `http://<app-id>.localhost:<port>` now, with the port of the gateway. Before, requests from the browser had this too, from their `host` header, but requests that the kernel made itself, such as those of watches and schedules, had the manifest ID in place of the app ID, and no port. The `host` header does not change. The kernel now knows which person each call of an app (to files, `access` and `log`) is for: the person of the request, from the `fileos-user` header. A request with more than one `fileos-user` header is refused.
