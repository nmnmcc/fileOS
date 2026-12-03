---
default: patch
---

# Apps get their origin, and the kernel knows the person of each call

Every request now comes to an app with the scheme and host of the app's origin in its URL: `http://<app-id>.localhost` now. Before, the host was the one in the request, with the port of the gateway, and requests that the kernel made itself had the manifest ID in place of the app ID. The `host` header does not change. The kernel now knows which person each call of an app (to files, `access` and `log`) is for: the person of the request, from the `fileos-user` header. A request with more than one `fileos-user` header is refused.
