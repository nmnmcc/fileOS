---
default: minor
---

# Signed URLs for apps

An app that is signed in can now ask the kernel for a signed URL (URI Signing, RFC 9246) at `POST /links`: a link for one URL and method of the app, with an end time, that works with no token, for `<img>`, `<video>`, downloads, or to share a file for a time. Any node of the person checks it, also when the request is sent on to another node. The request reaches the app with `FileOS-User` and `FileOS-Link`. `POST /links/revoke` takes a link back on every node of the person.
