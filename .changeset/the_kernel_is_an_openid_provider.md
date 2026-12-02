---
default: minor
---

# The kernel is an OpenID Provider

An app that asks for the `openid` scope at `/authorize` (with a `nonce` if it wants one) now gets an ID token from `/token` too: a JWT signed by the node key (`EdDSA`), with the person's DID as `sub` and the app's origin as `aud`. The kernel gives OpenID Connect Discovery at `/.well-known/openid-configuration`, the node's key at `/.well-known/jwks.json` (both only for the apps of the node), and the person at `/userinfo`. `prompt=none` gives `login_required`, as there are no sessions. ID tokens are not signed with `RS256`, and the issuer is `http://fileos.localhost:<port>`.
