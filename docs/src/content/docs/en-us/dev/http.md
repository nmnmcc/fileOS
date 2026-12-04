---
title: "HTTP and the browser"
description: How apps and plugins give their services over HTTP, each with an origin of its own, with no domains for people to configure and no cookies.
---

:::note[Status: built in part]
The gateway, apps as HTTP servers, and sign-in with signed URLs and OpenID
Connect (steps 1 to 3 of the [plan](#plan)) are built. The rest is not built
yet.
:::

:::caution[The plan is changing]
The new direction in
[Self-hosting: the authority, access and accounts](../selfhost/)
will change these parts of this page: where the browser and the kernel are (a node on the device, the shared domain, the node in the browser), and one issuer for every node. The new direction does not use the Public Suffix List.
:::

## The goal

- **Everything goes through HTTP.** The command line, the web interface and
  other clients all use the HTTP API of the kernel.
- **Apps and plugins are HTTP servers.** Any of them can give a service or an
  interface to people over HTTP.
- **People configure no domains.** No DNS records, no certificates.
- **Apps get the full web platform**, and they are kept apart from each other
  in the browser.

## One origin for each app

The edge of safety in a browser is the origin: the scheme, the host name and
the port. Two apps with the same origin can read each other's storage and
make requests as each other. So every app has an origin of its own:

```
http://fileos.localhost:<port>/            the kernel: interface, sign-in, API
http://<app>.localhost:<port>/       one origin for each app
http://<plugin-id>.localhost:<port>/    a plugin with an interface
```

- **No configuration.** RFC 6761 says that every name under `.localhost` is
  this machine. Chrome, Firefox and Safari all go to this machine for
  `*.localhost` with no DNS.
- **No certificates.** Browsers take `localhost` as a secure context, so
  service workers, WebAuthn and the other web APIs work.
- **The name is the app's name in the identity**, the same on every device of
  the identity, because apps sync with the identity (see
  [Apps as workers](../workers/)). The storage of the browser goes with the
  origin, so when a name is used again by a different app, the kernel sends
  `Clear-Site-Data` on its first answer on each node.

Different ports do not keep cookies apart (RFC 6265), and paths do not keep
anything apart in a browser. That is why the app is in the host name, not
in the port or the path.

## Apps and plugins give HTTP with `wasi:http`

We do not make our own interface. A component that gives HTTP exports the
`wasi:http/incoming-handler` of WASI 0.2, which wasmtime runs.

- The kernel takes the connection and reads the request. The component gets
  only the request object: no sockets, and no requests of other origins.
- There is no middleware. A component cannot see or change the requests of
  another origin. This keeps the rule that a plugin does not change what apps
  see.
- Every request has limits on fuel, memory and time. Bodies are streams.

## No cookies: the kernel does sign-in

The kernel does all sign-in, with standard protocols. Apps do not see
passwords, sessions or tokens.

1. The app is opened at `http://photos.localhost/`. Its static files
   need no sign-in: they are the code of the app, not data.
2. The app has no token, so it sends the browser to
   `http://fileos.localhost/authorize`, with a PKCE challenge.
3. The kernel's page signs the person in (with a passkey) and asks if the app
   may act for them. The page is on the origin of the kernel, so the app
   cannot make a false one.
4. The kernel sends the browser back with a code. The app changes the code
   for a token at `http://fileos.localhost/token` (CORS lets only that app's
   origin in).
5. The app sends the token in the `Authorization` header. The kernel checks
   it, takes the header away, puts in `FileOS-User: did:fileos:…`, and gives the
   request to the app.

The standards are OAuth 2.0 (RFC 6749) with PKCE (RFC 7636), as in "OAuth 2.0
for Browser-Based Applications". Tokens are bound to a key that cannot be
taken out of the browser, with DPoP (RFC 9449), so a stolen token is of no use
somewhere else. Refresh tokens change at each use, and can be taken back
(RFC 7009). The kernel is an OpenID Connect provider for apps too.

With no cookies, the browser sends no credentials by itself, so cross-site
request forgery is not possible. `<img>`, `<video>` and download links cannot
send an `Authorization` header, so the kernel gives short-lived signed URLs
for them.

### What is built

- **A passkey for the node.** `fileos identity passkey` gives a one-time
  pairing link, good for 10 minutes on this machine, to
  `http://fileos.localhost:7341/setup`. The page adds a passkey (P-256 or
  Ed25519, with the person verified). Passkeys are discoverable: their user
  handle is a 32-byte BLAKE3 hash of the account ID (WebAuthn takes at
  most 64 bytes, and an account ID of `fileos-tree` has 66 or more). When
  the accounts know the handle of a passkey, a sign-in with another handle
  is refused. A node gives no handle for its passkeys: the ones it made
  before have a random handle, and the person may change when the node
  joins an identity, so the credential ID says whose passkey it is. The
  node has one account, so its sign-in page still gives the browser the
  IDs of its passkeys, and passkeys that are not discoverable work too; the
  authority will give none. A passkey answer is taken only from the one origin of
  sign-in, exactly: `http://fileos.localhost:<port>` on a node today,
  `https://fileos.app` later. The node has one account: the person, who is
  the identity of the node (its `did:fos`), or, with no identity, the node
  key as a `did:key`.
- **`GET /authorize`** takes `response_type=code`, `client_id` (the origin of
  an app on this node), a `redirect_uri` on that origin, a PKCE challenge
  (`S256`) and `state`. Its page names the app, and signs in with the
  passkey. Codes last 60 seconds and are good once.
- **`POST /token`** (from the app's origin only, with CORS) takes
  `grant_type=authorization_code` or `refresh_token`, with a `DPoP` proof.
  Access tokens last 10 minutes and are bound to the proof's key; refresh
  tokens last 30 days if not used, change at each use, and a second use of
  one takes back the whole sign-in. **`POST /revoke`** takes one back.
- **Requests to an app** with `Authorization: DPoP <token>` and a `DPoP`
  proof (`ES256` or `EdDSA`) for that method and URL reach the app with
  `FileOS-User: <DID>`. A token for another app, a proof with another key or a
  proof used before gets `401`.
- The node keeps the passkeys and the hashes of refresh tokens in
  `auth.cbor`; what has ended is dropped. The P-256 key that signs `ES256`
  ID tokens is made the first time and kept there too.

### Accounts, invites, sessions and clients

The sign-in code (`fileos-auth`) is ready for the accounts of the
authority (see [Self-hosting](../selfhost/#accounts-learn-from-nextcloud-and-synology)).
It has no I/O and no clock, and it keeps no accounts itself:

- **Accounts come from the authority.** Every flow reads them through one
  interface: passkeys by credential ID, accounts (with their name, groups,
  and whether they are off or admins), app passwords, device keys and
  clients. The account ID is the `sub` of every token. Until the authority
  has accounts, the node gives one account, the person, so nothing changes
  for people.
- **Credentials are records.** When a flow makes a passkey, a device or an
  app password, it gives back a record for the authority to keep in its
  journal, with how the person showed who they are: the pairing code, an
  invite (by the hash of its code), or a passkey. Until then the node keeps
  them in `auth.cbor`.
- **Invites and pairing codes** are good for one use and end after a time.
  An invite makes a new account, or resets the sign-in of one (a new
  passkey for it). Only the BLAKE3 hash of a code is kept.
- **Sessions:** each sign-in is a family of refresh tokens, bound to a
  device key: the thumbprint of its `DPoP` key, or an Ed25519 device key of
  the account. An account can list its sessions (the client, the device,
  a label, when it was made and last used) and take one back. A session
  whose account is off, or whose device was taken back, cannot refresh.
- **App passwords**, for CalDAV, CardDAV and WebDAV clients: 128 random
  bits, shown one time, and kept only as a BLAKE3 hash with a label and
  scopes. They can be taken back.
- **Clients:** a fileOS app (its origin) and the origin of an outside
  service are public clients, with PKCE and `DPoP` always. The back end of
  an outside service is a confidential client: it sends its secret with
  `client_secret_basic` or `client_secret_post`, its redirect URI must be
  one of its own exactly, `DPoP` is optional (with no `DPoP` key it gets
  `Bearer` tokens), and it may be only for some groups.
- **The grant of a service origin:** the origin of an outside service goes
  to fileos.app, the person signs in with a passkey there, and the origin
  comes back with a code (PKCE, and `dpop_jkt` to bind the code to its
  key; with no `dpop_jkt` there is no code, so no one else's key can
  become a device of the account). It changes the code with a `DPoP` proof of its own Ed25519 key, and
  that key becomes a device of the account (a record made by the passkey
  sign-in). Later the origin proves itself with that key on the `CONTROL`
  channel of its line.
- **The session of fileos.app:** fileos.app signs in with a passkey and
  gets a session, bound to its `DPoP` key. While it is live,
  `/authorize` with `prompt=none` gives a code with no passkey; with none,
  it gives `error=login_required`.

Not built yet: a password with a second step (a policy the admin can turn
on), the routes for accounts, invites and sessions in the gateway, the
journal records, and the issuer URL for outside services (not decided:
the issuer comes from the configuration).

### Signed URLs

We use URI Signing (RFC 9246), the standard for signed URLs of CDNs, and do
not make a format of our own. A signed URL is the URL with one more query
parameter, `URISigningPackage`, whose value is a JWT:

```
http://photos.localhost:7341/a.jpg?size=small&URISigningPackage=eyJhbGciOiJFZERTQSIs…
```

- **An `http` or `https` URL.** The scheme is part of the hash, and the
  default port (80 or 443) is left out.
- **Signed by a node key**, with `EdDSA` (Ed25519, RFC 8037). The `kid` in
  the header is the node key. `iss` is the person (the DID). Any node of the
  person checks a link that another node of the person signed: the key must
  be the key of a node of the identity now. So a link that one node signed
  works on every other node of the person, and the links of a node that is
  taken away from the identity stop working.
- **Bound to the origin, the path and the query**: `cdniuc` is
  `hash:sha-256;…`, the hash of the URL with no package (in normal form:
  small letters in the scheme and host, no default port, `%XX` in capitals).
- **Bound to the method**: `fileos_method`, named in `cdnicrit`, so that a
  checker that does not know it says no. A link for `GET` is good for `HEAD`
  too.
- **An end time** (`exp`, with no leeway), at most 30 days after it is made;
  1 hour when the app does not say. These are policies, with defaults.
- **No `jti`**: RFC 9246 says a JWT ID is good only once, and an `<img>` may
  load a URL many times. A JWT with a claim that the gateway does not do
  (`jti`, `sub`, `aud`, `cdniip`, a `regex:` container, an unknown name in
  `cdnicrit`) is not taken.
- **Revocable**: the ID of a link is the first 16 bytes of the SHA-256 of the
  signed part of its JWT (the header and the claims), so no one but the node
  can give a link a new ID. Every part of the JWT must be base64url in its
  one normal form. To take a link back, the kernel writes `.links/<app>/<id>`
  in the home space, with the end time of the link, so every node says no
  once the home space syncs. A mark is deleted when its link ends. Only a
  good link of the app that has not ended can be taken back, and an app may
  have at most 256 links taken back that have not ended (a policy, with a
  default).

How an app uses them:

- **`POST /links`** at the kernel's origin, from the app's origin (CORS),
  with `Authorization: DPoP <token>` and a `DPoP` proof, as for the app's
  own requests. The form has `path` (a path on the app's origin, with its
  query), `method` (`GET` if not given) and `expires_in` (in seconds). The
  answer is JSON: `url`, `id` and `expires_at`. An app gets links only for
  its own origin.
- **`POST /links/revoke`**, in the same way, with `url`: the whole link.
  The answer has its `id`. An app takes back only its own links.
- A request with a good signed URL and no `Authorization` reaches the app
  with `FileOS-User: <DID>` and `FileOS-Link: <id>`, and the URL as it came
  (with the package), as RFC 9246 says. A link that is not good, has ended
  or was taken back gets `403`.

Not built yet: renewal of signed tokens (`cdniets`, `cdnistt`), and a way
for the app's own code on the node (the WebAssembly component) to make
links: today the app's page asks for them.

### OpenID Connect

The kernel is an OpenID Provider (OpenID Connect Core 1.0 and Discovery 1.0)
on top of the OAuth 2.0 above: the same `/authorize`, `/token`, passkeys,
PKCE and DPoP. An app that asks for the `openid` scope gets an ID token with
its tokens, and so it knows who the person is without asking the gateway.

- **Discovery** at `GET /.well-known/openid-configuration` and the **JWK
  Set** at `GET /.well-known/jwks.json`, for the apps of this node only
  (CORS), as `/token` is: other sites must not learn that a node is here, its
  port or its key, which would follow the person from site to site.
- **One issuer for each node**: `iss` is the kernel's origin as the browser
  reaches it, `http://fileos.localhost:<port>`, and the JWK Set has only the
  keys of this node: the node key (`OKP`, `Ed25519`), and, once an outside
  service is a client, the P-256 key for `ES256` (`EC`, its `kid` is its
  thumbprint). An app signs in at the node of its
  browser, whose codes and refresh tokens are on that node, so all its ID
  tokens come from that node. With the same port on every node (7341 when
  not changed), the issuer is the same text on every node, but the keys are
  not: an ID token is checked with the JWK Set of the node that made it.
- **`/authorize`** takes `scope` (with `openid`) and `nonce` as well.
  `prompt=none` with a live session of fileos.app gives a code with no
  passkey. A page that the browser is sent to has no session with it, so
  there `prompt=none` sends the browser back with `error=login_required`.
  Every other sign-in is with the passkey, so `prompt=login` and `max_age`
  are always met. `display`, `ui_locales`, `claims_locales`
  and `acr_values` are taken and have no effect, as the standard lets them.
- **The ID token** is a JWT signed with the key of the client's algorithm:
  the node key for apps (`EdDSA`, `kid` = the node key), and the P-256 key
  for outside services (`ES256`), as many of their libraries do not take
  `EdDSA`. It has `iss` (the kernel's origin, as in Discovery), `sub` (the
  person's DID: `did:fileos:…`, or the node key as a `did:key` with no
  identity: the account ID), `aud` (the `client_id`: for an app, its
  origin), `exp` (10 minutes),
  `iat`, `auth_time` and `nonce`. The token answer has `scope: openid` too.
- **Refresh** gives a new ID token with the same `iss`, `sub`, `aud` and
  `auth_time`, a new `iat`, and no `nonce` (Core, section 12.2).
- **`GET /userinfo`** (or `POST`), from the app's origin with its DPoP token
  and a proof, or from the back end of an outside service with its
  `Bearer` token, gives `{"sub": …}`. It needs a sign-in with `openid`.

Where we do not follow the standard, and why:

- **No `RS256`.** Core, section 15.1, says an OpenID Provider must sign with
  `RS256`. The kernel signs with the node key (Ed25519), the key that signed
  URLs use too, and with a P-256 key (`ES256`) for the libraries that do not
  take `EdDSA`. `ring` cannot make RSA keys. Discovery says `EdDSA` and
  `ES256`.
- **The issuer is `http://fileos.localhost:<port>`, not `https`.** Browsers
  take `localhost` as a secure context, and the gateway is on this machine
  only (see "One origin for each app").
- **Apps are not registered as clients.** The `client_id` of an app is its
  origin on this node, and any `redirect_uri` on that origin is taken.
  Outside services are clients with a secret and their own redirect URIs
  (see above).
- No `id_token` or `token` response types (only `code`), no request
  objects, no `claims` parameter, no pairwise subjects, and no claims other
  than `sub`: the kernel knows nothing more about the person.

## What the gateway does

- It listens on this machine only (127.0.0.1 and ::1), on a fixed port that
  people can change. Other devices come through libp2p, not through this
  port.
- It takes only known host names (`fileos.localhost`, `*.localhost`), so that DNS
  rebinding does not work.
- It sends each request to the component of its host name.
- It takes away `Set-Cookie` from the answers of apps, and never sends a
  `Cookie` header to an app.
- It puts in safe default headers: `Content-Security-Policy`,
  `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy` and `Referrer-Policy`. An app may make them
  stricter. If an app may make them less strict is a policy, with a default.

The HTTP API keeps to RFC 9110: `ETag` and `If-Match` for versions, `Range`
for large files, and `application/problem+json` (RFC 9457) for errors.

## Where the browser and the kernel are

| Where                                | The app is at                           | People configure |
| ------------------------------------ | --------------------------------------- | ---------------- |
| A device with a node (enhanced mode) | `<app>.localhost`                       | Nothing          |
| Another device of yours with a node  | The same; the app runs on that node too | Nothing          |
| A device with no node                | `<app>.<node>.<shared domain>`          | Nothing          |
| Your own domain, if you want it      | `<app>.<your domain>`                   | One DNS record   |

### Enhanced mode: a node on the device

The node gives the web interface itself, from files that are in the `fileos`
program. The code comes from the program you put on your machine, not from
a server each time. The app runs on the local node too: the local node does
not send requests on to other nodes. The web page of the project only looks for a local node, and sends
people to it.

### A device with no node: the shared domain of the project

We take the way of Sandstorm's sandcats.io. The project has one shared domain.
Each node gets `*.<node>.<shared domain>`:

- The node proves the name is its own with its node key, to the DNS service of
  the project, and gets a certificate for the name with ACME (DNS-01). The
  secret key of the certificate stays on the node.
- Relays send the connection on by its TLS server name (SNI). They do not see
  inside: TLS ends on your node.
- The shared domain is in the Public Suffix List, so each node is a site of
  its own in the browser.

As with the rendezvous service, this is a default with no special power.
Anyone can run their own, and people with their own domain can use it.

### Basic mode: a node in the browser

A static web page, which anyone can put on a server, runs a light node in the
browser: the portable crates as WebAssembly, storage in OPFS, and the network
over WebSocket through a relay. It is a way in, not the home of your data:

- The code comes from a server each time, so you trust the server. The
  project makes the build the same every time and gives its hashes, and anyone
  can put up their own copy.
- A browser may delete the data of a site (Safari, after 7 days with no use,
  unless the page is installed as an app). A node in the browser is never the
  only copy.
- It is offline when the tab is closed, so it is not a rendezvous node or a
  relay.

## Plan

1. **The gateway:** a fixed port, only this machine, only known host names,
   safe default headers. Built.
2. **Apps as HTTP servers:** `wasi:http` in the runtime, and requests sent by
   host name. Built.
3. **Sign-in:** `/authorize`, `/token` and `/revoke`, passkeys, DPoP and the
   `FileOS-User` header, signed URLs, and OpenID Connect (built).
4. **The web interface in `fileos`**, and the web page of the project that sends
   people to their local node.
5. **The shared domain** for devices with no node.
6. **The node in the browser.**

## Projects we learn from

- **Sandstorm**: an origin for each app, and sandcats.io, made because
  wildcard DNS and certificates were the hardest part for people who run
  their own server.
- **Tailscale Serve** and **oauth2-proxy**: the proxy signs people in and
  gives their identity to the app in a header.
- **Figma plugins** and **VS Code webviews**: what an app may and may not do in
  a browser page.
