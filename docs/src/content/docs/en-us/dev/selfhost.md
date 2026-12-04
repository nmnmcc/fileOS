---
title: "Self-hosting: the authority, access and accounts"
description: The planned new direction, from the real pains of self-hosting. One always-on authority node is at home. The family puts nothing on their devices; they open fileos.app and it works. fileOS apps and outside services get the same access and sign-in.
---

:::caution[Status: planned, not built]
This page is the new direction. It comes from a new look at the whole
project in December 2026. It will take the place of "no ordering node" in
[Data](../data/), the log split in [Files and dirs](../dirs/) (step 3, built
in #56), and parts of [Identity](../identity/), [HTTP](../http/) and
[Apps as workers](../workers/). Until the new design is in the code, those
pages still say how the code works today.
:::

## Who it is for

Two kinds of people use a self-hosted system:

- **The admin**: the one person in the family who knows computers. They
  are afraid of losing data and of updates that break things, and they have
  little time.
- **The family**: they have only phones and browsers. They do not put a
  VPN on their phones, and they do not keep passwords in their heads.

Self-hosting often fails not because the admin cannot run it, but because
the family cannot use it. In the end the admin keeps up a system that no one
uses. So:

**The base case.** One always-on box at home (a NAS, a small PC or an old
laptop), and the family's phones and computers. No VPS, no domain name, no
public IPv4, behind a home line in mainland China. This case has to work. A
VPS, a domain name or a public address only makes things better.

**The goal.** The admin puts fileOS on the box one time. **No one else puts
anything on their devices**: they open fileos.app and it works.

## What fileOS promises, and what is left to people

| fileOS promises                                                                                     | Left to people                                                                                              |
| --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Open fileos.app and it works: nothing to get, no domain, certificate, port forwarding or VPN        | The admin puts fileOS on one always-on machine one time, as the authority                                   |
| Everyone under one authority sees the same order; a write is final when the authority takes it      | When the authority is offline, writes wait for it                                                           |
| Rules are exact: no cycles, no two names the same in a dir, a take-back works at once, quotas hold  | More servers give more uptime (see [The authority](#the-authority))                                         |
| No write is lost without a word: it is taken, or it is refused with a reason and kept on the device | When two devices change one file at the same time, both versions stay, and a person picks                   |
| Data goes straight between the browser and the machines at home, not through project servers        | When a direct line fails, a data relay is needed: a friend's node, your VPS, or a project relay with limits |
| fileOS apps and outside services (such as Immich in Docker) get the same access and sign-in         | People run and update outside services themselves: fileOS does not manage containers                        |
| Backups to copies, checked all the time, warnings when something is wrong, updates by themselves    | For a backup in another place, get a copy there: another machine of yours, or a friend's node               |
| Accounts work like Nextcloud and Synology: the admin manages them                                   | The admin can read the family's files, as on any home NAS                                                   |

## The authority

- The **authority** is one always-on node, or a group of them. One family
  has one authority.
- A device signs a change ("from version v, do X") and sends it to the
  authority. The authority checks the signature, what the writer may do
  **now**, and the rules (no cycles, no names the same, the version is
  right). Then it takes the change (it gives it a number) or refuses it
  (with a reason).
- **The tree of files on the authority is the truth.** The log only says
  what changed lately. It is for sync and for getting back after a crash,
  and it can be cut at any time, like the journal of ext4 or the WAL of a
  database. With no ordering node, the log of acts had to be the truth, so
  the design was built around logs. With an authority, it is built around
  files.
- Devices and copies ask the authority for "changes under dir D after
  number n". The authority has the full tree, so it does the filtering: it
  gives only what the asker may see. A node with only part of the tree no
  longer has to work out the tree by itself.
- **Offline:** everything that was synced can be read. Writes wait in a
  line. They show at once on the device, and go to the authority when it
  can be reached.
- A move between two authorities is a copy and a delete, like `mv` between
  two file systems on Unix.

| Servers   | When the authority is offline                                                                                                                                                                                                      |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1         | Writes wait until it comes back                                                                                                                                                                                                    |
| 2         | One main and one waiting. If the main one breaks, the admin signs a handover, and the other one becomes the authority. Two cannot switch by themselves, or both may act as the authority (a third node that only votes fixes this) |
| 3 or more | Raft switches by itself; a write is final when most nodes have it                                                                                                                                                                  |

**What goes away:** the causal graph and the order by hashes, waiting
entries, a chain for every writer, the rules for a take-back at the same
time as a write, the CRDT tree rule, the log split (`Genesis { dir }`,
`Moved`, `Adopt`), "final" history at checkpoints, the display rule for
names that are the same, and a list of nodes for every event (apps run on
the authority by default).

**What stays:** content in chunks (BLAKE3), file IDs, dirs as files,
grants on dirs, a key for every dir wrapped under its parent's key, a
signature by the device on every write, retention that gets thinner with
time, and sans-IO with `fileos-sim` (now to test the authority, handovers,
network splits and offline lines of writes).

## Access: open fileos.app

:::note[Words]
This page keeps three things apart:

- **Apps** (or fileOS apps): WebAssembly apps that run on fileOS, such as
  photos and chat.
- **The fileOS client**: fileOS's own program for phones and computers.
  It is not needed.
- **Clients of outside services**: such as the phone programs of Immich
  and Bitwarden.

Other programs on a phone are called programs.
:::

### What fileos.app is

fileos.app is a static web page of the project (a PWA). In it is fileOS
code that runs in the browser: the portable crates built for WebAssembly.
It uses the browser's own WebRTC to connect to the authority at home.

- **Data does not go through project servers.** The browser and the
  authority at home connect straight to each other with WebRTC. The line is
  encrypted, and the authority proves who it is with its node key.
- **The project gives only three small things:** the static page; a
  rendezvous (so the browser can find where the authority is now); and
  signaling (it helps the browser and the authority swap what they need to
  punch a hole through NAT). They move little data. Anyone can run their
  own.
- **The page is a secure context** (HTTPS), so passkeys, Service Workers
  and PWAs work. On a phone, add it to the home screen and it is like a
  program on the phone.
- It is only a way in, not the home of the data. The browser may clear its
  storage at any time. That is no problem: the authority has everything.

### The order of ways to connect

| Order | How                          | Notes                                                                                                                                                                                                                                                                                                             |
| ----- | ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | Same home network            | ICE connects on local addresses (host candidates)                                                                                                                                                                                                                                                                 |
| 2     | The authority can be reached | A public IPv6 address the firewall lets in, or a port the router opened with UPnP or PCP: that address is one more candidate, and the line is straight                                                                                                                                                            |
| 3     | Hole punching                | The two ends swap candidates through signaling (with the public addresses STUN gives), and ICE punches a hole. Phone networks and many home lines in China have public IPv6; with IPv6 on both ends this works well                                                                                               |
| 4     | Data relay                   | When hole punching fails (in a large test by the libp2p team, about 30% of tries failed): TURN. A fileOS node with a public address at a friend's home has a TURN server in it; your own VPS (with coturn, for example) or a project relay with limits also work. Networks that stop UDP use TURN over TCP or TLS |

Every step is a standard: ICE (RFC 8445), STUN (RFC 8489) and TURN (RFC
8656). Browsers have them all. On nodes, str0m and our own STUN and TURN
code do them (see [WebRTC first](#webrtc-first) below).

A device with a fileOS node or the fileOS client on it (another computer,
for example) uses the same
WebRTC to connect to the authority, and uses `<app>.localhost` on the
device. This is a choice, not a need.

### One origin for every app

In the browser, the wall between sites is the origin. So every app, and
every outside service, has its own origin: `<app>--<family>.<app domain>`. It is one
label, so one wildcard certificate for `*.<app domain>` covers every
family; certificate authorities do not give wildcards two labels deep.

- **App origins are under another domain, not under fileos.app.**
  Sign-in and passkeys stay on fileos.app (the passkey RP ID is
  fileos.app). There are two reasons. First, the page of an app can never
  ask for a passkey signature in the name of fileos.app, and this does not
  depend on any list. Second, outside services hold people's own content.
  If Safe Browsing, a company gateway or DNS blocking stops one, it stops
  the app domain, and fileos.app, the way in for everyone, keeps working.
  The authority also checks the origin in every passkey signature and
  takes only fileos.app itself.
- **The browser sees all apps as one site** (one app domain), and our two
  ends keep them apart: the Service Worker takes writes only from its own
  origin (it checks `Origin` and `Sec-Fetch-Site`); cookies of outside
  services are kept on the authority; the Service Worker deletes cookies
  that another origin set for the whole domain; and every answer has
  `Origin-Agent-Cluster: ?1`. Browsers keep sites in separate processes
  (against Spectre), but this does not keep apart apps of one site.
- A Service Worker on the app's origin gives the app's pages: it sends
  requests over a WebRTC data channel to the authority at home, and gives
  the answers to the browser.

### fileos.app carries everything

Every part of fileOS, with the full web pages of outside services, is used
in fileos.app. **There is no VPN, and nobody has to get a program first.** The reasons are
the rights a phone asks for, and what it is like to use:

- A VPN needs a system right, with a warning that the program can see all your
  traffic. A phone runs only one VPN at a time, and many people already use
  one. It runs all the time and uses power. In mainland China, app stores
  do not let VPN programs in.
- Getting a program is a wall in itself: find it, put it on, update it, give
  it rights. A browser asks for no rights, and any device can open a link.

**Nothing is rewritten.** Web proxies like
[Ultraviolet](https://github.com/titaniumnetwork-dev/ultraviolet) rewrite
HTML, JS and CSS because they hold only the middle, and proxy other
people's websites. fileOS holds both ends: the front is fileos.app with its
Service Worker, and the back is the reverse proxy on the authority at home.
So every problem is solved at one end, with the pages as they are:

| Problem                   | Where it is solved                                                                                                                                                                                                                                       |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Relative addresses        | Nothing to do: every service has its own origin                                                                                                                                                                                                          |
| Fixed full addresses      | The back: the outside service has its fileOS address set as its public address (Immich, Jellyfin and others have this setting); the authority sets `Host` and `X-Forwarded-*`, as Caddy does                                                             |
| Requests and page changes | The front: the Service Worker takes fetch, XHR, pictures, video, `EventSource` and page changes, and sends them over a WebRTC data channel to the authority                                                                                              |
| Cookies                   | The back: an answer made by a Service Worker cannot set cookies, so the authority keeps the cookies of outside services for every browser session. Cookies that page scripts read are put in the browser by the Service Worker with the Cookie Store API |
| WebSocket                 | The front, as a switch for each outside service: see "The WebSocket script" below                                                                                                                                                                        |

- **The origin of each service keeps its own line.** The top page of a
  service origin is a small page of fileOS, and the service's web page is
  in an iframe of the same origin in it, with nothing changed. The small
  page keeps the WebRTC line (RTCPeerConnection cannot be used in a
  Service Worker or a worker), and the Service Worker uses it through a
  `MessagePort`. It cannot go the other way, with the service in a frame
  of fileos.app: in the test, Home Assistant and Vaultwarden do not let
  another site put them in a frame, and Safari stops cookies in such
  frames. And fileos.app cannot hide in the service's page: there its
  storage is partitioned, so it does not have the keys of fileos.app.
- **Sign-in:** the first time a service origin is opened, it goes to
  fileos.app, signs in with a passkey there, and comes back with a grant
  (OAuth, with PKCE and DPoP). The service origin gets its own device key,
  kept in its own storage, and proves itself with it on the line.
- **Notifications** work with Web Push, also on iOS 16.4 and later for
  pages added to the home screen.

### The WebSocket script

A Service Worker does not see WebSocket. For an outside service that needs
it, a switch can be turned on: the reverse proxy on the authority puts one
fixed inline script (about 8 KB) first in the `<head>` of every HTML page
of that service, as the page streams through, and puts the sha256 of the
script in the `script-src` of the CSP header. It is done in this one
place, so the Service Worker stays a plain pipe. This is the only change
the switch makes to pages; nothing else is changed. So a CSP in a `<meta>`
tag of the page that stops inline scripts also stops this script. The
script puts an object that acts the same in the place of `WebSocket`, and
sends the frames through a `MessagePort` to the outer fileOS page, which
puts them on the WebRTC line.

The script gets its line from the top page of its origin: when it starts,
it posts a `MessagePort` to the top page, only to its own origin, and the
top page takes ports only from its own origin. No other frame is made.

It was first tested in December 2026 in Chromium, WebKit and Firefox (on
one machine, with a real WebSocket in the place of the WebRTC line, and a
hidden frame in the place of the top page). The script of the reverse
proxy was then tested again in the three engines, with the page going
through the real reverse proxy, in a frame of a small top page that held
the line:

- **Works:** text and binary frames, close codes, `bufferedAmount`,
  `instanceof`, scripts in `<head>` that take `WebSocket` as soon as they
  load, pages in frames of the service page, CSP headers with nonces and
  `strict-dynamic` or with `default-src 'none'`, a `<meta>` CSP after the
  script, and pages with `frame-ancestors 'self'` and
  `X-Frame-Options: SAMEORIGIN`. In the first test also socket.io,
  Trusted Types, zone.js, streamed HTML, pages that start with a BOM or a
  long comment, and COEP; there it was 80% to 90% as fast as the
  browser's own, with 0.01 to 0.13 ms more for each message.
- **Does not work** (the browser's own WebSocket goes to the app domain
  and fails): workers of every kind, because the script goes only into
  pages; `srcdoc` iframes; about:blank iframes reached through
  `frames[i]` or `contentDocument.defaultView`; windows from
  `window.open('')`; sandboxed iframes with no `allow-same-origin`. A
  page that is not in a fileOS top page of its origin gets no line: its
  WebSockets close with 1006 after 5 seconds.
- **Take care:** a page can see the script (`isTrusted` is false). When
  the WebRTC line breaks, the top page closes open lines with 1006, and
  the app has to connect again as after a network break. A hard reload
  skips the Service Worker and costs one more load of the start page.

So it is enough for most outside services, but not for all. Services it
does not work for use the fileOS client. In the test of the web
proxy, Home Assistant did not work with no WebSocket; Immich, Jellyfin and
Vaultwarden worked, but with no live updates. The script still has to be
tested again on the real services.

### The fileOS client: what only it can do

fileos.app does nearly all the work, but there are things a web page
cannot do. fileOS's own **fileOS client** (for phones and computers) does them. It
is not needed: with no client, everything else works the same; with the
client, you get the things below. It uses the same Rust code as fileos.app (the
portable crates), and it is also a p2p reverse proxy. It **asks for no VPN
right**, so app stores in mainland China can take it.

| What a web page cannot do                 | How the fileOS client does it                                                                                                                                                                                                                                                            |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Run in the background                     | Backs up photos and syncs offline files in the background. With fileos.app open, you can still upload, and share photos to it from the photo app                                                                                                                                         |
| The file manager of the system            | Files on iOS (File Provider) and the Storage Access Framework on Android (DocumentsProvider); on a computer, mounted as a disk                                                                                                                                                           |
| Clients of outside services               | The client opens one port on `127.0.0.1` for every outside service, as a reverse proxy. The phone clients of Immich, Bitwarden and Jellyfin use it as their server address. It sends on only that one service, and does not take the traffic of the system                               |
| WebSocket of outside services (if needed) | The web pages of outside services open in a WebView in the fileOS client. The WebView uses a proxy in the same process (`ProxyController` on Android, `WKWebsiteDataStore.proxyConfigurations` on iOS 17 and later), so WebSocket also goes home over WebRTC, with the pages as they are |

### WebRTC first

fileOS **no longer uses libp2p**. Every line between browsers, phones and
nodes is WebRTC:

- Why: fileos.app is the main way in, and browsers only talk WebRTC.
  Neither rust-libp2p nor [litep2p](https://github.com/paritytech/litep2p)
  has WebRTC private-to-private from the libp2p specs (swap signaling
  through a relay, then punch a hole to a node behind NAT). They only do
  WebRTC-direct, where the other end must be reachable straight. In WebRTC
  itself, this is the most normal use. With an authority, nothing else in
  libp2p is needed: there is no DHT, and nodes only talk to fileOS nodes.
- Nodes use three forks that we keep up ourselves, all in the repository:
  - **ICE and data channels:** [str0m](https://github.com/algesten/str0m),
    cut down to data channels only, with no media code (about 5,400
    lines in place of about 34,000).
  - **SCTP:** [dcsctp](https://github.com/webrtc/dcsctp), the Rust SCTP
    of the Google WebRTC team, in the place of sctp-proto. It has the same
    design as the SCTP in browsers, and sends by priority.
  - **DTLS:** [dimpl](https://github.com/algesten/dimpl), with our own
    back end on ring and none of its crypto features.

  So all of the network code is sans-IO, and `fileos-sim` can test NAT,
  lost packets and delay. We do not wait for others to fix problems; the
  fixes are kept in our forks.

- **Congestion control is our own policy.** In the tests, every SCTP
  stack moved only 0.3 to 0.5 MB/s with 1% loss and 30 ms round trips,
  which is the limit of Reno congestion control. How fast a browser
  downloads depends only on the sender in the node, so the node uses its
  own: RACK-TLP to find losses, pacing, and rate control like BBR. It is a
  policy that can be changed. By default, when it shares a line with one
  TCP flow, it takes up to about 70%, so downloads come first.
- Browsers use their own RTCPeerConnection.

| Part                  | With libp2p       | Now                                                                                                                                                                                     |
| --------------------- | ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Proving who a node is | PeerId and Noise  | The node key (ed25519) signs its DTLS fingerprint in signaling; the DTLS handshake checks the fingerprint                                                                               |
| Many streams          | Yamux             | Data channels: one line can have many                                                                                                                                                   |
| Its public address    | identify, AutoNAT | A STUN client, and a list of network interfaces                                                                                                                                         |
| Hole punching         | DCUtR             | ICE in str0m                                                                                                                                                                            |
| Relay                 | circuit relay     | TURN. Browsers have a client; nodes have a sans-IO TURN client; a node with a public address has a TURN server in it                                                                    |
| Opening ports         | UPnP              | UPnP or PCP; the address it gives is one more candidate                                                                                                                                 |
| Finding nodes nearby  | mDNS              | mDNS                                                                                                                                                                                    |
| Signaling             | Not needed (dial) | The rendezvous does signaling too; the authority stays connected to it. With the address and DTLS fingerprint of the other end (on a home network, for example), no signaling is needed |
| Addresses             | multiaddr         | The node key with ICE candidates; rendezvous records keep the candidates and the fingerprint                                                                                            |

## Services: fileOS apps and outside services

Both get the best service fileOS can give. fileOS **does not manage
containers**: people run and update outside services themselves, and
fileOS is their front door and their sign-in.

**fileOS is a p2p reverse proxy, never a VPN.** It only sends HTTP
requests, by name, to one fileOS app or one outside service. It never
puts a device on the home network, never sends any IP packets or ports
through, and never changes the routes or DNS of the system.

|            | fileOS app                                        | Outside service                                                                                                                                                      |
| ---------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| What it is | A WebAssembly component in a sandbox              | An HTTP service people run themselves, such as `http://127.0.0.1:2283`                                                                                               |
| Access     | Its origin, through WebRTC to the authority       | The same, and the authority sends the request on to it                                                                                                               |
| Sign-in    | The kernel signs in for it; it gets `FileOS-User` | With OIDC: fileOS is its OpenID provider. With no OIDC: the authority asks for a sign-in first, then says who it is in a request header (forward auth)               |
| Clients    | Not needed                                        | Not needed: its web pages run in fileos.app. Its own clients also work on the home network, when the authority can be reached straight, or through the fileOS client |
| Files      | fileOS files                                      | Later: give it a fileOS dir as a normal folder                                                                                                                       |

This needs:

- **Standard OIDC:** one issuer for every authority, and client
  registration. Not only EdDSA but also ES256, and RS256 if needed, because
  many OIDC client libraries do not take EdDSA.
- **One issuer URL** that the browser and the back end of the outside
  service both see: the browser gets to the authority through fileos.app,
  and the back end gets to it on the home network. This is still to be
  designed.
- **A session for forward auth.** fileOS apps use no cookies, but the
  normal web pages of an outside service have to stay signed in on its
  origin. This may need a cookie that the authority sets and the service
  never sees, with checks of `Origin` and `Sec-Fetch-Site` against
  cross-site request forgery.

## Accounts: learn from Nextcloud and Synology

Accounts are kept on the authority, and the admin manages them, as in
Nextcloud and Synology. The family needs no node and keeps no keys.

- **The first account is the admin's.** It is made when the authority is
  set up.
- **The admin invites the family** with a link or a QR code. A person opens
  it on a phone, gets to fileos.app, makes a passkey, and is done.
- **Sign-in is with a passkey.** A password with a second step is an option
  the admin can turn on (a policy), for devices that cannot use passkeys.
- **Devices and sessions:** every account has a page that lists the devices
  that signed in and the app passwords. Each one can be taken back.
  Clients for CalDAV, CardDAV and WebDAV use app passwords, as in Nextcloud.
- **Groups, home dirs, shared dirs and quotas**, as in Synology. Every
  account has its own home dir. A shared dir gives users or groups read,
  read-write or manage rights. Every account and every shared dir can have
  a quota. This is the same as fileOS grants on dirs.
- **What the admin can do:** reset a sign-in (with a new invite), turn an
  account off, change quotas, see use. The authority keeps the keys, so the
  admin can read the family's files. This is the same as on any home NAS,
  and people must be told so. Later there can be encrypted dirs that only
  their owner can open (with a key from the PRF extension of passkeys).
- **Sharing with another family**, like federated sharing in Nextcloud.
  Every account has one name for the whole world, for sharing between
  authorities and for moving to another one. Today's `did:fileos` can be
  this name, with its keys kept by the authority (like a PDS in Bluesky).
  People see the name, not the DID.
- **Sharing with someone with no account:** a share link (the signed URLs
  that are built). They also open fileos.app and connect to your authority
  in the same way.

What changes in identity: every person keeping identity keys on their own
node, `add-node` and `join`, and node certificates in the identity space.
Server nodes belong to the authority, and the admin adds them. Phones and
computers are only devices of an account.

## Running it: the admin does not have to

| Pain                       | What we do                                                                                                                                                                                                                 |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Getting it on the box      | One program, with a system service (systemd, launchd, a Windows service), and a Docker image for Synology and Unraid. The rest of the setup is on fileos.app: the box shows a pairing code                                 |
| Updates                    | By themselves, all or nothing, and they can go back: the new version starts and checks itself first, and goes back if it fails (like A/B updates on Android). Formats only get new things                                  |
| Backups                    | A backup is a copy: another machine, or a friend's node (encrypted, so the friend cannot read it). A copy keeps history by **its own** retention, not the authority's compaction, so a stolen device cannot delete history |
| Knowing the backup is good | The authority checks hashes in the copies from time to time. The first page says "Your data is in 3 copies, in 2 places, checked yesterday"                                                                                |
| Something goes wrong       | Warnings go to the admin's phone: disk health, a disk that is nearly full, a copy that is not seen, an update that failed                                                                                                  |
| New hardware               | Make a copy the authority                                                                                                                                                                                                  |
| The admin is gone          | One command puts the whole tree out as normal files and dirs. A page with what to do in an emergency, to print and give to the family                                                                                      |

## Encryption

The authority is your own machine, and apps work on it (pictures in small
sizes, search), so it sees the plain data. Encryption is against **copies
that are not fully trusted**: a VPS company, a friend's backup node, a
stolen disk.

- **Stays:** copies that are not trusted get only encrypted data; deleting
  destroys keys (crypto-shredding); keys wrapped by dir.
- **No longer needed:** sending epoch keys between members with HPKE, and
  every device changing its receiving key every 30 days.
- Every line is encrypted itself: DTLS in WebRTC, with the DTLS
  fingerprint signed by the node key.

## What to test first

1. **Does WebRTC first work?** A web page swaps signaling through a
   rendezvous node, punches a hole with the browser's RTCPeerConnection to
   a node with str0m behind NAT, and opens a data channel. The same
   between two nodes with str0m.
2. **How fast data channels are.** SCTP is often slower than TCP or QUIC
   for big files. Measure it on a home network and on the internet, most
   of all for syncing video between nodes.
3. **Networks that stop UDP:** only TURN over TCP or TLS on port 443 works
   there. str0m reads TCP candidates; check that it fully works with them.
4. **How strong str0m is.** litep2p saw str0m panic on a very large UDP
   packet. We need our own fuzz and simulation tests, and we follow the
   project upstream.
5. **Tests in mainland China:** fileos.app and its rendezvous, signaling
   and STUN can be reached well (also the first time the page is opened;
   the STUN servers of Google do not work in China), and how often hole
   punching works on phone networks and home lines, with IPv4 and IPv6.
6. **Build time and crypto:** measure what str0m and sctp-proto cost with
   `budget`, and decide if DTLS with RustCrypto is right (today the rule is
   that TLS is rustls with ring).
7. **The web proxy:** the Service Worker sends requests through the
   WebRTC line in a page; support for the Cookie Store API in browsers; the
   web pages of outside services people use most (Immich, Jellyfin,
   Vaultwarden, Home Assistant and others) work with no rewriting.
8. **How fast WebAssembly is on home hardware**, for example to make small
   pictures.
9. **The reverse proxy on iOS:** when another program is in front, iOS
   stops the fileOS client, and the proxy on `127.0.0.1` may stop answering. Measure
   how long it keeps working. If it does not, on iOS the clients of
   outside services work only when the authority can be reached straight.

## Decided for the start of the work

These are the defaults the work starts with. The owner may change them;
items 1 and 2 are made final after the tests.

1. **DTLS:** TLS is still rustls with ring. DTLS in WebRTC is our fork of
   dimpl with our ring back end. There is no aws-lc, OpenSSL or
   RustCrypto. Only DTLS 1.2 at first; 1.3 comes after its problems are
   fixed. The DTLS certificate is a random P-256 key made the first time
   the node starts and kept in the node state, and its fingerprint is
   signed by the node key.
2. **App origins:** `<app>--<family>.<app domain>` (see above). Made final
   after the test of the web proxy.
3. **Names:** file names are in Unicode NFC. In one dir, a name that is the
   same as another after case folding is refused, or renamed by a policy.
   So nothing goes wrong on macOS, Windows or WebDAV.
4. **Account credentials are in the journal:** passkeys, app passwords and
   devices are records in the journal, so they go with a handover to a new
   authority. Refresh tokens are only a cache. New devices and invited
   people have no device key yet, so the authority writes their records;
   the device does not sign them itself.
5. **WebAssembly in the browser:** a plain `extern "C"` interface with
   CBOR, and no wasm-bindgen (and, for build time, no procedural macros).
6. **The fileOS client** comes later: the first waves of work need only
   fileos.app.

## Not decided yet

- Who gives the data relay: will the project run one with limits?
- The issuer URL for outside services, and how forward auth works.
- How fileos.app on a new device knows which authority to connect to: the
  last one, the name of the family, or an invite code.
- When the project runs fileos.app, people have to trust the code it
  gives. Builds must give the same result every time, with their hashes
  made public, and the authority at home can give the same page on the
  home network.

## Order of work

1. **This page** (English and Chinese).
2. **The data layer on the authority:** it takes the place of the causal
   graph and the split of #56. Everything else is built on it.
3. **The network, WebRTC first:** connections on str0m, signaling, STUN,
   TURN and mDNS, in place of `fileos-net` and libp2p. Tests 1 to 6 above
   come first, at the same time as step 2.
4. **Accounts:** the admin, invites, passkeys, devices and sessions,
   groups, home dirs, quotas.
5. **fileos.app:** the web page and the proxy in it.
6. **Services:** the front door for outside services, standard OIDC,
   forward auth.
7. **Running it:** packages and system services, updates by themselves,
   backups and checks, warnings, export.
8. **Files where people use them:** WebDAV (mounting and sync), then
   CalDAV/CardDAV and Bitwarden.
9. **The fileOS client:** backup and sync in the background, the file
   manager of the system, and the reverse proxy for clients of outside
   services.
