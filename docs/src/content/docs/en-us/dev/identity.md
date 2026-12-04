---
title: "Identity and finding nodes"
description: How a person has one identity, and how anyone who knows it finds all of that person's nodes, with no center.
---

:::note[Status: design, partly built]
Steps 1 to 4 of the [plan](#plan) are built: `did:fileos`, the identity
space, node certificates, identity links, more keys, domain names, address
records and rendezvous. The project does not run a rendezvous node yet
(step 5), so the default rendezvous list is empty. Relay addresses in
address records are not built yet.
:::

:::caution[The plan is changing]
The new direction in
[Self-hosting: the authority, access and accounts](../selfhost/)
will change these parts of this page: every person keeping identity keys on their own node, with `add-node`, `join` and node certificates.
:::

## The goal

A person has **one identity**. Anyone who knows the identity can find
**all the nodes** of that person: a box at home, a small VPS, a laptop. No
company, server or global network is needed for this.

## Identity and node are different things

- An **identity** is a person. It is a [W3C DID](https://www.w3.org/TR/did-core/)
  of the method `did:fileos`, for example `did:fileos:4kq…`.
- A **node** is a machine. It has its own ed25519 key, `N`, which is also its
  libp2p PeerId.

An identity may have many nodes, and its nodes may change. The keys of the
identity may change too. The DID does not change.

## did:fileos: the did:plc method, with no directory

We do not make a new kind of identity. `did:fileos` is the
[`did:plc`](https://web.plc.directory/spec/v0.1/did-plc) method of AT
Protocol, which millions of Bluesky accounts use, and we keep its rules:

- **The DID is the hash of the first operation of a signed log.** No one can
  make a different first operation with the same hash, so the DID proves
  itself.
- **Each operation gives the whole state of the identity:**
  - `rotationKeys`: 1 to 5 keys that control the identity. The first one has
    the highest priority.
  - `verificationMethods`: keys for other work, by name. The key `fileos` is the
    **signing key** of the identity in fileOS.
  - `alsoKnownAs`: other names of the identity, such as a domain (see
    [Names](#names-a-domain-as-another-name)).
  - `services`: where to find things. `fileos_identity` names the identity space.
- **Every operation after the first is signed by a rotation key of the state
  before it**, and names the operation before it by its hash.
- **Keys are `did:key`**, and an operation has at most 7500 bytes and 10
  verification methods.
- **Rotation keys and the signing key are different keys**, as in AT Protocol.
  A rotation key can change everything, so it may be kept offline, for
  example on paper. The signing key does the daily work, on one node.

In fileOS, this log is kept in the identity space and synced like other
data. Every node checks it with the keys in the log itself, so no one else
has to be trusted. A person is a **principal**, not a space or a file: the
DID names the person, and the spaces they own have IDs of their own (see
[The model](../access/)).

We change three things, each for a reason:

| `did:plc`                                                                                                               | `did:fileos`                                                                                                                                                                                                                                                                                                          | Why                                                                                                                                          |
| ----------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Rotation keys are secp256k1 or P-256                                                                                    | All keys are ed25519; the hash is BLAKE3                                                                                                                                                                                                                                                                              | These are the key and hash of the rest of fileOS                                                                                             |
| The DID is the first 120 bits of the hash                                                                               | The DID is the full hash (52 characters of base32)                                                                                                                                                                                                                                                                    | Names are for people; the DID is for machines, so it does not need to be short                                                               |
| A directory server (plc.directory) keeps the log, puts forks in order, and gives the time for a 72-hour recovery window | The log is in the identity space, on the nodes of the identity and of people who know it. At a fork, the branch whose first operation was signed by the rotation key with the higher priority wins. Between operations of the same priority, the one the node saw first stands, as in did:plc; the hash never decides | No center. A higher key can always take back what a lower key did. There is no time window, because no clock can be trusted without a server |

The DID log is a fact that every node can check, so the kernel checks it.
The formats are part of the contract between nodes.

### The identity space

Every identity has one space, owned by the signing key, so only the signing
key writes to it. It has:

| Path          | What it is                                                                  |
| ------------- | --------------------------------------------------------------------------- |
| `/did/<hash>` | The operations of the DID log, each by its hash                             |
| `/nodes/<N>`  | A node certificate: the signing key says that `N` is a node of the identity |

The operations check themselves. The signing key could delete one, but it
cannot make one, because only rotation keys sign operations.

A **node certificate** names the DID and the node, and is signed by the
signing key. It is good while that key is the `fileos` key of the identity. To
take a node away, the signing key deletes its certificate.

The nodes of an identity keep a copy of its space, and so can people who
follow the identity. On a node, the identity space is mounted at
`/identity`.

When a signing key is lost or stolen, a rotation key writes an operation with
a new signing key. Because the owner of a space does not change, the new
signing key makes a new identity space, and the operation names it.

### Making an identity and adding a node

1. `fileos identity new` makes a rotation key and a signing key on this node, the
   identity space, and the first operation. It prints the DID.
2. On the node that holds the signing key: `fileos identity add-node <node key>`. It
   puts the certificate of the node into the identity space, lets the node
   read and keep the space, and prints the ID of the space.
3. On the new node: `fileos identity join <space ID>`. It mounts the space at
   `/identity`, and gets it from the first node.

`fileos identity remove-node <node key>` deletes the certificate, takes back the
node's grant on the identity space, and puts a revocation signed by the
signing key at `/revoked/<node>`. Every node of the identity writes the
revocation into the spaces it has, so the removed node loses what it had as a
node of the person, everywhere. To add it again, the identity needs a new
signing key.

### Changing keys

A node that holds a rotation key writes the operations. To put an operation
into the identity space, it must hold the signing key too.

- `fileos identity add-rotation-key <did:key> [--first]` and
  `fileos identity remove-rotation-key <did:key>` add and take out rotation
  keys, for example the key of another device. With `--first`, the key gets
  the highest priority.
- `fileos identity new-signing-key` makes a new signing key on this node.
  The node makes a new identity space, owned by the new key, and copies into
  it the DID log, the home file, the revocations and a new certificate for
  every node. The new operation names the new space. Every node of the
  identity sees the operation (in the old space, or from a peer, because the
  operations check themselves), gets the new space and mounts it at
  `/identity` in place of the old one.

A new operation comes after the last operation of the line that wins whose
state has the key as a rotation key. Most of the time, that is the last
operation. When a key with a lower priority took the key out, the new
operation forks from before that, and wins.

### A recovery key on paper

`fileos identity new-recovery-key` makes a rotation key that no device keeps,
and puts it first, with the highest priority. It prints 24 words to write
on paper. The words are [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
words, as in many wallets, and the key comes from them with BIP-39 (with
no passphrase) and [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
(the ed25519 master key). So other tools that know these standards make the
same key from the words. The first four letters of each word are enough.

`fileos identity recover` reads the words, on a node that has a copy of the
identity space. The new operation, signed by the recovery key, makes the
rotation keys the recovery key and a new rotation key of this node, and
gives this node a new signing key and a new identity space, as
`new-signing-key` does. All other rotation keys are taken out. A thief who
had another key loses the identity, because the recovery key has the
higher priority.

A thief with a stolen key can also fork the log from before the recovery
key was added, with the same key. The nodes that saw the real operation
first keep it, and the recovery key still wins from there. A node that
never saw the log, and gets the thief's operation first, follows the
thief: there is no directory to say which came first. So make the
recovery key soon after the identity.

### A grant to a person

`fileos space grant /family did:fileos:… read-write` gives the permissions to the
person, so to every node of their identity, also to nodes added later. Each
node shows its certificate when it connects; a node that has the space writes
a vouch for it (see [The model](../access/#principals)). `fileos identity
remove-node` takes one device away from every space; a new signing key takes
all old certificates away at once.

A node checks a certificate against all of the log that it knows, not only
the part that the other node shows, and does not take a node that a
revocation took out. So an old certificate is no good once the node knows
the new signing key. A node that knows only the old part of the log takes
it until it learns the rest.

### Identity links

A person gives their identity as a DID URL with hints:

```
did:fileos:<id>?r=<multiaddr>&r=<multiaddr>
```

The `r` values are **hints**: rendezvous nodes or nodes of the identity. They
may be old. The link is still good when they are, because the other ways of
finding nodes (below) do not need them.

### Names: a domain as another name

We take the handles of AT Protocol as they are. A person who has a domain,
such as `alice.example`, can use it as the name of their identity:

- The domain points to the DID, with a DNS TXT record at `_fileos.alice.example`
  with the text `did=did:fileos:…`, or with the file
  `https://alice.example/.well-known/fileos-did`.
- The DID points back to the domain: `alsoKnownAs` has `fileos://alice.example`.
- A name is good only when both point to each other.

The only change is the names of the record and the file (`_fileos` and
`fileos-did`, not `_atproto` and `atproto-did`), because one domain may also be
the handle of a Bluesky account, which has a different DID.

`fileos identity add-name alice.example` puts the name into `alsoKnownAs`, and
prints the record to make. `fileos identity remove-name` takes it out.
`fileos identity check-name alice.example` asks DNS (over UDP, to the DNS
server of the machine) and the web (over HTTPS, with rustls) where the
domain points, and says if the DID points back. When DNS and the web name
different DIDs, the name points nowhere. The DNS messages and the rules are
in `fileos_id::name`, with no network, so they are tested with no network.

## Two kinds of record

Finding nodes is two questions, and they change at very different speeds:

|           | Which nodes are mine            | Where each node is now                 |
| --------- | ------------------------------- | -------------------------------------- |
| How often | Seldom: a new device            | Often: a new IP address, a new network |
| Signed by | The signing key of the identity | The node key `N`                       |
| Kept in   | The identity space (synced)     | Address records, not in any log        |

An **address record** says: node `N`, these addresses, number `seq`, good
until time `t`. It is signed by `N`. A record with a bigger `seq` takes the
place of one with a smaller `seq`. By default the addresses are relay
addresses (through Circuit Relay), not the IP address of the home.

Both kinds of record are signed. So any node can pass them on, but no node can
make false ones. The worst that a helper can do is to say nothing.

### How the nodes of one identity send address records

- A node signs a record of the addresses it listens on, the ones that other
  machines can reach first, at most 8. It is good for a day. The node signs
  a new one when its addresses change, and every hour. `seq` is the time
  it was signed. (Relay addresses are not built yet.)
- The record goes to the connected nodes that showed (with `Iam`) that they
  are nodes of the same identity, in the sync message `Addresses`, with the
  certificate of the node. A node that connects gets every record that
  the other node has.
- A node keeps a record when it is signed by its node, has not ended, is
  newer than the one it has, and the certificate is good for the DID log
  of its own identity, and the node is not revoked. It sends new records
  on to its other nodes of the identity, so they go along a line of nodes.
- When a record of a node that is not connected comes, the node connects
  to it. So the nodes of one identity find each other again when one of
  them moves.
- Records are kept in memory only, at most 256, and go when they end or
  when their node is revoked. `fileos identity` shows them.

The logic is in `fileos_dir::Node` (sans-IO), and `fileos-sim` tests it.

## Rendezvous nodes

A **rendezvous node** keeps address records for identities and gives them to
people who ask. It is like a Nostr relay, but much smaller.

### Why Nostr relays come together on a few servers

A Nostr relay does a lot: it keeps all content for a long time, answers
queries with any filter (so it needs a database and indexes), has feeds and
search, stops spam and keeps mailboxes. The content is on the relay, so
readers have to go where the content is. A relay costs a lot to run, and
everyone goes to the big ones.

Also, Nostr users do not run anything themselves. Their clients are thin, so
everything has to be on the servers of other people. In fileOS, everyone
already runs a node.

### What a rendezvous node does, and only that

These are rules. New features may not break them:

- **It keeps only pointers.** Small address records, about 1 KiB for each
  identity. No content, no history.
- **It looks up only by an exact key.** No query language.
- **Data is not on it.** Data is on the nodes that keep each space. When a
  rendezvous node goes away, only one way to find people goes away. No data
  goes with it.
- **It works from memory only.** It needs no disk. After a restart, nodes
  send their records again in a few minutes.
- **It is part of `fileos`.** Any node with a public address can be one, with no
  other program and no config. A node can also be only a rendezvous node.
- **It has limits.** A small number of records for each key, a size limit for
  each record, a limit on how often a node may write, and records that end.

Rendezvous is not the same job as keeping data (the `store` ability), keeping
mail for nodes that are offline, or relaying connections. A node may do any of
these jobs and not the others. Relaying is the one that costs money (bandwidth),
so it has its own limits.

Whom a rendezvous node helps is a policy, with a default. By default, a node
with a public address is a rendezvous node for the identity of its owner and
for the nodes that its owner trusts.

### The rendezvous service of the project

The project will also run a rendezvous node, on one small server with a
relay that has limits. It does not run one yet (step 5): until it does, the
default list (`PROJECT_RENDEZVOUS`) is empty. Its address will be
`/dns/rendezvous.fileos.app/tcp/4001/p2p/<peer ID>`: the name is in the
project's own domain, and the peer ID at the end is there so that no other node can answer in its place. One small server is enough for a very large number of
identities: a million identities is about 1 GB of memory, and the signatures
of their records take about a tenth of one CPU core.

It is not special:

- It runs the normal `fileos`, with the same code and protocol as any other
  rendezvous node. Its address is not in the kernel.
- It is a default in the policy. A new identity will have
  it in its rendezvous list. `fileos identity` shows it, and one command takes it away.
- The nodes of the owner come first. When an identity has a node with a public
  address, that node comes first in the list and in the hints of its link.
- When it is down, nobody is lost. People who know you already have your
  identity space. Only people who find you for the first time need it.

## Keys that cannot be followed back

A rendezvous node must not learn which identity a record is for, and nobody
may be able to make a list of all identities. So records are not kept under
the DID. For each day (a **period** `p`, of 24 hours), the nodes of the
identity make:

```
name = BLAKE3 derive_key("fileos rendezvous name v1", DID || p)
key  = BLAKE3 derive_key("fileos rendezvous key v1",  DID || p)
```

- The record is kept under `name`. The name is new every day, and it cannot
  be followed back to the DID.
- The record is encrypted with `key`, with XChaCha20-Poly1305. Inside it are
  the node certificate (signed by the signing key), the address record
  (signed by `N`), and the line of the DID log, so that a reader can check
  the certificate before it uses the record.
- Anyone who knows the DID can make `name` and `key` and find the record.
  Anyone who does not know the DID cannot.

On the rendezvous node, each node `N` has its own place under a name. Only
`N` can change its place, because the record is signed by `N`.

Anyone who knows the DID can also put records under its name, with node
keys of their own. The rendezvous node cannot tell them from good ones,
because it does not know the DID. So:

- A reader uses a record only when its certificate is signed by the signing
  key that the DID log has now. The log is what the reader knows, and the
  lines in the records. A look that gets only records that do not check
  goes on to ask the next group. So a false record cannot send a reader to
  another address.
- When a name is full, the oldest record under it goes. The nodes of the
  identity send their records again every hour, so they get back in.
- Each IP address (for IPv6, each /64) may send 10 records a minute and
  have 64 records in the store.

A rendezvous node and a reader that does not know the identity cannot see
that a node was revoked: the node itself sees that when it connects (with
`Iam`).

In the last two hours of a period, nodes also send their records for the next
period. When people look, they try the period of now, and in its first two
hours also the one before it, in case clocks are not the same.

### Why not the key blinding of Tor

Tor onion services make a blinded key from the identity key, and records are
signed with the blinded key. That needs a secret key of the identity (or
certificates that it made earlier) for every period. In fileOS the secret
keys of the identity are on one device only, and that device may be offline. With the
design above, the nodes do the work alone, and we need no new kind of
cryptography: only BLAKE3, ed25519 and XChaCha20-Poly1305, which are already
in the dependency tree.

### What this does not hide

- The rendezvous node sees which node key sends a record, and the IP address
  it comes from.
- It sees which node asks for which name. It cannot see the identity, but it
  can see that node `X` looked for the records that node `N` sent. So it sees
  links between nodes.
- Anyone who knows your DID can see your addresses. By default they are relay
  addresses, not the address of your home.

Asking through the node of a friend would hide more. That is for later.

## How a node is found

To find the nodes of an identity:

1. **Hints.** Ask the rendezvous nodes and nodes in the link.
2. **The rendezvous list.** Ask the rendezvous nodes in the identity space,
   if we have a copy of it.
3. **People we know.** Ask the nodes we are connected to. A node that has
   records for `name` (as a rendezvous node, or from an earlier look) answers.

When one node of the identity answers, we have all of them: it has the identity space
with every node certificate, and the nodes of one identity send their newest
address records to each other.

If we know only the DID, with no hints, no copy of the identity space and no
shared rendezvous node or friend, we cannot find the nodes. In practice
people get an identity from a link, a QR code or a friend, so there are
always hints.

`fileos identity find <DID, link or domain>` does a look and connects to the
nodes it finds. It checks the certificate in each record with the DID log
before it dials, and a found node shows again that it is a node of the
identity (with `Iam`) when it connects.

## The protocol

A libp2p request-response protocol, `/fileos/rendezvous/1`, with CBOR messages:

- `Publish(record)`: the answer is `Ok` or `Refused(reason)`.
- `Find(name)`: the answer is the records under `name`.

The logic (records, checks, limits, what a rendezvous node keeps, the steps of
a look) is sans-IO, in a portable crate, so it runs in `fileos-sim`.

### Signaling

A rendezvous node also does signaling for WebRTC: it helps two ends swap
what they need to punch a hole through NAT (SDP offers and answers, and ICE
candidates). The authority at home stays connected to it, so a browser can
reach the authority with no address of its own.

- **Attach.** When a connection opens, the rendezvous node sends
  `Challenge` (32 random bytes). A node sends `Listen`, signed with its node
  key over the challenge and the key of the rendezvous node. So only the
  holder of the node key can attach as that node, and a listen made for
  another rendezvous node does not work here. The node is attached while its
  connection is open. A new listen of the same node takes the place of the
  old connection, which gets `Gone`. Whom a rendezvous node does signaling
  for is the same policy as for records.
- **Signal.** Someone who wants to connect (a browser has no node key)
  sends `Signal { to, nonce, payload }` to a node key. The node gets it as
  `Signal { from, nonce, payload }`, where `from` is the number of the
  connection it came on. When the node is not attached, the answer is
  `Gone`.
- **Reply.** The node sends `Reply { to, nonce, payload }`. It goes to the
  connection `to` only when that connection sent a signal with that nonce to
  the node in the last 10 seconds. When the connection of a node closes,
  everyone who waits for a reply from it gets `Gone`.
- **The answer proves the node.** The payload is an offer, an answer, an
  ICE candidate, or STUN and TURN servers. The rendezvous node does not read
  it. The answer of a node has a proof, signed with the node key, that the
  DTLS fingerprint in the answer is its own, bound to the ICE user name of
  the answer. The end that dials (`Dial`) takes only an answer whose proof
  checks and is of the node it dialed. So a rendezvous node cannot put
  itself in the middle: the DTLS handshake checks the fingerprint.
- **Limits** (`SignalLimits`, a policy): 120 signaling requests a minute for
  each source; 8 KiB for each payload; 64 signals that wait for each node
  and 10 000 in all, each for at most 10 seconds after the last one; 10 000
  attached nodes; 20 000 connections, 256 from one source, and a connection
  that is not attached ends after 5 minutes with nothing. Like the records,
  all of it is in memory only: after a restart, nodes attach again.
- **On a WebRTC line.** A browser reaches a rendezvous node with WebRTC.
  On that line, each request and each answer is one CBOR message on the
  `SIGNAL` channel (3) of `fileos-wire`, cut into frames with `Split` and
  put together with `Join`. A rendezvous node takes requests of at most 32
  KiB.
- **Tests** in `fileos-sim` (`rendezvous/signal_tests.rs`): an offer reaches
  an attached authority and the answer comes back; only the holder of a node
  key can attach; a listen for another rendezvous node is refused; a new
  listen takes the place of the old one; limits for each source and for size;
  a reply needs a signal that waits; signals end; a node that goes gives
  `Gone`; a restart loses only memory; a dial refuses an answer of another
  node or with no proof for its ICE user name; a dial ends on `Gone` and on
  time; and every table has a cap.

## How it is built

- **Records.** `fileos_id::rendezvous`. A record has the name, the node `N`,
  `seq` and the end time in the clear, the sealed certificate, address
  record and line of the DID log, and the signature of `N` over all of them.
  The nonce comes from the key and what is sealed. A record ends when its
  address record ends, or two hours after the end of its own period. It is
  at most 16 KiB, room for a log of about 25 operations. A rendezvous node
  takes no record that ends more than 29 hours after the time now.
- **Sending.** A node of an identity sends its records for this period (and
  in the last two hours, for the next one) to every node in the rendezvous
  list and to the connected nodes of its identity, and keeps them in its own
  store. It sends again when its address record changes, at a new period,
  and every hour.
- **The rendezvous list** is the file `/rendezvous` in the identity space,
  one multiaddr on each line. With no file, the list is the project's
  rendezvous nodes (`PROJECT_RENDEZVOUS` in `fileos-node`), which is empty
  until the project runs one. Every address in it must have a peer ID (a
  test checks this). `fileos identity add-rendezvous <addr> [--first]` and
  `fileos identity remove-rendezvous <addr>` change the list; removing a
  project's node writes a list without it. `fileos identity` shows the list
  (`meet`), and the link of a node has its addresses and then the list as
  hints. An address with `/dns/…` is looked up with the resolver of the
  machine; an address with no `/p2p/…` goes to whatever node answers there.
- **Whom a node helps** is a policy (`--rendezvous` of `fileos node run`):
  `owner` by default (the nodes of its identity, and the nodes and people
  with a grant in a space on the node), `everyone`, or `off`. Anyone may ask
  `Find`.
- **Limits** (`Limits`, a policy): 10 000 records by default
  (`--rendezvous-records`); 16 places for each name, where the oldest goes
  when a new one comes; 10 writes a minute and 64 records for each IP
  address (for IPv6, each /64); 16 KiB for each record; and records end.
  The store is in memory only, and so is the count of writes (at most 1024
  addresses, or one for each record the store may have).
- **Tests** in `fileos-sim` (`rendezvous`): a look finds every node; a name
  shows nothing of the DID; the order of a look; records over the end of a
  period; every limit; records that do not check; a name full of false
  records, where the real record still gets in and is the only one found;
  a look that does not end on false records; a node of the identity that
  answers for all of its nodes, and that has nothing after a restart until
  they send again. `fileos-node/tests/rendezvous.rs` does a look over
  libp2p.

### Running a rendezvous node

Any node with a public address can be a rendezvous node for many people,
with no other program:

```sh
fileos node init
fileos node run --listen /ip4/0.0.0.0/tcp/4001 --rendezvous everyone \
  --rendezvous-records 1000000
```

A million records is about 1 GB of memory (more when identities have long
DID logs). To make it the default for everyone, the project puts its
address, with its peer ID, in `PROJECT_RENDEZVOUS` (step 5).

## Plan

1. **Identity:** `did:fileos` (the DID log, rotation keys, the signing key),
   the identity space, node certificates, identity links, and adding a node
   (`fileos identity`, `fileos identity new`, `fileos identity add-node`, `fileos identity join`). Built.
2. **More keys and names:** add and change rotation keys and the signing key,
   a recovery key kept on paper, and domain names (`_fileos` and
   `/.well-known/fileos-did`). Built.
3. **Address records:** nodes sign their addresses, and the nodes of one
   identity send them to each other. Built.
4. **Rendezvous:** names and encryption by period, the rendezvous store with
   its limits, the order of a look, and a default list for the project's
   rendezvous node (empty until step 5). Tests in `fileos-sim`. Built.
5. **The project's rendezvous node:** put it on a server at
   `rendezvous.fileos.app`, and put its address with its peer ID in
   `PROJECT_RENDEZVOUS`.
