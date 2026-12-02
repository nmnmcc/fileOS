---
default: patch
---

# Nodes get every entry of a log with two entries at one number

When a node writes the acts of a stale entry again on top, its log has two entries with one number. A node that had the stale one did not get the new one, because sync went by the numbers of entries. Nodes now also send their heads at numbers the peer has, and ask a peer for the entries that waiting entries come after, by hash, with a new message `WantEntries` (at most 64 at a time, once each). A node that does not know the new message drops it.
