---
default: patch
---

# Nodes get every entry of a log with two entries at one number

When a node writes the acts of a stale entry again on top, its log has two entries with one number. A node that had the stale one did not get the new one, because sync went by the numbers of entries. Nodes now also send their heads, and ask a peer once for the whole space when entries wait for entries that do not come. Both use messages that nodes have already.
