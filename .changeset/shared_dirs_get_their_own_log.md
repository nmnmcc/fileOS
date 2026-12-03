---
default: minor
---

# Shared dirs get their own log

A dir can now get a log of its own when it is shared with someone who cannot keep the whole log. The paths stay the same, the IDs of files and dirs stay the same, and the person gets only that dir, with new keys. A file or dir can also move to a dir in another log. Two devices that share one dir at the same time, writes at the same time as a split, and take-backs at the same time as a move all end in the same state on every node. The node does not use this yet: it comes with one tree on a node.
