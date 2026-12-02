---
default: patch
---

# The state of a space is made step by step

When new entries come after every entry that a node has, the node now checks only the new entries and adds them to the state, in place of working out the state again from all entries. With 5000 files, 5000 writes take 0.7 s in place of 17 s. The node also keeps its mounts in memory, and two nodes no longer send the same entries to each other again and again when the entries wait for entries that will not come.
