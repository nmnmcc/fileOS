---
default: major
---

# Files and dirs with IDs

Dirs are real now: a dir is a file with an ID, and a space is a tree of dirs, not a list of names. A file keeps its ID when it is renamed or moved, and it can be in many dirs. A grant on a dir is on the dir and everything under it, and it goes with the dir when it moves. Each dir has its own key, so keys follow the dir too. The permission `space.checkpoint` is now `data.checkpoint`. The forms of entries and of the store changed, so a node made before this change must be made again.
