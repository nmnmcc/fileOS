---
default: minor
---

# Apps move when a node joins, and two mounts at one name

When a node joins an identity, the apps it had move into the home space of the identity, with their private data and the grants in their views, so they keep what they had and run on every node of the person. When the identity has the same app already, the node uses that one. When two nodes of a person mount spaces at one name at the same moment, every node now settles it the same way: the mount file with the lowest ID keeps the name, and the other is at a second name such as `/photos~1a2b3c4d`. The node says so in its log.
