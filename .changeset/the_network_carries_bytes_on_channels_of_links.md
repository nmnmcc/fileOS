---
default: patch
---

# The network carries bytes on channels of links

The network part of fileOS now carries only bytes: a line to another node is a link, and bytes go on numbered channels of a link. The node puts its own messages into bytes. Sync and work between nodes now go over the libp2p protocol `/fileos/link/0.1.0`, so a node of this version does not sync with a node of an older one. `fileos node connect` now takes only an address that ends with `/p2p/<node>`, so no other node can answer in place of the one you meant. `fileos node status` gives addresses in this form.
