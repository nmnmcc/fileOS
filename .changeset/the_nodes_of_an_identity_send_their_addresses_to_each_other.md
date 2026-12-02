---
default: minor
---

# The nodes of an identity send their addresses to each other

Each node of an identity signs a record of its addresses, and sends it to the other nodes of the identity, which pass it on. When a node of the identity moves to a new address, the others find it and connect to it again. `fileos identity` shows where each node is.
