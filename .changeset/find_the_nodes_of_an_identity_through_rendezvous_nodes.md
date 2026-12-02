---
default: minor
---

# Find the nodes of an identity through rendezvous nodes

`fileos identity find` finds the nodes of a person by their link, DID or domain name, and connects to them. The nodes of an identity send small, encrypted records of where they are to the rendezvous nodes in their list; the name and key of a record change every day and come from the DID, so a rendezvous node does not learn whose record it keeps. The project's rendezvous node is the default in the list; `fileos identity add-rendezvous` and `remove-rendezvous` change it. `fileos node run --rendezvous everyone` makes a node a rendezvous node for everyone, with limits, from memory only.
