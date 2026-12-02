---
default: minor
---

# Find the nodes of an identity through rendezvous nodes

`fileos identity find` finds the nodes of a person by their link, DID or domain name, and connects to them. The nodes of an identity send small, encrypted records of where they are to the rendezvous nodes in their list; the name and key of a record change every day and come from the DID, so a rendezvous node does not learn whose record it keeps. A reader checks the certificate in each record with the DID log before it uses it. The default list is for the project's rendezvous node, which does not run yet, so it is empty; `fileos identity add-rendezvous` and `remove-rendezvous` change the list. `fileos node run --rendezvous everyone` makes a node a rendezvous node for everyone, with limits, from memory only.
