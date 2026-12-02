---
default: patch
---

# `/identity` stays while a node moves to the home space of its identity

When a node joined an identity, `/identity` could be empty for a short time. The node moved to the home space of the identity before it could read the mount of the identity space there. Now the node waits until it can read every name that it has in both home spaces, and only then moves.
