---
default: major
---

# Data from unreleased versions before this one no longer loads

The node no longer reads the older forms of its data. Make a new node.

- A checkpoint is good only when it signs the hash of the state in its present form. Checkpoints made by older nodes do not load.
- The snapshot of a space is only in `spaces/<id>.log`. A `spaces/<id>.base` file is not read.
- Content is in the folder `content/` of the data directory, not in `blobs/`.
- The service in the DID document that names the identity space has the type `FileOSIdentitySpace`, not `FileOSIdentityFolder`.
