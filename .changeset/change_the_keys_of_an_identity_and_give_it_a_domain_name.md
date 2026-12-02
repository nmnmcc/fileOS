---
default: minor
---

# Change the keys of an identity, and give it a domain name

`fileos identity add-rotation-key` and `remove-rotation-key` change the rotation keys of an identity. `fileos identity new-signing-key` makes a new signing key; all nodes of the identity move to it by themselves. `fileos identity new-recovery-key` makes a recovery key to keep on paper, as 24 BIP-39 words, and `fileos identity recover` takes back the identity with them, even when the other keys are lost or stolen. `fileos identity add-name`, `remove-name` and `check-name` make a domain name, such as `alice.example`, the name of an identity, with a `_fileos` DNS TXT record or a `/.well-known/fileos-did` file, as the handles of AT Protocol do.
