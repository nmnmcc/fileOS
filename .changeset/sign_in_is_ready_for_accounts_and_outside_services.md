---
default: patch
---

# Sign-in is ready for accounts and outside services

New passkeys are discoverable, with a 32-byte hash of the account as their user handle. Passkeys made before still work: on a node, the credential ID says whose passkey it is, and the sign-in page still gives the browser the IDs of the node's passkeys. The kernel can sign ID tokens with `ES256` as well as `EdDSA`, for the OpenID Connect libraries of outside services, and Discovery says both. Signed URLs may be `https` URLs too.
