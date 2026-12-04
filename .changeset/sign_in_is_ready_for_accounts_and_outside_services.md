---
default: patch
---

# Sign-in is ready for accounts and outside services

New passkeys are discoverable, with the account as their user handle, so the sign-in page no longer gives the browser a list of passkeys. The kernel can sign ID tokens with `ES256` as well as `EdDSA`, for the OpenID Connect libraries of outside services, and Discovery says both. Signed URLs may be `https` URLs too.
