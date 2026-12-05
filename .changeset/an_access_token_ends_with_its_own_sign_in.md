---
default: patch
---

# An access token ends with its own sign-in

When one browser key signed in to an app two times, taking back the first sign-in did not end the access token of that sign-in, because the check looked for any live sign-in of the same key. Now every access token names its own sign-in, and it stops working as soon as that sign-in is taken back.
