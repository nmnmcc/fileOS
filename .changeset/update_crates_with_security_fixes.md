---
default: patch
---

# Update crates with security fixes

The connections between nodes now use `snow` 0.10.3 and `curve25519-dalek` 5.1.0. These fix RUSTSEC-2026-0626 (a failed handshake did not undo its state) and RUSTSEC-2026-0620 (wrong results from the AVX-512 code). `sha2` 0.11.2 was yanked, so it is now 0.11.3.
