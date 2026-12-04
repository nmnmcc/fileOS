---
default: patch
---

# Wasmtime 51.0.1, with security fixes

fileOS now runs apps on Wasmtime 51.0.1. This version fixes a number of security problems in 51.0.0 (RUSTSEC-2026-0629 to RUSTSEC-2026-0648). Some of them let an app make the node crash, or let an app use more time than its fuel.
