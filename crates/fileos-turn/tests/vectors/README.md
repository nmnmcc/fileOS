<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# TURN messages from browsers

`turn-tcp-chromium.jsonl` and `turn-tcp-webkit.jsonl` are copied with no change from spike S5 (branch `spike/spike-udp-blocked-networks-turn-tcp-and-fuzzing`, commit `ec68977`, folder `spikes/udp-blocked/vectors/`; see `spikes/udp-blocked/RESULTS.md` there). They are the TURN messages Chromium 159 and Playwright WebKit 27.2 sent to coturn 4.19.2 over TCP, and coturn's answers, captured on 2026-12-04. The REST secret was `s5-spike-secret` and the realm `fileos.test`. ChannelData lines have only the first 64 bytes of data in `hex`.
