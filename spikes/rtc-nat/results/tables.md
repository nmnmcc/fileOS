## Node to node (real UDP sockets on this machine)

| A          | B          | line, each way | open | open median | open max | RTT median |
| ---------- | ---------- | -------------- | ---- | ----------- | -------- | ---------- |
| none       | none       | clean          | 6/6  | 73 ms       | 88 ms    | 0.14 ms    |
| none       | none       | 5% 50ms        | 6/6  | 732 ms      | 4009 ms  | 121.00 ms  |
| none       | none       | 20% 100ms      | 3/6  | 5694 ms     | 11065 ms | 252.69 ms  |
| full       | full       | clean          | 6/6  | 63 ms       | 69 ms    | 0.08 ms    |
| full       | full       | 5% 50ms        | 6/6  | 1159 ms     | 3380 ms  | 120.79 ms  |
| full       | full       | 20% 100ms      | 5/6  | 4499 ms     | 6727 ms  | 245.76 ms  |
| restricted | restricted | clean          | 6/6  | 66 ms       | 319 ms   | 0.06 ms    |
| restricted | restricted | 5% 50ms        | 6/6  | 2929 ms     | 3773 ms  | 120.21 ms  |
| restricted | restricted | 20% 100ms      | 6/6  | 6213 ms     | 10504 ms | 243.19 ms  |
| symmetric  | full       | clean          | 6/6  | 67 ms       | 68 ms    | 0.07 ms    |
| symmetric  | full       | 5% 50ms        | 6/6  | 2079 ms     | 3792 ms  | 120.94 ms  |
| symmetric  | full       | 20% 100ms      | 5/6  | 8662 ms     | 9695 ms  | 242.80 ms  |
| restricted | symmetric  | clean          | 0/6  | -           | -        | -          |
| symmetric  | symmetric  | clean          | 0/6  | -           | -        | -          |

## Browser to node, with signaling

| case                                       | browser  | open | open median | open max | RTT median | pair (browser side -> node) | not open because                      |
| ------------------------------------------ | -------- | ---- | ----------- | -------- | ---------- | --------------------------- | ------------------------------------- |
| none clean                                 | chromium | 6/6  | 43 ms       | 47 ms    | 0.20 ms    | srflx -> host (6)           | -                                     |
| none clean                                 | firefox  | 6/6  | 84 ms       | 169 ms   | 0.00 ms    | srflx -> host (6)           | -                                     |
| none clean                                 | webkit   | 6/6  | 26 ms       | 145 ms   | 0.00 ms    | srflx -> host (6)           | -                                     |
| full clean                                 | chromium | 6/6  | 104 ms      | 110 ms   | 0.20 ms    | srflx -> srflx (6)          | -                                     |
| full clean                                 | firefox  | 6/6  | 112 ms      | 177 ms   | 0.00 ms    | srflx -> srflx (6)          | -                                     |
| full clean                                 | webkit   | 6/6  | 73 ms       | 184 ms   | 0.50 ms    | srflx -> srflx (6)          | -                                     |
| restricted clean                           | chromium | 6/6  | 161 ms      | 164 ms   | 0.20 ms    | srflx -> srflx (6)          | -                                     |
| restricted clean                           | firefox  | 6/6  | 172 ms      | 209 ms   | 0.00 ms    | srflx -> srflx (6)          | -                                     |
| restricted clean                           | webkit   | 6/6  | 130 ms      | 167 ms   | 0.00 ms    | srflx -> srflx (6)          | -                                     |
| symmetric clean                            | chromium | 6/6  | 160 ms      | 167 ms   | 0.20 ms    | srflx -> prflx (6)          | -                                     |
| symmetric clean                            | firefox  | 6/6  | 152 ms      | 257 ms   | 0.00 ms    | srflx -> prflx (6)          | -                                     |
| symmetric clean                            | webkit   | 6/6  | 110 ms      | 232 ms   | 0.00 ms    | srflx -> prflx (6)          | -                                     |
| restricted 5% 50ms                         | chromium | 6/6  | 905 ms      | 2342 ms  | 122.70 ms  | srflx -> srflx (6)          | -                                     |
| restricted 5% 50ms                         | firefox  | 6/6  | 880 ms      | 941 ms   | 120.00 ms  | srflx -> srflx (6)          | -                                     |
| restricted 5% 50ms                         | webkit   | 6/6  | 878 ms      | 1189 ms  | 123.00 ms  | srflx -> srflx (6)          | -                                     |
| restricted 20% 100ms                       | chromium | 6/6  | 3683 ms     | 5894 ms  | 595.95 ms  | srflx -> srflx (1)          | -                                     |
| restricted 20% 100ms                       | firefox  | 6/6  | 3914 ms     | 17868 ms | 260.00 ms  | srflx -> srflx (2)          | -                                     |
| restricted 20% 100ms                       | webkit   | 5/6  | 2753 ms     | 10635 ms | 261.00 ms  | srflx -> srflx (1)          | gave up                               |
| restricted clean, default browser settings | chromium | 6/6  | 108 ms      | 157 ms   | 0.20 ms    | srflx -> srflx (6)          | -                                     |
| restricted clean, default browser settings | firefox  | 6/6  | 93 ms       | 152 ms   | 0.00 ms    | srflx -> srflx (6)          | -                                     |
| restricted clean, default browser settings | webkit   | 6/6  | 75 ms       | 225 ms   | 0.00 ms    | srflx -> srflx (6)          | -                                     |
| relay changes offers                       | chromium | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| relay changes offers                       | firefox  | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| relay changes offers                       | webkit   | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| relay changes answers                      | chromium | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| relay changes answers                      | firefox  | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| relay changes answers                      | webkit   | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| forged answer signature                    | chromium | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| forged answer signature                    | firefox  | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |
| forged answer signature                    | webkit   | 0/6  | -           | -        | -          | -                           | bad signature on the DTLS fingerprint |

## Browser to ICE-lite node, no signaling

| case                     | browser  | open | open median | open max | RTT median | pair (browser side -> node) | not open because  |
| ------------------------ | -------- | ---- | ----------- | -------- | ---------- | --------------------------- | ----------------- |
| direct clean             | chromium | 6/6  | 64 ms       | 65 ms    | 0.20 ms    | prflx -> host (6)           | -                 |
| direct clean             | firefox  | 6/6  | 55 ms       | 76 ms    | 0.00 ms    | prflx -> host (6)           | -                 |
| direct clean             | webkit   | 6/6  | 106 ms      | 271 ms   | 1.00 ms    | prflx -> host (6)           | -                 |
| direct 5% 50ms           | chromium | 6/6  | 303 ms      | 1380 ms  | 52.50 ms   | prflx -> host (6)           | -                 |
| direct 5% 50ms           | firefox  | 6/6  | 356 ms      | 441 ms   | 53.00 ms   | prflx -> host (6)           | -                 |
| direct 5% 50ms           | webkit   | 6/6  | 340 ms      | 3440 ms  | 53.00 ms   | prflx -> host (6)           | -                 |
| direct wrong fingerprint | chromium | 0/6  | -           | -        | -          | -                           | connection failed |
| direct wrong fingerprint | firefox  | 0/6  | -           | -        | -          | -                           | connection failed |
| direct wrong fingerprint | webkit   | 0/6  | -           | -        | -          | -                           | connection failed |
