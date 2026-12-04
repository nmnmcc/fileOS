| A          | B          | loss each way | delay each way   | open (of 30) | ICE+DTLS median | open median | open p90 | open max |
| ---------- | ---------- | ------------- | ---------------- | ------------ | --------------- | ----------- | -------- | -------- |
| none       | none       | 0 %           | 20 ms + 0-0 ms   | 30           | 120 ms          | 240 ms      | 240 ms   | 240 ms   |
| none       | none       | 5 %           | 50 ms + 0-10 ms  | 30           | 333 ms          | 672 ms      | 3658 ms  | 6328 ms  |
| none       | none       | 20 %          | 100 ms + 0-30 ms | 26           | 1515 ms         | 5209 ms     | 18819 ms | 24876 ms |
| none       | none       | 40 %          | 100 ms + 0-30 ms | 21           | 5476 ms         | 20165 ms    | 27667 ms | 29312 ms |
| none       | full       | 0 %           | 20 ms + 0-0 ms   | 30           | 140 ms          | 260 ms      | 260 ms   | 260 ms   |
| none       | full       | 5 %           | 50 ms + 0-10 ms  | 29           | 382 ms          | 719 ms      | 6332 ms  | 12973 ms |
| none       | full       | 20 %          | 100 ms + 0-30 ms | 29           | 2216 ms         | 7468 ms     | 21692 ms | 26681 ms |
| none       | full       | 40 %          | 100 ms + 0-30 ms | 18           | 4577 ms         | 12731 ms    | 28174 ms | 28877 ms |
| none       | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 140 ms          | 260 ms      | 260 ms   | 260 ms   |
| none       | restricted | 5 %           | 50 ms + 0-10 ms  | 29           | 382 ms          | 719 ms      | 6332 ms  | 12973 ms |
| none       | restricted | 20 %          | 100 ms + 0-30 ms | 29           | 2216 ms         | 7468 ms     | 21692 ms | 26681 ms |
| none       | restricted | 40 %          | 100 ms + 0-30 ms | 18           | 4577 ms         | 12731 ms    | 28174 ms | 28877 ms |
| none       | symmetric  | 0 %           | 20 ms + 0-0 ms   | 30           | 190 ms          | 310 ms      | 310 ms   | 310 ms   |
| none       | symmetric  | 5 %           | 50 ms + 0-10 ms  | 30           | 384 ms          | 721 ms      | 4509 ms  | 12705 ms |
| none       | symmetric  | 20 %          | 100 ms + 0-30 ms | 29           | 1721 ms         | 5604 ms     | 12678 ms | 18698 ms |
| none       | symmetric  | 40 %          | 100 ms + 0-30 ms | 12           | 9113 ms         | 12251 ms    | 19829 ms | 24675 ms |
| full       | full       | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| full       | full       | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| full       | full       | 20 %          | 100 ms + 0-30 ms | 27           | 2098 ms         | 6721 ms     | 13427 ms | 18681 ms |
| full       | full       | 40 %          | 100 ms + 0-30 ms | 11           | 5431 ms         | 12372 ms    | 18437 ms | 18749 ms |
| full       | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| full       | restricted | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| full       | restricted | 20 %          | 100 ms + 0-30 ms | 27           | 2098 ms         | 6721 ms     | 13427 ms | 18681 ms |
| full       | restricted | 40 %          | 100 ms + 0-30 ms | 11           | 5431 ms         | 12372 ms    | 18437 ms | 18749 ms |
| full       | symmetric  | 0 %           | 20 ms + 0-0 ms   | 30           | 190 ms          | 310 ms      | 310 ms   | 310 ms   |
| full       | symmetric  | 5 %           | 50 ms + 0-10 ms  | 30           | 440 ms          | 782 ms      | 6768 ms  | 24767 ms |
| full       | symmetric  | 20 %          | 100 ms + 0-30 ms | 30           | 1961 ms         | 5745 ms     | 21666 ms | 24710 ms |
| full       | symmetric  | 40 %          | 100 ms + 0-30 ms | 14           | 5900 ms         | 12592 ms    | 26502 ms | 27990 ms |
| restricted | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| restricted | restricted | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| restricted | restricted | 20 %          | 100 ms + 0-30 ms | 27           | 2098 ms         | 6721 ms     | 13427 ms | 18681 ms |
| restricted | restricted | 40 %          | 100 ms + 0-30 ms | 11           | 5431 ms         | 12372 ms    | 18437 ms | 18749 ms |
| restricted | symmetric  | 0 %           | 20 ms + 0-0 ms   | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 5 %           | 50 ms + 0-10 ms  | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 20 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 40 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 0 %           | 20 ms + 0-0 ms   | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 5 %           | 50 ms + 0-10 ms  | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 20 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 40 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
