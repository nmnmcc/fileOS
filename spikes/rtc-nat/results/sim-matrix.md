| A          | B          | loss each way | delay each way   | open (of 30) | ICE+DTLS median | open median | open p90 | open max |
| ---------- | ---------- | ------------- | ---------------- | ------------ | --------------- | ----------- | -------- | -------- |
| none       | none       | 0 %           | 20 ms + 0-0 ms   | 30           | 120 ms          | 240 ms      | 240 ms   | 240 ms   |
| none       | none       | 5 %           | 50 ms + 0-10 ms  | 30           | 333 ms          | 672 ms      | 3658 ms  | 6328 ms  |
| none       | none       | 20 %          | 100 ms + 0-30 ms | 28           | 1583 ms         | 6650 ms     | 21654 ms | 28529 ms |
| none       | none       | 40 %          | 100 ms + 0-30 ms | 17           | 5435 ms         | 13339 ms    | 24714 ms | 27122 ms |
| none       | full       | 0 %           | 20 ms + 0-0 ms   | 30           | 140 ms          | 260 ms      | 260 ms   | 260 ms   |
| none       | full       | 5 %           | 50 ms + 0-10 ms  | 29           | 382 ms          | 719 ms      | 6332 ms  | 12973 ms |
| none       | full       | 20 %          | 100 ms + 0-30 ms | 27           | 1972 ms         | 6691 ms     | 24722 ms | 26681 ms |
| none       | full       | 40 %          | 100 ms + 0-30 ms | 13           | 5987 ms         | 12710 ms    | 25551 ms | 27692 ms |
| none       | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 140 ms          | 260 ms      | 260 ms   | 260 ms   |
| none       | restricted | 5 %           | 50 ms + 0-10 ms  | 29           | 382 ms          | 719 ms      | 6332 ms  | 12973 ms |
| none       | restricted | 20 %          | 100 ms + 0-30 ms | 27           | 1985 ms         | 6701 ms     | 20675 ms | 26681 ms |
| none       | restricted | 40 %          | 100 ms + 0-30 ms | 16           | 4986 ms         | 15705 ms    | 27692 ms | 28174 ms |
| none       | symmetric  | 0 %           | 20 ms + 0-0 ms   | 30           | 190 ms          | 310 ms      | 310 ms   | 310 ms   |
| none       | symmetric  | 5 %           | 50 ms + 0-10 ms  | 30           | 384 ms          | 721 ms      | 4732 ms  | 12705 ms |
| none       | symmetric  | 20 %          | 100 ms + 0-30 ms | 29           | 1758 ms         | 6425 ms     | 15685 ms | 24653 ms |
| none       | symmetric  | 40 %          | 100 ms + 0-30 ms | 13           | 8377 ms         | 12921 ms    | 23422 ms | 24675 ms |
| full       | full       | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| full       | full       | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| full       | full       | 20 %          | 100 ms + 0-30 ms | 26           | 2121 ms         | 5449 ms     | 12528 ms | 18673 ms |
| full       | full       | 40 %          | 100 ms + 0-30 ms | 11           | 5149 ms         | 12681 ms    | 18134 ms | 26655 ms |
| full       | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| full       | restricted | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| full       | restricted | 20 %          | 100 ms + 0-30 ms | 28           | 1952 ms         | 5995 ms     | 15627 ms | 21632 ms |
| full       | restricted | 40 %          | 100 ms + 0-30 ms | 13           | 5298 ms         | 12681 ms    | 23613 ms | 24810 ms |
| full       | symmetric  | 0 %           | 20 ms + 0-0 ms   | 30           | 190 ms          | 310 ms      | 310 ms   | 310 ms   |
| full       | symmetric  | 5 %           | 50 ms + 0-10 ms  | 30           | 440 ms          | 782 ms      | 6768 ms  | 24767 ms |
| full       | symmetric  | 20 %          | 100 ms + 0-30 ms | 29           | 1888 ms         | 5828 ms     | 18686 ms | 24710 ms |
| full       | symmetric  | 40 %          | 100 ms + 0-30 ms | 11           | 6510 ms         | 9734 ms     | 23530 ms | 29323 ms |
| restricted | restricted | 0 %           | 20 ms + 0-0 ms   | 30           | 170 ms          | 290 ms      | 290 ms   | 290 ms   |
| restricted | restricted | 5 %           | 50 ms + 0-10 ms  | 30           | 382 ms          | 726 ms      | 6328 ms  | 6721 ms  |
| restricted | restricted | 20 %          | 100 ms + 0-30 ms | 26           | 1952 ms         | 5596 ms     | 12692 ms | 24673 ms |
| restricted | restricted | 40 %          | 100 ms + 0-30 ms | 12           | 5098 ms         | 12681 ms    | 22030 ms | 24663 ms |
| restricted | symmetric  | 0 %           | 20 ms + 0-0 ms   | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 5 %           | 50 ms + 0-10 ms  | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 20 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| restricted | symmetric  | 40 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 0 %           | 20 ms + 0-0 ms   | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 5 %           | 50 ms + 0-10 ms  | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 20 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
| symmetric  | symmetric  | 40 %          | 100 ms + 0-30 ms | 0            | -               | -           | -        | -        |
