# SPDX-License-Identifier: AGPL-3.0-only
"""Markdown tables of results/sim.jsonl: MB/s per buffer size, one table per bottleneck rate."""

import json
import sys

rows = [
    json.loads(line) for line in open(sys.argv[1] if len(sys.argv) > 1 else "results/sim.jsonl")
]
bufs = ["128KiB", "1MiB", "4MiB", "16MiB"]
for rate in sorted({r["rate_mbit"] for r in rows}):
    name = "no bottleneck" if rate == 0 else "bottleneck {} Mbit/s, 50 ms queue".format(rate)
    print("\n" + name + "\n")
    print("| RTT ms | loss % | " + " | ".join("buf " + b for b in bufs) + " |")
    print("|---|---|" + "---|" * len(bufs))
    for rtt in sorted({r["rtt"] for r in rows}):
        for loss in (0, 1):
            cells = []
            for b in bufs:
                m = [
                    r
                    for r in rows
                    if r["rate_mbit"] == rate
                    and r["rtt"] == rtt
                    and r["loss"] == loss
                    and r["buf"] == b
                ]
                if not m:
                    cells.append("")
                elif m[0]["out"] == "SIM_ERROR":
                    cells.append("dies at {:.1f} s".format(m[0]["r"]["at_s"]))
                else:
                    cells.append("{:.1f}".format(m[0]["r"]["mb_s"]))
            print("| {} | {} | {} |".format(rtt, loss, " | ".join(cells)))
