# SPDX-License-Identifier: AGPL-3.0-only
"""Markdown table of results/macos-hol.jsonl: bulk MB/s and how long the small messages waited."""

import json
import sys

print("| loss % | bottleneck | buf | bulk MB/s | ping p50 ms | ping p99 ms | ping max ms | pings |")
print("|---|---|---|---|---|---|---|---|")
for line in open(sys.argv[1] if len(sys.argv) > 1 else "results/macos-hol.jsonl"):
    b = json.loads(line)
    p, r = b["params"], b["recv"]
    pm = r.get("ping_ms") or {}
    print(
        "| {} | {} | {} | {:.1f} | {:.0f} | {:.0f} | {:.0f} | {} |".format(
            p.get("loss"),
            (p["rate-mbit"] + " Mbit/s") if p.get("rate-mbit") else "none",
            "no bulk" if p.get("no-bulk") else p.get("buf"),
            r["mb_s"],
            pm.get("p50", 0),
            pm.get("p99", 0),
            pm.get("max", 0),
            pm.get("n", 0),
        )
    )
