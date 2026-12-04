# SPDX-License-Identifier: AGPL-3.0-only
"""Markdown table of results/macos-browser.jsonl (browser downloads 256 MiB from a node)."""

import json
import sys

print(
    "| browser | channels | node buf | RTT ms | loss % | MB/s | done | browser CPU s | node CPU s | load |"
)
print("|---|---|---|---|---|---|---|---|---|---|")
for line in open(sys.argv[1] if len(sys.argv) > 1 else "results/macos-browser.jsonl"):
    b = json.loads(line)
    p, n = b.get("page") or {}, b.get("node") or {}
    print(
        "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.0f} |".format(
            b["browser"],
            b["channels"],
            b["buf"],
            b["rtt"],
            b["loss"],
            "{:.1f}".format(p["mb_s"]) if p else "failed",
            "yes" if p.get("complete") else "no (30 s)" if p else "-",
            b["browser_cpu_s"],
            "{:.2f}".format(n["cpu_s"]) if n else "-",
            b["load1"],
        )
    )
