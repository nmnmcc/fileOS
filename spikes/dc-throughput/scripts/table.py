# SPDX-License-Identifier: AGPL-3.0-only
"""Make Markdown tables from the BENCH lines in results/*.jsonl.

Runs with the same settings are put together. MB/s is given as the median
and the best run (the machine had other work on it). CPU is CPU seconds per
GB moved, for each side, as a median. Both change with load: on a busy
machine CPU s/GB is too high too (see RESULTS.md, "Machines").
"""

import json
import statistics
import sys
from collections import OrderedDict


def key(p):
    rtt = float(p.get("delay-ms", 0)) * 2
    via = "netem" if p.get("label") == "netem" else ("relay" if p.get("relay") else "direct")
    cfg = p.get("kind")
    if cfg == "dc":
        cfg = "dc buf {} rwnd {}".format(p.get("buf", "128KiB"), rwnd(p.get("max-msg")))
        if p.get("channels", "1") != "1":
            cfg += " x{} ch".format(p["channels"])
    else:
        cfg = "rustls TCP"
        if p.get("mss"):
            cfg += " mss {}".format(p["mss"])
    return (via, "{:g}".format(rtt), p.get("loss", "0"), cfg)


def rwnd(m):
    if m is None:
        return "1MiB"
    n = {"KiB": 1, "MiB": 1024}
    for k, v in n.items():
        if m.endswith(k):
            kib = int(m[: -len(k)]) * v
            return m if kib >= 1024 else "1MiB"
    return m


def main():
    groups = OrderedDict()
    for path in sys.argv[1:]:
        for line in open(path):
            line = line.strip()
            if not line:
                continue
            b = json.loads(line)
            groups.setdefault(key(b["params"]), []).append(b)
    print(
        "| path | RTT ms | loss % | setup | runs | MB/s median | MB/s best | recv CPU s/GB | send CPU s/GB | load |"
    )
    print("|---|---|---|---|---|---|---|---|---|---|")
    for k, runs in groups.items():
        mbs = [r["recv"]["mb_s"] for r in runs]
        gb = [r["recv"]["bytes"] / 1e9 for r in runs]
        rc = [r["recv"]["cpu_s"] / g for r, g in zip(runs, gb) if g > 0]
        sc = [r["send"]["cpu_s"] / g for r, g in zip(runs, gb) if g > 0]
        load = statistics.median(r["params"].get("load1", 0) for r in runs)
        bad = sum(1 for r in runs if r["recv"].get("seq_errors", 0))
        note = " (order errors!)" if bad else ""
        print(
            "| {} | {} | {} | {}{} | {} | {:.1f} | {:.1f} | {:.2f} | {:.2f} | {:.0f} |".format(
                *k,
                note,
                len(runs),
                statistics.median(mbs),
                max(mbs),
                statistics.median(rc) if rc else 0,
                statistics.median(sc) if sc else 0,
                load,
            )
        )


main()
