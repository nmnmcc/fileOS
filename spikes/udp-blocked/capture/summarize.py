# SPDX-License-Identifier: AGPL-3.0-only
"""Prints, for each captured file, the order of TURN messages and the
attributes in each kind of message (as a Markdown table).

  python3 -I capture/summarize.py vectors/turn-*.jsonl
"""

import json
import sys


def main():
    print("| capture | message | attributes, in order |")
    print("| --- | --- | --- |")
    for path in sys.argv[1:]:
        name = path.rsplit("/", 1)[-1].removeprefix("turn-").removesuffix(".jsonl")
        seen = {}
        order = []
        counts = {}
        for line in open(path):
            r = json.loads(line)
            if r["kind"] == "stun":
                key = f"{r['dir']} {r['method']} {r['class']}"
                attrs = " ".join(a["name"] for a in r["attributes"])
                if r["method"] == "Allocate" and r["class"] == "error":
                    code = next(
                        (a["value"] for a in r["attributes"] if a["name"] == "ERROR-CODE"), ""
                    )
                    key += f" {code.strip()}"
                k2 = (key, attrs)
                if k2 not in seen:
                    seen[k2] = True
                    order.append(k2)
            elif r["kind"] == "channel-data":
                key = f"{r['dir']} ChannelData"
            else:
                key = r["kind"]
            counts[key] = counts.get(key, 0) + 1
        for key, attrs in order:
            if " Send " in key or " Data " in key:
                continue
            print(f"| {name} | {key} | {attrs} |")
        extra = ", ".join(f"{k}: {v}" for k, v in counts.items() if "Send" in k or "Data" in k)
        if extra:
            print(f"| {name} | (data, kept first 4 of each) | {extra} |")


if __name__ == "__main__":
    main()
