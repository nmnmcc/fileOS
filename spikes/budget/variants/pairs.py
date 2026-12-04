#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the RustCrypto and the ring build of one run, from their timing pages.

    pairs.py LABEL RC.html RING.html [LABEL RC.html RING.html ...]

For each pair it prints: when dimpl and str0m start (seconds from the start
of the build), when the build ends, and the units that only one of the two
builds has, with their summed time. Those units are the ones the back end
brings; the rest of the build is the same work in both, so its time only
shows how busy the machine was.
"""

import sys

from units import unit_data, units


def starts(path: str) -> dict[str, float]:
    data = unit_data(path)
    out = {"end": max(u["start"] + u["duration"] for u in data)}
    for u in data:
        if u["name"] in ("dimpl", "str0m") and u["target"].strip() in ("", "lib"):
            out[u["name"]] = u["start"]
    return out


def main() -> None:
    args = sys.argv[1:]
    if not args or len(args) % 3:
        raise SystemExit(__doc__)
    print("In (): RustCrypto minus ring, in seconds.")
    print(
        "pair | dimpl starts rc/ring | str0m starts rc/ring | build ends rc/ring | rc-only units | ring-only units"
    )
    for i in range(0, len(args), 3):
        label, rc, ring = args[i : i + 3]
        a, b = units(rc), units(ring)
        sa, sb = starts(rc), starts(ring)
        rc_only = {k: v for k, v in a.items() if k not in b}
        ring_only = {k: v for k, v in b.items() if k not in a}
        print(
            f"{label} | {sa['dimpl']:.1f}/{sb['dimpl']:.1f} ({sa['dimpl'] - sb['dimpl']:+.1f})"
            f" | {sa['str0m']:.1f}/{sb['str0m']:.1f} ({sa['str0m'] - sb['str0m']:+.1f})"
            f" | {sa['end']:.1f}/{sb['end']:.1f} ({sa['end'] - sb['end']:+.1f})"
            f" | {len(rc_only)} units, {sum(rc_only.values()):.1f} s"
            f" | {len(ring_only)} units, {sum(ring_only.values()):.1f} s"
        )


if __name__ == "__main__":
    main()
