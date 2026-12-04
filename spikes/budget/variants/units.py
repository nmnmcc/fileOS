#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the build units of two cargo timing pages.

    units.py BASE.html OTHER.html

Prints the units (crate, version, kind) that are only in OTHER, and those
only in BASE, with the seconds each took, and the sums. The sum of unit
times is close to CPU seconds: each unit is mostly one rustc on one core.
"""

import json
import re
import sys
from pathlib import Path


def unit_data(path: str) -> list[dict]:
    """The UNIT_DATA list of a cargo timing page."""
    found = re.search(r"const UNIT_DATA = (\[.*?\]);\n", Path(path).read_text(), re.DOTALL)
    if found is None:
        raise SystemExit(f"{path}: no UNIT_DATA (not a cargo timing page?)")
    return json.loads(found.group(1))


def units(path: str) -> dict[tuple[str, str, str], float]:
    out: dict[tuple[str, str, str], float] = {}
    for u in unit_data(path):
        key = (u["name"], u["version"], u["target"].strip() or "lib")
        out[key] = out.get(key, 0.0) + u["duration"]
    return out


def show(title: str, only: dict[tuple[str, str, str], float]) -> None:
    print(f"{title}: {len(only)} units, {sum(only.values()):.1f} s")
    for (name, version, target), secs in sorted(only.items(), key=lambda kv: -kv[1]):
        print(f"  {secs:6.2f}  {name} {version} {target}")


def main() -> None:
    base, other = units(sys.argv[1]), units(sys.argv[2])
    print(f"all units: base {sum(base.values()):.1f} s, other {sum(other.values()):.1f} s")
    show("only in other", {k: v for k, v in other.items() if k not in base})
    show("only in base", {k: v for k, v in base.items() if k not in other})


if __name__ == "__main__":
    main()
