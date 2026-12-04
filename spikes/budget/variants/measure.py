#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Measure the build of each spike S4 variant, as `budget` does, plus CPU time.

For each variant: apply.py puts the workspace in that state; then the same
three builds as scripts/budget.py (clean with --timings, after touching the
leaf crate, after touching fileos-core), each with its wall time and the CPU
time (user + system) of cargo and rustc. CPU time changes less than wall time
when other programs use the machine, so both are written down, with the load
average before each build.

    measure.py OUT_DIR [--jobs N] [--wait-load L] VARIANT...

A VARIANT is "today", "rc", "ring", "nolibp2p", "nolibp2p-rc" or
"nolibp2p-ring". Results go to OUT_DIR/results.jsonl, and the timing page of
each clean build to OUT_DIR/<variant>-j<N>.html. The workspace is reset at the
end.
"""

import argparse
import json
import os
import resource
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
APPLY = Path(__file__).resolve().parent / "apply.py"
LEAF = ROOT / "crates/fileos/src/main.rs"
CORE = ROOT / "crates/fileos-core/src/lib.rs"

VARIANTS = {
    "today": [],
    "rc": ["--str0m", "rust-crypto"],
    "ring": ["--str0m", "ring"],
    "nolibp2p": ["--no-libp2p"],
    "nolibp2p-rc": ["--no-libp2p", "--str0m", "rust-crypto"],
    "nolibp2p-ring": ["--no-libp2p", "--str0m", "ring"],
}


def cpu() -> float:
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def wait_for_quiet(limit: float, max_wait: float) -> float:
    start = time.time()
    while os.getloadavg()[0] > limit and time.time() - start < max_wait:
        time.sleep(15)
    return time.time() - start


def build(jobs: int | None, *extra: str) -> tuple[float, float]:
    cmd = ["cargo", "build", "--locked", *extra]
    if jobs:
        cmd += ["--jobs", str(jobs)]
    c0, t0 = cpu(), time.perf_counter()
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    t1, c1 = time.perf_counter(), cpu()
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit(f"build failed: {cmd}")
    return t1 - t0, c1 - c0


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("out", type=Path)
    p.add_argument("variants", nargs="+", choices=list(VARIANTS))
    p.add_argument("--jobs", type=int)
    p.add_argument("--wait-load", type=float, default=0.0)
    p.add_argument("--max-wait", type=float, default=1200.0)
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    try:
        for v in a.variants:
            subprocess.run([sys.executable, str(APPLY), *VARIANTS[v]], cwd=ROOT, check=True)
            subprocess.run(["cargo", "clean", "--quiet"], cwd=ROOT, check=True)
            row = {"variant": v, "jobs": a.jobs or os.cpu_count(), "builds": []}
            for label, touch, extra in [
                ("clean", None, ("--timings",)),
                ("leaf", LEAF, ()),
                ("core", CORE, ()),
            ]:
                waited = wait_for_quiet(a.wait_load, a.max_wait) if a.wait_load else 0.0
                load = os.getloadavg()[0]
                if touch:
                    touch.touch()
                wall, cpu_s = build(a.jobs, *extra)
                row["builds"].append(
                    {
                        "build": label,
                        "wall": round(wall, 2),
                        "cpu": round(cpu_s, 1),
                        "load_before": round(load, 1),
                        "waited": round(waited),
                    }
                )
                print(v, label, f"wall={wall:.1f}s cpu={cpu_s:.0f}s load={load:.1f}", flush=True)
            timing = (
                ROOT
                / os.environ.get("CARGO_TARGET_DIR", "target")
                / "cargo-timings/cargo-timing.html"
            )
            if timing.exists():
                shutil.copy(timing, a.out / f"{v}-j{row['jobs']}.html")
            with (a.out / "results.jsonl").open("a") as f:
                f.write(json.dumps(row) + "\n")
    finally:
        subprocess.run([sys.executable, str(APPLY), "--reset"], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
