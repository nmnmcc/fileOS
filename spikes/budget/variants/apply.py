#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Put the fileOS workspace into one of the spike S4 build variants.

    apply.py [--str0m ring|rust-crypto] [--no-libp2p]
    apply.py --reset

--str0m copies the stub fileos-rtc into crates/, so it is a default member
and `budget` builds it, with that crypto back end.
--no-libp2p puts a stub of fileos-net in place, with the same API and no
libp2p, so nothing in the workspace builds libp2p.
--reset puts the files back as git has them.

After a change it updates Cargo.lock (only what the change needs), so that
`budget` (which builds with --locked) works. Run it from the worktree root.
"""

import argparse
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SPIKE = ROOT / "spikes/budget"
RTC = ROOT / "crates/fileos-rtc"
NET = ROOT / "crates/fileos-net"


def reset() -> None:
    subprocess.run(
        ["git", "checkout", "--", "Cargo.toml", "Cargo.lock", "crates/fileos-net"],
        cwd=ROOT,
        check=True,
    )
    shutil.rmtree(RTC, ignore_errors=True)


def add_str0m(backend: str) -> None:
    shutil.copytree(SPIKE / "fileos-rtc", RTC, ignore=shutil.ignore_patterns("target"))
    manifest = RTC / "Cargo.toml"
    text = manifest.read_text()
    text = text.replace("default = []", f'default = ["{backend}"]', 1)
    manifest.write_text(text)


def drop_libp2p() -> None:
    shutil.copy(SPIKE / "variants/fileos-net-stub.rs", NET / "src/lib.rs")
    manifest = NET / "Cargo.toml"
    manifest.write_text(re.sub(r"(?m)^libp2p\.workspace = true\n", "", manifest.read_text()))
    root = ROOT / "Cargo.toml"
    # Take libp2p out of [workspace.dependencies] too, so it leaves Cargo.lock.
    root.write_text(re.sub(r"(?ms)^libp2p = \{.*?^\] \}\n", "", root.read_text(), count=1))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--str0m", choices=["ring", "rust-crypto"])
    parser.add_argument("--no-libp2p", action="store_true")
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()

    reset()
    if args.reset:
        return
    if args.str0m:
        add_str0m(args.str0m)
    if args.no_libp2p:
        drop_libp2p()
    # Any cargo command without --locked updates the lockfile as little as it can.
    subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )


if __name__ == "__main__":
    main()
