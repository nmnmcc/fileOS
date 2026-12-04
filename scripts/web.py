#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build fileos.app into target/web/.

Builds the crate fileos-web for wasm32-unknown-unknown with the `web` profile,
then bundles the TypeScript in web/src with esbuild, and prints the sha256 of
every file it made. Paths are taken out of the build (--remap-path-prefix), so
a build gives the same bytes in any folder and on any machine with the same
toolchain and lock files.

With --twice, it also builds two more times, each in a new, empty target
folder, and fails if any hash is not the same (two_builds_give_the_same_hash).
"""

import gzip
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
TARGET = "wasm32-unknown-unknown"
WASM = "fileos_web.wasm"
# The files of web/src that are pages or modules of their own. Other files
# are bundled into them.
ENTRIES = ["src/wire.ts", "src/wasm.ts"]

console = Console()


def run(command: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(command, check=False, cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        console.print(f"[red]failed:[/red] {' '.join(command)}", highlight=False)
        console.print(result.stdout + result.stderr, markup=False, highlight=False)
        raise typer.Exit(1)
    return result.stdout


def target_dir() -> Path:
    """The target folder of cargo: CARGO_TARGET_DIR, or target/."""
    return (ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target")).resolve()


def rustflags(target: Path) -> list[str]:
    """Flags that take the paths of this machine out of the module."""
    sysroot = Path(run(["rustc", "--print", "sysroot"]).strip()).resolve()
    commit = next(
        line.split(": ", 1)[1]
        for line in run(["rustc", "-vV"]).splitlines()
        if line.startswith("commit-hash: ")
    )
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").resolve()
    # When more than one matches, rustc takes the last one, so the folders
    # inside ROOT (the target folder) come after it.
    remaps = [
        (cargo_home, "/cargo"),
        (sysroot / "lib" / "rustlib" / "src" / "rust", f"/rustc/{commit}"),
        (ROOT, "/fileos"),
        (target, "/target"),
    ]
    return [f"--remap-path-prefix={path}={to}" for path, to in remaps]


def npm_ci() -> None:
    """Gets the npm packages of web/ from package-lock.json, if they are not there."""
    if not (WEB / "node_modules" / ".bin" / "esbuild").exists():
        run(["npm", "ci", "--no-audit", "--no-fund"], cwd=WEB)


def build(target: Path, out: Path) -> dict[str, bytes]:
    """Builds into `out`, with cargo's target folder `target`. Gives every file made."""
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "RUSTDOCFLAGS")}
    env["CARGO_TARGET_DIR"] = str(target)
    # Everything of this build is in `target`, also what a `build-dir` in the
    # cargo config would put somewhere else, so a new target folder is a
    # clean build, and the paths in it are taken out.
    env["CARGO_BUILD_BUILD_DIR"] = str(target)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags(target))
    run(
        [
            "cargo",
            "build",
            "--locked",
            "--package",
            "fileos-web",
            "--profile",
            "web",
            "--target",
            TARGET,
        ],
        env=env,
    )
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copyfile(target / TARGET / "web" / WASM, out / WASM)
    run(
        [
            str(WEB / "node_modules" / ".bin" / "esbuild"),
            *ENTRIES,
            "--bundle",
            "--format=esm",
            "--platform=browser",
            "--target=es2022",
            "--minify",
            "--legal-comments=none",
            "--charset=utf8",
            f"--outdir={out}",
        ],
        cwd=WEB,
    )
    return {path.name: path.read_bytes() for path in sorted(out.iterdir())}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def two_builds_give_the_same_hash(first: dict[str, bytes]) -> None:
    """Builds two more times in new, empty folders; every file must be the same."""
    builds = {"target": first}
    for name in ("a", "bb"):
        with tempfile.TemporaryDirectory(prefix=f"fileos-web-{name}-") as folder:
            path = Path(folder).resolve()
            with console.status(f"Clean build in {path}..."):
                builds[str(path)] = build(path / "target", path / "web")
    same = True
    for file, data in first.items():
        for where, files in builds.items():
            if file not in files or sha256(files[file]) != sha256(data):
                console.print(f"[red]{file} is not the same in {where}[/red]", highlight=False)
                same = False
    if not same or any(files.keys() != first.keys() for files in builds.values()):
        console.print("[red]two builds did not give the same files[/red]")
        raise typer.Exit(1)
    console.print("[green]Two clean builds gave the same hashes.[/green]")


def main(
    twice: Annotated[
        bool, typer.Option(help="Also build two times in new folders and compare the hashes.")
    ] = False,
) -> None:
    """Build fileos.app into target/web/ and print the sha256 of every file."""
    npm_ci()
    out = target_dir() / "web"
    with console.status("Building fileos.app..."):
        files = build(target_dir(), out)
    console.print(f"fileos.app in {out}:", highlight=False)
    for name, data in files.items():
        packed = len(gzip.compress(data, compresslevel=9, mtime=0))
        print(f"{sha256(data)}  {name}  ({len(data)} bytes, {packed} with gzip)")
    if twice:
        two_builds_give_the_same_hash(files)


if __name__ == "__main__":
    typer.run(main)
