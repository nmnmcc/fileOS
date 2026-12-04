#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the checks CI runs.

Formatting (treefmt), the WebAssembly apps, lints, tests, the browser build of
portable crates, fileos.app (its build, two times to compare the hashes, and its
TypeScript types and tests), dependency policy and Python type safety
(basedpyright, "standard" mode). Stops at the first check that fails.
"""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

ROOT = Path(__file__).resolve().parent.parent

WASM_TARGET = "wasm32-unknown-unknown"
# Apps use the standard library on WASI 0.2 (see scripts/apps.py).
APPS_TARGET = "wasm32-wasip2"
APPS = ["--package", "fileos-app", "--package", "chat", "--package", "photos"]
# fileos.app: the TypeScript in web/, with the tools from web/package-lock.json.
WEB = ROOT / "web"
WEB_BIN = WEB / "node_modules" / ".bin"


def portable_check() -> list[str]:
    """`cargo check` for the browser, for every crate with `portable = true`.

    The list comes from `[package.metadata.fileos]` in each Cargo.toml, so it is
    never written down twice.
    """
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    packages: list[dict[str, object]] = json.loads(out)["packages"]
    command = ["cargo", "check", "--locked", "--target", WASM_TARGET]
    for package in packages:
        metadata = package.get("metadata")
        fileos = metadata.get("fileos") if isinstance(metadata, dict) else None
        if isinstance(fileos, dict) and fileos.get("portable") is True:
            command += ["--package", str(package["name"])]
    return command


# A check is a command, or a function that builds one when it runs.
CHECKS: list[list[str] | Callable[[], list[str]]] = [
    ["treefmt", "--ci"],
    # The apps in target/apps/, which the tests of the node use.
    [sys.executable, str(ROOT / "scripts" / "apps.py")],
    ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
    [
        "cargo",
        "clippy",
        *APPS,
        "--target",
        APPS_TARGET,
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ],
    ["cargo", "test", "--workspace", "--locked"],
    [
        "cargo",
        "check",
        "--package",
        "fileos-sim",
        "--features",
        "test-util",
        "--all-targets",
        "--locked",
    ],
    ["cargo", "doc", "--workspace", "--no-deps", "--locked"],
    portable_check,  # shared with apps, phone shells and the web app
    # The extern "C" interface of fileos-web is built only for WebAssembly.
    [
        "cargo",
        "clippy",
        "--package",
        "fileos-web",
        "--target",
        WASM_TARGET,
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ],
    ["npm", "ci", "--prefix", str(WEB), "--no-audit", "--no-fund"],
    # Builds target/web/, then builds two more times in new folders and fails
    # if a hash is not the same: two_builds_give_the_same_hash.
    [sys.executable, str(ROOT / "scripts" / "web.py"), "--twice"],
    [str(WEB_BIN / "tsc"), "--noEmit", "--project", str(WEB)],
    [str(WEB_BIN / "vitest"), "run", "--root", str(WEB)],
    ["cargo", "deny", "check"],
    ["cargo", "machete"],
    ["uv", "run", "--locked", "basedpyright"],
]


console = Console()


class Group(StrEnum):
    ALL = "all"
    STANDARD = "standard"
    MSRV = "msrv"


def main(group: Group = Group.ALL) -> None:
    """Run the checks CI runs. Stops at the first check that fails."""
    checks = [] if group is Group.MSRV else [*CHECKS]
    msrv_cargo = os.environ.get("HS_MSRV_CARGO")
    if group is Group.MSRV and not msrv_cargo:
        console.print("[red]Set HS_MSRV_CARGO to the Cargo path for the oldest Rust version.[/red]")
        raise typer.Exit(1)
    if group is not Group.STANDARD and msrv_cargo:
        checks.append([msrv_cargo, "check", "--workspace", "--all-targets", "--locked"])
    for check in checks:
        command = check() if callable(check) else check
        line = " ".join(command)
        console.print(f"[bold]$ {line}[/bold]", markup=True, highlight=False)
        env = os.environ.copy()
        if command[:2] == ["cargo", "doc"]:
            env["RUSTDOCFLAGS"] = f"{env.get('RUSTDOCFLAGS', '')} -D warnings".strip()
        if msrv_cargo and command[0] == msrv_cargo:
            env["RUSTC"] = str(Path(msrv_cargo).with_name("rustc"))
            target = Path(env.get("CARGO_TARGET_DIR") or ROOT / "target")
            env["CARGO_TARGET_DIR"] = str(target / "msrv")
            subprocess.run([env["RUSTC"], "--version"], cwd=ROOT, env=env, check=True)
        if subprocess.run(command, check=False, cwd=ROOT, env=env).returncode != 0:
            console.print(f"\n[red]failed:[/red] {line}", highlight=False)
            raise typer.Exit(1)
    console.print("\n[green]All checks passed.[/green]")


if __name__ == "__main__":
    typer.run(main)
