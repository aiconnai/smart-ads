#!/usr/bin/env python3
"""Emit hash-pinned Linux dev requirements from pyproject.toml and uv.lock (stdlib only)."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib
from typing import Any, Sequence

WINDOWS_ONLY_MARKERS = frozenset({"os_name == 'nt'", "sys_platform == 'win32'"})
EDITABLE_ROOT = {"editable": "."}
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


class LockError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise LockError(message)


def build_requirements(pyproject: dict[str, Any], lock: dict[str, Any]) -> list[str]:
    _require(pyproject["project"]["dependencies"] == [], "runtime dependencies must remain empty")
    build_requires = set(pyproject["build-system"]["requires"])
    dev_group = set(pyproject["dependency-groups"]["dev"])
    _require(bool(build_requires) and build_requires <= dev_group,
             "build-system.requires must be pinned inside dependency-groups.dev")

    packages = {pkg["name"]: pkg for pkg in lock["package"]}
    _require(len(packages) == len(lock["package"]), "duplicate package in uv.lock")
    root = packages["smart-ads"]
    _require(root.get("source") == EDITABLE_ROOT, "smart-ads must be the editable root")
    locked_dev = {f"{d['name']}{d['specifier']}" for d in root["metadata"]["requires-dev"]["dev"]}
    _require(dev_group == locked_dev, "pyproject dev group and uv.lock disagree")

    for name, pkg in packages.items():
        if pkg.get("source") == EDITABLE_ROOT:
            continue
        wheels = pkg.get("wheels", [])
        _require(bool(wheels), f"missing wheels for {name}")
        for wheel in wheels:
            _require(bool(SHA256.fullmatch(wheel.get("hash", ""))), f"invalid wheel hash for {name}")

    queue = [d["name"] for d in root["dev-dependencies"]["dev"]
             if d.get("marker") not in WINDOWS_ONLY_MARKERS]
    selected: set[str] = set()
    while queue:
        current = queue.pop()
        if current in selected:
            continue
        pkg = packages[current]
        if pkg.get("source") == EDITABLE_ROOT:
            continue
        selected.add(current)
        queue.extend(dep["name"] for dep in pkg.get("dependencies", [])
                     if dep.get("marker") not in WINDOWS_ONLY_MARKERS)

    lines = []
    for name in sorted(selected):
        pkg = packages[name]
        hashes = sorted({w["hash"] for w in pkg["wheels"]})
        lines.append(f"{name}=={pkg['version']} " + " ".join(f"--hash={h}" for h in hashes))
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pyproject", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    ns = parser.parse_args(argv)
    try:
        lines = build_requirements(
            tomllib.loads(ns.pyproject.read_text(encoding="utf-8")),
            tomllib.loads(ns.lock.read_text(encoding="utf-8")),
        )
        ns.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except (LockError, KeyError, TypeError, tomllib.TOMLDecodeError, OSError) as error:
        print(f"lock_requirements: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
