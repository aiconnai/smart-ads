"""Test-only discovery of a real DuckDB CLI, shared by unit and governance suites."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest

REQUIRE_ENV = "SMART_ADS_REQUIRE_DUCKDB"
_VERSION_RE = re.compile(r"\Av([0-9]+\.[0-9]+\.[0-9]+)(?:\s|\Z)")
_BREW = Path("/opt/homebrew/bin/duckdb")


@dataclass(frozen=True)
class DuckDbCli:
    path: Path
    version: str

    def read_bytes(self) -> bytes:
        return self.path.read_bytes()


def find_duckdb_cli() -> tuple[DuckDbCli | None, str]:
    """Return (cli, "") or (None, human-readable reason). Never raises."""
    found = shutil.which("duckdb")
    cand = Path(found) if found else _BREW
    if not cand.is_file():
        return None, f"DuckDB CLI not found on PATH or at {_BREW}"
    try:
        proc = subprocess.run(
            [str(cand), "--version"], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"DuckDB CLI at {cand} not runnable: {type(exc).__name__}"
    m = _VERSION_RE.match(proc.stdout.strip())
    if proc.returncode != 0 or m is None:
        return None, f"DuckDB CLI at {cand} gave unsupported --version output (rc={proc.returncode})"
    return DuckDbCli(cand, m.group(1)), ""


def require_duckdb_cli(purpose: str) -> DuckDbCli:
    """Return the CLI, else fail (REQUIRE_ENV=1) or skip with a visible reason."""
    cli, reason = find_duckdb_cli()
    if cli is not None:
        return cli
    msg = f"{purpose}: {reason}"
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(msg, pytrace=False)
    pytest.skip(msg)
