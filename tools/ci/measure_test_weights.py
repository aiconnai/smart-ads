#!/usr/bin/env python3
"""Aggregate pytest JUnit XML reports into the versioned `tools/ci/test_weights.json`.

Regenerate (measures the whole suite once, one JUnit XML per worker)::

    python -m tools.ci.run_parallel_pytest --workers 4 --junitxml-dir /tmp/junit
    python -m tools.ci.measure_test_weights /tmp/junit/*.xml

The output is deterministic for a given set of reports: per-file durations are summed with
exact decimal arithmetic, rounded half-even to whole milliseconds (minimum 1), and written
with sorted keys. Only Python stdlib is used.
"""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
import json
from pathlib import Path
import sys
from xml.etree import ElementTree

from tools.ci.run_parallel_pytest import INFRA_ERROR_EXIT_CODE, WEIGHTS_FILE, WEIGHTS_FORMAT_VERSION

_MILLISECONDS = Decimal(1000)


class MeasureError(ValueError):
    """Raised when JUnit reports cannot be turned into trustworthy weights."""


def _parse_time(raw: str | None) -> Decimal:
    if raw is None:
        raise MeasureError("testcase has a missing time attribute")
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise MeasureError(f"testcase has invalid time {raw!r}") from exc
    if not value.is_finite() or value < 0:
        raise MeasureError(f"testcase has invalid time {raw!r}")
    return value


def _resolve_test_file(dotted: str, repo_root: Path) -> str:
    parts = dotted.split(".") if dotted else []
    for size in range(len(parts), 0, -1):
        candidate = repo_root.joinpath(*parts[:size]).with_suffix(".py")
        if candidate.is_file():
            try:
                return candidate.relative_to(repo_root / "tests").as_posix()
            except ValueError as exc:
                raise MeasureError(f"test file is outside tests/: {dotted!r}") from exc
    raise MeasureError(f"cannot resolve a test file for {dotted!r}")


def _dotted_module(case: ElementTree.Element) -> str:
    """Return the dotted path pytest reports a case under (module-level skips only set `name`)."""
    return case.get("classname") or case.get("name", "")


def _read_cases(report: Path) -> list[ElementTree.Element]:
    try:
        root = ElementTree.parse(report).getroot()
    except OSError as exc:
        raise MeasureError(f"cannot read JUnit report {report}: {type(exc).__name__}: {exc}") from exc
    except ElementTree.ParseError as exc:
        raise MeasureError(f"cannot parse JUnit XML {report}: {exc}") from exc
    return list(root.iter("testcase"))


def aggregate_weights(reports: Sequence[Path], repo_root: Path) -> dict[str, int]:
    """Return `{path relative to tests/: milliseconds}` summed over every testcase in `reports`."""
    if not reports:
        raise MeasureError("no JUnit reports given")
    seconds: dict[str, Decimal] = {}
    cases = 0
    for report in reports:
        for case in _read_cases(report):
            rel = _resolve_test_file(_dotted_module(case), repo_root)
            seconds[rel] = seconds.get(rel, Decimal(0)) + _parse_time(case.get("time"))
            cases += 1
    if cases == 0:
        raise MeasureError("no test cases found in the given JUnit reports")
    return {
        rel: max(1, int((total * _MILLISECONDS).quantize(Decimal(1), rounding=ROUND_HALF_EVEN)))
        for rel, total in sorted(seconds.items())
    }


def render_weights(weights: dict[str, int]) -> str:
    """Render the canonical weights file text (sorted keys, two-space indent, trailing newline)."""
    document = {"version": WEIGHTS_FORMAT_VERSION, "weights": dict(sorted(weights.items()))}
    return json.dumps(document, indent=2) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate JUnit XML reports into test weights.")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, default=WEIGHTS_FILE)
    parser.add_argument("reports", nargs="+", type=Path)
    ns = parser.parse_args(argv)
    try:
        weights = aggregate_weights(ns.reports, ns.repo_root)
    except MeasureError as exc:
        print(f"measure_test_weights: {exc}", file=sys.stderr, flush=True)
        return INFRA_ERROR_EXIT_CODE
    ns.output.write_text(render_weights(weights), encoding="utf-8")
    print(f"measure_test_weights: wrote {len(weights)} weights to {ns.output}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
