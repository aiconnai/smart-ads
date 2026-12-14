#!/usr/bin/env python3
"""Deterministic, weight-balanced parallel pytest runner using only Python stdlib."""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from types import MappingProxyType

INFRA_ERROR_EXIT_CODE = 4
EMPTY_SUITE_EXIT_CODE = 5
TIMEOUT_EXIT_CODE = 124
DEFAULT_WORKER_TIMEOUT_SECONDS = 1800.0

WEIGHTS_FORMAT_VERSION = 1
WEIGHTS_FILE = Path(__file__).with_name("test_weights.json")
_WEIGHTS_KEYS = frozenset({"version", "weights"})


class WeightsError(ValueError):
    """Raised when the versioned test weights file is missing or malformed."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise WeightsError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise WeightsError(f"not valid JSON: constant {name} is not allowed")


def _validate_test_path(path: object) -> str:
    if (
        not isinstance(path, str)
        or not path
        or "\\" in path
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        raise WeightsError(f"invalid test path {path!r}: expected a relative POSIX path under tests/")
    return path


def _validate_weight(path: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise WeightsError(f"weight for {path!r} must be a positive integer (milliseconds)")
    return value


def load_weights(path: Path = WEIGHTS_FILE) -> Mapping[str, int]:
    """Load measured per-file durations, failing closed on any deviation from the format.

    Format (version 1), a JSON object with exactly two keys::

        {"version": 1, "weights": {"unit/test_example.py": 1234, ...}}

    `weights` maps each test file path, POSIX and relative to `tests/`, to its measured
    duration as a positive integer number of milliseconds. Unknown files take
    `fallback_weight`, the median of every entry in the file (stale ones included, so all shards
    agree); entries for files that no longer exist are otherwise ignored.
    Regenerate with `python -m tools.ci.measure_test_weights`.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise WeightsError(f"cannot read weights file {path}: {type(exc).__name__}: {exc}") from exc
    try:
        data = json.loads(
            text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError) as exc:  # JSONDecodeError, WeightsError, int-digit limit, deep nesting
        raise WeightsError(f"{path} is not valid JSON: {type(exc).__name__}: {exc}") from exc
    if not isinstance(data, dict):
        raise WeightsError(f"{path} must be a JSON object")
    if set(data) != _WEIGHTS_KEYS:
        raise WeightsError(f"{path} keys must be exactly {sorted(_WEIGHTS_KEYS)}, got {sorted(data)}")
    version = data["version"]
    if isinstance(version, bool) or version != WEIGHTS_FORMAT_VERSION:
        raise WeightsError(f"{path} has unsupported version {version!r}; expected {WEIGHTS_FORMAT_VERSION}")
    raw = data["weights"]
    if not isinstance(raw, dict):
        raise WeightsError(f"{path}: 'weights' must be a JSON object")
    if not raw:
        raise WeightsError(f"{path}: 'weights' must not be empty")
    return MappingProxyType({_validate_test_path(key): _validate_weight(key, value) for key, value in raw.items()})


def fallback_weight(weights: Mapping[str, int]) -> int:
    """Return the deterministic weight for unmeasured files: median of known weights, at least 1."""
    if not weights:
        return 1
    return max(1, int(statistics.median(weights.values())))


def weight_for_file(rel_path: str, weights: Mapping[str, int]) -> int:
    """Return the measured weight of a discovered test file, or the median fallback."""
    return weights.get(rel_path) or fallback_weight(weights)


def stale_entries(files: Sequence[str], weights: Mapping[str, int]) -> list[str]:
    """Return sorted weight entries that match no discovered test file."""
    return sorted(set(weights) - set(files))


def discover_test_files(tests_root: Path) -> list[str]:
    """Return sorted POSIX paths relative to `tests_root` matching pytest default patterns."""
    if not tests_root.is_dir():
        raise FileNotFoundError(f"tests_root is not a directory: {tests_root}")
    matched = {
        p.relative_to(tests_root).as_posix()
        for pattern in ("test_*.py", "*_test.py")
        for p in tests_root.rglob(pattern)
        if p.is_file()
    }
    return sorted(matched)


def partition_files(
    files: Sequence[str], num_buckets: int, weights: Mapping[str, int] | None = None
) -> list[list[str]]:
    """Distribute `files` deterministically across `num_buckets` by LPT weight packing."""
    if num_buckets < 1:
        raise ValueError(f"num_buckets must be >= 1, got {num_buckets}")
    known = load_weights() if weights is None else weights
    buckets: list[list[str]] = [[] for _ in range(num_buckets)]
    loads: list[int] = [0] * num_buckets
    for rel in sorted(files, key=lambda item: (-weight_for_file(item, known), item)):
        target = min(range(num_buckets), key=lambda idx: (loads[idx], len(buckets[idx]), idx))
        buckets[target].append(rel)
        loads[target] += weight_for_file(rel, known)
    return [sorted(bucket) for bucket in buckets]


def combine_exit_codes(codes: Sequence[int]) -> int:
    """Combine worker exit codes, prioritizing non-(0,1,2) signal/infra failures."""
    for code in codes:
        if code not in (0, 1, 2):
            return code
    if 2 in codes:
        return 2
    if 1 in codes:
        return 1
    return 0


def _coerce_text(data: object) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        return data
    return ""


def _run_worker(
    worker_idx: int,
    bucket: Sequence[str],
    tests_root: Path,
    basetemp_root: Path,
    extra_args: Sequence[str],
    worker_timeout: float | None = DEFAULT_WORKER_TIMEOUT_SECONDS,
    junitxml: Path | None = None,
) -> tuple[int, int, float, str, str]:
    worker_basetemp = basetemp_root / f"w{worker_idx}"
    worker_basetemp.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        *(["-O"] if sys.flags.optimize else []),
        "-m",
        "pytest",
        "-q",
        "-W",
        "error",
        "-p",
        "no:cacheprovider",
        f"--basetemp={worker_basetemp}",
        *([f"--junitxml={junitxml}"] if junitxml is not None else []),
        *extra_args,
        *[str(tests_root / rel) for rel in bucket],
    ]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=worker_timeout)
        return worker_idx, proc.returncode, time.monotonic() - t0, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = _coerce_text(exc.stdout)
        err = _coerce_text(exc.stderr)
        timeout_msg = f"worker {worker_idx + 1} timed out after {worker_timeout}s"
        err = f"{err}\n{timeout_msg}".strip()
        return worker_idx, TIMEOUT_EXIT_CODE, time.monotonic() - t0, out, err
    except (OSError, subprocess.SubprocessError) as exc:
        return (
            worker_idx,
            INFRA_ERROR_EXIT_CODE,
            time.monotonic() - t0,
            "",
            f"worker {worker_idx + 1} launcher failed: {type(exc).__name__}: {exc}",
        )


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    default_workers = min(os.cpu_count() or 1, 4)
    parser = argparse.ArgumentParser(description="Run weight-balanced parallel pytest workers.")
    parser.add_argument("--shard-index", type=int, default=0)
    parser.add_argument("--total-shards", type=int, default=1)
    parser.add_argument("--workers", type=int, default=default_workers)
    parser.add_argument("--worker-timeout", type=float, default=DEFAULT_WORKER_TIMEOUT_SECONDS)
    parser.add_argument("--tests-root", type=Path, default=Path("tests"))
    parser.add_argument("--weights-file", type=Path, default=WEIGHTS_FILE)
    parser.add_argument(
        "--junitxml-dir",
        type=Path,
        default=None,
        help="write one JUnit XML per worker here (input for tools.ci.measure_test_weights)",
    )
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    ns = parser.parse_args(argv)
    if ns.total_shards < 1:
        parser.error("--total-shards must be >= 1")
    if not (0 <= ns.shard_index < ns.total_shards):
        parser.error("--shard-index must satisfy 0 <= shard-index < total-shards")
    if ns.workers < 1:
        parser.error("--workers must be >= 1")
    if ns.worker_timeout < 0:
        parser.error("--worker-timeout must be >= 0")
    if ns.pytest_args and ns.pytest_args[0] == "--":
        ns.pytest_args = ns.pytest_args[1:]
    return ns


def _report_worker(
    shard_index: int,
    total_shards: int,
    total_workers: int,
    file_count: int,
    rc: int,
    elapsed: float,
    out: str,
    err: str,
    worker_idx: int,
) -> None:
    lines = [line for line in out.strip().splitlines() if line.strip()]
    summary = lines[-1] if lines else "(no stdout)"
    print(
        f"[shard {shard_index + 1}/{total_shards} w{worker_idx + 1}/{total_workers}] "
        f"files={file_count} rc={rc} time={elapsed:.2f}s | {summary}",
        flush=True,
    )
    if rc != 0:
        if out.strip():
            sys.stdout.write(out if out.endswith("\n") else out + "\n")
            sys.stdout.flush()
        if err.strip():
            sys.stderr.write(err if err.endswith("\n") else err + "\n")
            sys.stderr.flush()


def _junit_path(ns: argparse.Namespace, worker_idx: int) -> Path | None:
    if ns.junitxml_dir is None:
        return None
    return ns.junitxml_dir / f"shard{ns.shard_index + 1}of{ns.total_shards}-w{worker_idx + 1}.xml"


def main(argv: Sequence[str] | None = None) -> int:
    ns = _parse_args(argv)
    all_files = discover_test_files(ns.tests_root)
    if not all_files:
        print(f"run_parallel_pytest: discovered 0 test files in {ns.tests_root}", file=sys.stderr, flush=True)
        return EMPTY_SUITE_EXIT_CODE
    try:
        weights = load_weights(ns.weights_file)
    except WeightsError as exc:
        print(f"run_parallel_pytest: invalid weights file: {exc}", file=sys.stderr, flush=True)
        return INFRA_ERROR_EXIT_CODE
    stale = stale_entries(all_files, weights)
    if stale:
        print(
            f"run_parallel_pytest: {len(stale)} stale weight entries ignored: {', '.join(stale)}",
            file=sys.stderr,
            flush=True,
        )
    shard_files = partition_files(all_files, ns.total_shards, weights)[ns.shard_index]
    if not shard_files:
        print(f"[shard {ns.shard_index + 1}/{ns.total_shards}] 0 test files; skipping", flush=True)
        return 0
    worker_buckets = partition_files(shard_files, min(ns.workers, len(shard_files)), weights)
    if ns.junitxml_dir is not None:
        ns.junitxml_dir.mkdir(parents=True, exist_ok=True)
    worker_timeout = None if ns.worker_timeout == 0 else ns.worker_timeout
    t_all = time.monotonic()
    exit_codes: list[int] = []
    with tempfile.TemporaryDirectory(prefix="smart-ads-pytest-parallel-") as tmpdir:
        basetemp_root = Path(tmpdir)
        with ThreadPoolExecutor(max_workers=len(worker_buckets)) as pool:
            futures = [
                pool.submit(
                    _run_worker, idx, bucket, ns.tests_root, basetemp_root, ns.pytest_args, worker_timeout,
                    _junit_path(ns, idx),
                )
                for idx, bucket in enumerate(worker_buckets)
            ]
            for fut in as_completed(futures):
                worker_idx, rc, elapsed, out, err = fut.result()
                exit_codes.append(rc)
                _report_worker(
                    ns.shard_index, ns.total_shards, len(worker_buckets),
                    len(worker_buckets[worker_idx]), rc, elapsed, out, err, worker_idx,
                )
    final_rc = combine_exit_codes(exit_codes)
    print(
        f"[shard {ns.shard_index + 1}/{ns.total_shards}] files={len(shard_files)} "
        f"workers={len(worker_buckets)} exit={final_rc} wall={time.monotonic() - t_all:.2f}s",
        flush=True,
    )
    return final_rc


if __name__ == "__main__":
    raise SystemExit(main())
