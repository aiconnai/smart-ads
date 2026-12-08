#!/usr/bin/env python3
"""Deterministic, weight-balanced parallel pytest runner using only Python stdlib."""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import MappingProxyType

INFRA_ERROR_EXIT_CODE = 4
EMPTY_SUITE_EXIT_CODE = 5
TIMEOUT_EXIT_CODE = 124
DEFAULT_WORKER_TIMEOUT_SECONDS = 1800.0

HEAVY_FILE_WEIGHTS: Mapping[str, int] = MappingProxyType(
    {
        "test_stabilization_verification.py": 100,
        "test_s17_migration_completion.py": 80,
        "test_s17_retirement_verification.py": 80,
        "test_s16_retention_closure.py": 70,
        "test_post_cutover_cli_e2e.py": 65,
        "test_retirement_cli_e2e.py": 65,
        "test_post_cutover_cli.py": 60,
        "test_retirement_cli.py": 60,
        "test_gate4_cutover_verification.py": 55,
        "test_incident_rollback_verification.py": 55,
        "test_gov1_convergence.py": 55,
        "test_retirement_cli_trust.py": 50,
        "test_gov1_etapa11_d4.py": 50,
        "test_gate4_cli.py": 45,
        "test_gate4_cli_e2e.py": 45,
        "test_rollback_cli.py": 45,
        "test_pr45_wheel_runner.py": 40,
        "test_pr4_cli.py": 35,
        "test_pr5_cli.py": 35,
        "test_shadow_cli.py": 35,
    }
)


def weight_for_file(rel_path: str) -> int:
    """Return relative runtime weight for a discovered test file."""
    return HEAVY_FILE_WEIGHTS.get(Path(rel_path).name, 1)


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


def partition_files(files: Sequence[str], num_buckets: int) -> list[list[str]]:
    """Distribute `files` deterministically across `num_buckets` by LPT weight packing."""
    if num_buckets < 1:
        raise ValueError(f"num_buckets must be >= 1, got {num_buckets}")
    buckets: list[list[str]] = [[] for _ in range(num_buckets)]
    loads: list[int] = [0] * num_buckets
    for rel in sorted(files, key=lambda item: (-weight_for_file(item), item)):
        target = min(range(num_buckets), key=lambda idx: (loads[idx], len(buckets[idx]), idx))
        buckets[target].append(rel)
        loads[target] += weight_for_file(rel)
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


def main(argv: Sequence[str] | None = None) -> int:
    ns = _parse_args(argv)
    all_files = discover_test_files(ns.tests_root)
    if not all_files:
        print(f"run_parallel_pytest: discovered 0 test files in {ns.tests_root}", file=sys.stderr, flush=True)
        return EMPTY_SUITE_EXIT_CODE
    shard_files = partition_files(all_files, ns.total_shards)[ns.shard_index]
    if not shard_files:
        print(f"[shard {ns.shard_index + 1}/{ns.total_shards}] 0 test files; skipping", flush=True)
        return 0
    worker_buckets = partition_files(shard_files, min(ns.workers, len(shard_files)))
    worker_timeout = None if ns.worker_timeout == 0 else ns.worker_timeout
    t_all = time.monotonic()
    exit_codes: list[int] = []
    with tempfile.TemporaryDirectory(prefix="smart-ads-pytest-parallel-") as tmpdir:
        basetemp_root = Path(tmpdir)
        with ThreadPoolExecutor(max_workers=len(worker_buckets)) as pool:
            futures = [
                pool.submit(
                    _run_worker, idx, bucket, ns.tests_root, basetemp_root, ns.pytest_args, worker_timeout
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
