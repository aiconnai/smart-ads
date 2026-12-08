"""Unit tests for the deterministic stdlib parallel/sharded pytest runner."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from tools.ci import run_parallel_pytest as runner

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_partition_files_covers_entire_test_suite_across_shards_and_workers() -> None:
    files = runner.discover_test_files(REPO_ROOT / "tests")
    assert len(files) >= 140
    shards = runner.partition_files(files, 4)
    assert len(shards) == 4
    flattened = [rel for shard in shards for rel in shard]
    assert len(flattened) == len(set(flattened)) == len(files)
    assert set(flattened) == set(files)

    # Top-4 heaviest files must land on distinct shards.
    heaviest_top4 = sorted(files, key=lambda rel: (-runner.weight_for_file(rel), rel))[:4]
    shard_indices = {next(i for i, s in enumerate(shards) if item in s) for item in heaviest_top4}
    assert len(shard_indices) == 4

    # Partitioning each shard into 4 workers also preserves exact coverage cleanly.
    recombined: list[str] = []
    for shard in shards:
        worker_buckets = runner.partition_files(shard, min(4, len(shard)))
        for bucket in worker_buckets:
            assert bucket == sorted(bucket)
            recombined.extend(bucket)
    assert sorted(recombined) == files


def test_combine_exit_codes_precedence() -> None:
    assert runner.combine_exit_codes([0, 0, 0]) == 0
    assert runner.combine_exit_codes([0, 1, 0]) == 1
    assert runner.combine_exit_codes([1, 2, 0]) == 2
    assert runner.combine_exit_codes([0, 1, -9]) == -9
    assert runner.combine_exit_codes([2, 137, 1]) == 137
    assert runner.combine_exit_codes([]) == 0


def test_cli_validation_rejects_bad_shard_or_worker_args() -> None:
    for bad_args in (
        ["--shard-index", "4", "--total-shards", "4"],
        ["--shard-index", "-1", "--total-shards", "4"],
        ["--total-shards", "0"],
        ["--workers", "0"],
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "tools.ci.run_parallel_pytest", *bad_args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 2
