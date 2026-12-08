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


def test_discover_test_files_includes_suffix_pattern_and_rejects_empty_suite(
    tmp_path: Path,
) -> None:
    empty_dir = tmp_path / "empty_tests"
    empty_dir.mkdir()
    assert runner.discover_test_files(empty_dir) == []
    assert runner.main(["--tests-root", str(empty_dir)]) == runner.EMPTY_SUITE_EXIT_CODE

    (empty_dir / "test_alpha.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    (empty_dir / "beta_test.py").write_text("def test_b():\n    pass\n", encoding="utf-8")
    (empty_dir / "test_beta_test.py").write_text("def test_ab():\n    pass\n", encoding="utf-8")
    assert runner.discover_test_files(empty_dir) == [
        "beta_test.py",
        "test_alpha.py",
        "test_beta_test.py",
    ]


def test_run_worker_maps_oserror_and_timeout_to_infra_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_oserror(*_args: object, **_kwargs: object) -> object:
        raise OSError("fork limit reached")

    monkeypatch.setattr(runner.subprocess, "run", raise_oserror)
    idx, rc, _, _, err = runner._run_worker(0, ["test_a.py"], tmp_path, tmp_path / "bt1", [])
    assert idx == 0
    assert rc == runner.INFRA_ERROR_EXIT_CODE
    assert rc > 2
    assert "OSError" in err

    def raise_timeout(*_args: object, **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(["pytest"], timeout=5.0, output=b"partial", stderr=b"hang")

    monkeypatch.setattr(runner.subprocess, "run", raise_timeout)
    _, rc2, _, out2, err2 = runner._run_worker(
        1, ["test_b.py"], tmp_path, tmp_path / "bt2", [], worker_timeout=5.0
    )
    assert rc2 == runner.TIMEOUT_EXIT_CODE
    assert rc2 > 2
    assert out2 == "partial"
    assert "timed out after 5.0s" in err2
