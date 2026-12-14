"""Unit tests for the deterministic stdlib parallel/sharded pytest runner."""
from __future__ import annotations

import json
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
    weights = runner.load_weights(runner.WEIGHTS_FILE)
    heaviest_top4 = sorted(files, key=lambda rel: (-runner.weight_for_file(rel, weights), rel))[:4]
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


def _write_weights(path: Path, body: object) -> Path:
    path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return path


def _valid(weights: dict[str, object]) -> dict[str, object]:
    return {"version": runner.WEIGHTS_FORMAT_VERSION, "weights": weights}


def test_load_weights_reads_versioned_mapping(tmp_path: Path) -> None:
    path = _write_weights(tmp_path / "w.json", _valid({"unit/test_a.py": 1200, "test_b.py": 5}))
    loaded = runner.load_weights(path)
    assert dict(loaded) == {"unit/test_a.py": 1200, "test_b.py": 5}
    with pytest.raises(TypeError):
        loaded["unit/test_a.py"] = 1  # type: ignore[index]


def test_committed_weights_file_is_valid_and_keyed_by_tests_relative_paths() -> None:
    weights = runner.load_weights(runner.WEIGHTS_FILE)
    files = runner.discover_test_files(REPO_ROOT / "tests")
    assert weights
    assert len(set(weights) & set(files)) * 10 >= len(files) * 8


@pytest.mark.parametrize(
    ("known", "expected"),
    (
        ({}, 1),
        ({"a.py": 40}, 40),
        ({"a.py": 10, "b.py": 90, "c.py": 30}, 30),
        ({"a.py": 10, "b.py": 20, "c.py": 30, "d.py": 90}, 25),
        ({"a.py": 1, "b.py": 2}, 1),
    ),
)
def test_fallback_weight_is_median_of_known_weights_with_floor_of_one(
    known: dict[str, int], expected: int
) -> None:
    assert runner.fallback_weight(known) == expected


def test_unmeasured_files_get_median_fallback_in_partition() -> None:
    weights = {"a.py": 100, "b.py": 10, "c.py": 30}
    assert runner.weight_for_file("a.py", weights) == 100
    assert runner.weight_for_file("sub/new_test.py", weights) == 30
    buckets = runner.partition_files(["a.py", "b.py", "c.py", "new_test.py"], 2, weights)
    assert buckets == [["a.py"], ["b.py", "c.py", "new_test.py"]]


def test_partition_is_deterministic_and_covers_every_file_exactly_once() -> None:
    weights = runner.load_weights(runner.WEIGHTS_FILE)
    files = runner.discover_test_files(REPO_ROOT / "tests")
    first = runner.partition_files(files, 4, weights)
    assert runner.partition_files(list(reversed(files)), 4, weights) == first
    flattened = [rel for bucket in first for rel in bucket]
    assert sorted(flattened) == files
    assert len(flattened) == len(set(flattened))


def test_measured_partition_spread_is_bounded_by_heaviest_file() -> None:
    weights = runner.load_weights(runner.WEIGHTS_FILE)
    files = runner.discover_test_files(REPO_ROOT / "tests")
    loads = [
        sum(runner.weight_for_file(rel, weights) for rel in bucket)
        for bucket in runner.partition_files(files, 4, weights)
    ]
    heaviest = max(runner.weight_for_file(rel, weights) for rel in files)
    assert max(loads) - min(loads) <= heaviest


def test_stale_weight_entries_are_reported_and_ignored() -> None:
    weights = {"a.py": 100, "gone/test_old.py": 500}
    assert runner.stale_entries(["a.py", "b.py"], weights) == ["gone/test_old.py"]
    buckets = runner.partition_files(["a.py", "b.py"], 2, weights)
    assert sorted(rel for bucket in buckets for rel in bucket) == ["a.py", "b.py"]


def test_fallback_is_the_median_of_the_whole_versioned_file() -> None:
    # Every shard job reads the same file, so the fallback must not depend on what a job discovers.
    weights = {"a.py": 100, "gone/test_old.py": 500, "gone/test_older.py": 900}
    assert runner.weight_for_file("b.py", weights) == 500
    assert runner.fallback_weight(weights) == runner.fallback_weight(dict(reversed(weights.items())))


@pytest.mark.parametrize(
    ("body", "message"),
    (
        ("not json", "not valid JSON"),
        ("[1, 2]", "must be a JSON object"),
        ('{"weights": {}}', "keys must be exactly"),
        ('{"version": 1, "weights": {}, "extra": 1}', "keys must be exactly"),
        ('{"version": 2, "weights": {"a.py": 1}}', "unsupported version 2"),
        ('{"version": true, "weights": {"a.py": 1}}', "unsupported version True"),
        ('{"version": 1, "weights": [1]}', "'weights' must be a JSON object"),
        ('{"version": 1, "weights": {"a.py": 1.5}}', "weight for 'a.py' must be a positive integer"),
        ('{"version": 1, "weights": {"a.py": true}}', "weight for 'a.py' must be a positive integer"),
        ('{"version": 1, "weights": {"a.py": "9"}}', "weight for 'a.py' must be a positive integer"),
        ('{"version": 1, "weights": {"a.py": 0}}', "weight for 'a.py' must be a positive integer"),
        ('{"version": 1, "weights": {"a.py": -3}}', "weight for 'a.py' must be a positive integer"),
        ('{"version": 1, "weights": {"/abs/a.py": 3}}', "invalid test path '/abs/a.py'"),
        ('{"version": 1, "weights": {"../a.py": 3}}', "invalid test path '../a.py'"),
        ('{"version": 1, "weights": {"x\\\\a.py": 3}}', "invalid test path"),
        ('{"version": 1, "weights": {"": 3}}', "invalid test path ''"),
        ('{"version": 1, "weights": {"a.py": 1, "a.py": 2}}', "duplicate key 'a.py'"),
        ('{"version": 1, "weights": {"a.py": NaN}}', "not valid JSON"),
        ('{"version": 1, "weights": {"a.py": ' + "9" * 5000 + "}}", "not valid JSON: ValueError"),
        ("[" * 200_000, "not valid JSON: RecursionError"),
        ('{"version": 1, "weights": {}}', "'weights' must not be empty"),
    ),
)
def test_load_weights_fails_closed_on_malformed_content(
    tmp_path: Path, body: str, message: str
) -> None:
    path = _write_weights(tmp_path / "w.json", body)
    with pytest.raises(runner.WeightsError, match=message):
        runner.load_weights(path)


def test_load_weights_fails_closed_when_file_is_missing(tmp_path: Path) -> None:
    with pytest.raises(runner.WeightsError, match="cannot read weights file"):
        runner.load_weights(tmp_path / "absent.json")


def test_main_returns_infra_error_for_missing_or_malformed_weights(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tests_root = tmp_path / "tests"
    tests_root.mkdir()
    (tests_root / "test_alpha.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    missing = tmp_path / "absent.json"
    rc = runner.main(["--tests-root", str(tests_root), "--weights-file", str(missing)])
    assert rc == runner.INFRA_ERROR_EXIT_CODE
    assert "cannot read weights file" in capsys.readouterr().err

    for index, body in enumerate(('{"version": 1}', '{"version": 1, "weights": {"a.py": ' + "9" * 5000 + "}}")):
        broken = _write_weights(tmp_path / f"broken{index}.json", body)
        rc = runner.main(["--tests-root", str(tests_root), "--weights-file", str(broken)])
        assert rc == runner.INFRA_ERROR_EXIT_CODE
        assert "invalid weights file" in capsys.readouterr().err


def test_main_warns_about_stale_entries_and_writes_junit_per_worker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tests_root = tmp_path / "tests"
    tests_root.mkdir()
    (tests_root / "test_alpha.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    weights = _write_weights(tmp_path / "w.json", _valid({"gone/test_old.py": 7}))
    junit_dir = tmp_path / "junit"
    rc = runner.main(
        [
            "--tests-root", str(tests_root),
            "--weights-file", str(weights),
            "--junitxml-dir", str(junit_dir),
            "--workers", "1",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "stale weight entries ignored" in captured.err
    assert "gone/test_old.py" in captured.err
    assert [p.name for p in junit_dir.iterdir()] == ["shard1of1-w1.xml"]
