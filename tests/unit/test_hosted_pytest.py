"""Regression tests for the required pytest check on GitHub-hosted runners."""

from itertools import product
from pathlib import Path
import re
import subprocess
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
WORKFLOW = (WORKFLOWS / "pytest.yml").read_text(encoding="utf-8")


def test_ci_only_uses_github_hosted_ubuntu() -> None:
    for path in WORKFLOWS.iterdir():
        if path.suffix not in {".yaml", ".yml"}:
            continue
        workflow = path.read_text(encoding="utf-8")
        runners = re.findall(r"^ +runs-on: (.+)$", workflow, re.MULTILINE)
        assert set(runners) == {"ubuntu-latest"}, path
        assert "self-hosted" not in workflow
    assert "actions: write" not in WORKFLOW
    assert "workflow_dispatch" not in WORKFLOW
    assert "try-local" not in WORKFLOW


def test_main_and_pr_run_all_shards_without_a_coordinator() -> None:
    for event in ("push", "pull_request"):
        assert f"  {event}:\n    branches: [main]" in WORKFLOW
    shard = WORKFLOW.split("\n  pytest-shard:", 1)[1].split("\n  duckdb-integration:", 1)[0]
    assert "needs:" not in shard and "if:" not in shard
    assert "fail-fast: false" in shard
    assert "shard: [0, 1, 2, 3]" in shard
    assert "SHARD_INDEX: ${{ matrix.shard }}" in shard
    assert "TOTAL_SHARDS: ${{ strategy.job-total }}" in shard
    assert 'tools.ci.run_parallel_pytest --shard-index "$SHARD_INDEX" --total-shards "$TOTAL_SHARDS" --workers 4' in shard


RESULTS = ("success", "failure", "cancelled", "skipped")


@pytest.mark.parametrize("shards,duckdb", tuple(product(RESULTS, repeat=2)))
def test_required_check_only_accepts_two_successes(shards: str, duckdb: str) -> None:
    gate = WORKFLOW.split("\n  pytest:\n", 1)[1]
    assert "name: pytest\n" in gate
    assert "needs: [pytest-shard, duckdb-integration]" in gate
    assert "if: ${{ always() }}" in gate
    assert "SHARDS: ${{ needs.pytest-shard.result }}" in gate
    assert "DUCKDB: ${{ needs.duckdb-integration.result }}" in gate
    script = textwrap.dedent(gate.split("run: |\n", 1)[1])
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        env={"SHARDS": shards, "DUCKDB": duckdb},
        capture_output=True,
    )
    assert result.returncode == (0 if shards == duckdb == "success" else 1)
