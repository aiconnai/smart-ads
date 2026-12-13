"""Regression tests for the required pytest check on GitHub-hosted runners."""

from itertools import product
from pathlib import Path
import re
import subprocess

import pytest

from tests._workflow import workflow_block

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
WORKFLOW = (WORKFLOWS / "pytest.yml").read_text(encoding="utf-8")


@pytest.mark.parametrize("filename", ("pytest.yml", "runtime-postgres.yml", "gov1-etapa11-oci.yml"))
def test_ci_only_uses_github_hosted_ubuntu(filename: str) -> None:
    workflow = (WORKFLOWS / filename).read_text(encoding="utf-8")
    runners = re.findall(r"^ +runs-on: (.+)$", workflow, re.MULTILINE)
    assert set(runners) == {"ubuntu-latest"}
    assert "self-hosted" not in workflow


def test_main_and_pr_run_all_shards_without_a_coordinator() -> None:
    assert not (WORKFLOWS / "local-pytest.yml").exists()
    assert "actions: write" not in WORKFLOW
    assert "workflow_dispatch" not in WORKFLOW
    assert "try-local" not in WORKFLOW
    for event in ("push", "pull_request"):
        assert f"  {event}:\n    branches: [main]" in WORKFLOW
    shard = workflow_block(WORKFLOW, "  pytest-shard:")
    assert "needs:" not in shard and "if:" not in shard
    assert "fail-fast: false" in shard
    assert "shard: [0, 1, 2, 3]" in shard
    assert "SHARD_INDEX: ${{ matrix.shard }}" in shard
    assert "TOTAL_SHARDS: ${{ strategy.job-total }}" in shard
    assert 'tools.ci.run_parallel_pytest --shard-index "$SHARD_INDEX" --total-shards "$TOTAL_SHARDS" --workers 4' in shard


RESULTS = ("success", "failure", "cancelled", "skipped")


@pytest.mark.parametrize("shards,duckdb", tuple(product(RESULTS, repeat=2)))
def test_required_check_only_accepts_two_successes(shards: str, duckdb: str) -> None:
    gate = workflow_block(WORKFLOW, "  pytest:")
    assert "name: pytest\n" in gate
    assert "needs: [pytest-shard, duckdb-integration]" in gate
    assert "if: ${{ always() }}" in gate
    assert "SHARDS: ${{ needs.pytest-shard.result }}" in gate
    assert "DUCKDB: ${{ needs.duckdb-integration.result }}" in gate
    script = workflow_block(gate, "    run: |")
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        env={"SHARDS": shards, "DUCKDB": duckdb},
        capture_output=True,
    )
    assert result.returncode == (0 if shards == duckdb == "success" else 1)
