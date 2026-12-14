"""Exercise OCI path selection against real Git diffs."""
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

SCOPE_SCRIPT = Path(__file__).resolve().parents[2] / "tools/ci/oci_scope.py"
WORKFLOW = SCOPE_SCRIPT.parents[2] / ".github/workflows/gov1-etapa11-oci.yml"


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repo), *args])


@pytest.mark.parametrize(("path", "expected"), [
    ("README.md", "false"),
    ("tools/governance/worker.py", "true"),
    ("src/smart_ads/contracts/example.py", "true"),
    ("pyproject.toml", "true"),
    ("docs/governance/stage4-5/params/example.json", "true"),
    ("docs/adr/ADR-0001-example.md", "true"),
    (".github/workflows/gov1-etapa11-oci.yml", "true"),
    ("docs/new-guide.md", "false"),
    ("docs/bpmn/smart-ads.bpmn", "false"),
    ("docs/bpmn/smart-ads.pdf", "false"),
    ("docs/bpmn/campanhas.bpmn", "false"),
    ("docs/bpmn/campanhas.pdf", "false"),
    ("docs/bpmn/helper.py", "true"),
    ("docs/bpmn/script.sh", "true"),
    ("docs/adr/diagram.pdf", "true"),
    ("docs/governance/artifact.pdf", "true"),
    ("docs/bpmn-extra/diagram.bpmn", "true"),
    ("new-build-tool.sh", "true"),
])
def test_oci_scope_uses_paths_on_both_sides_of_a_rename(
    tmp_path: Path, path: str, expected: str,
) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "ci@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    original = tmp_path / path
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_text("same bytes\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD").decode().strip()
    git(tmp_path, "mv", path, "GLOSSARY.md")
    git(tmp_path, "commit", "-qm", "rename")
    proc = subprocess.run(
        [sys.executable, "-I", str(SCOPE_SCRIPT), base], cwd=tmp_path,
        capture_output=True, text=True, check=True,
    )
    assert proc.stdout.strip() == expected


def test_oci_scope_refuses_a_base_other_than_the_tested_first_parent(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "ci@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    git(tmp_path, "commit", "--allow-empty", "-qm", "base")
    git(tmp_path, "commit", "--allow-empty", "-qm", "test")
    proc = subprocess.run(
        [sys.executable, "-I", str(SCOPE_SCRIPT), git(tmp_path, "rev-parse", "HEAD").decode().strip()],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert proc.returncode != 0
    assert "first parent" in proc.stderr


@pytest.mark.parametrize(("scope", "required", "result", "exit_code"), [
    ("success", "true", "success", 0),
    ("success", "false", "skipped", 0),
    ("success", "true", "skipped", 1),
    ("success", "true", "failure", 1),
    ("success", "true", "cancelled", 1),
    ("success", "", "skipped", 1),
    ("failure", "", "skipped", 1),
])
def test_oci_gate_passes_only_with_a_valid_scope_and_result(
    scope: str, required: str, result: str, exit_code: int,
) -> None:
    step = WORKFLOW.read_text(encoding="utf-8").split("      - name: Verify OCI scope and result\n", 1)[1]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    proc = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True,
        env={**os.environ, "SCOPE_RESULT": scope, "OCI_REQUIRED": required, "OCI_RESULT": result},
    )
    assert proc.returncode == exit_code, proc.stdout
