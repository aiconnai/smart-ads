import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

import pytest

from tests.readiness_ops.test_acceptance_report import flags, packet, receipt, role_keys, setup
from tools.ci.acceptance_evidence import coverage, matrix, required
from tools.readiness_ops.ci_bundle import assess


def bundle(tmp_path, flags):
    cases, digest = matrix()
    argv = receipt(tmp_path, flags, dict(schema="smart_ads/acceptance_ci/v2", **coverage(len(cases), digest)),
                   matrix_digest=digest)
    pin_path = Path(argv[-1])
    pin = json.loads(pin_path.read_text())
    archive = tmp_path / "acceptance.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.write(tmp_path / "acceptance.json", "acceptance.json")
    pin.update(archive_digest="sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(), workflow_id=44)
    pin_path.write_text(json.dumps(pin))
    packet = json.loads((tmp_path / "packet.json").read_text())
    run = packet["run"]
    run.update(id=50, workflow_id=44, run_attempt=2, path=".github/workflows/runtime-postgres.yml",
               run_started_at="2026-09-30T23:58:00Z", updated_at="2026-10-01T00:01:00Z")
    artifact = packet["artifact"]
    artifact.update(id=45, name="acceptance-7b-50-2", digest=pin["archive_digest"], size_in_bytes=archive.stat().st_size,
                    created_at=pin["created_at"], expires_at=pin["expires_at"])
    artifact["workflow_run"]["id"] = 50
    (tmp_path / "postgres-run.json").write_text(json.dumps(run))
    (tmp_path / "postgres-artifact.json").write_text(json.dumps(artifact))
    return argv


def test_bound_ci_bundle(tmp_path, flags):
    argv = bundle(tmp_path, flags)
    report = assess(tmp_path, tmp_path / "pins.json", Path(argv[-1]))
    assert report["status"] == "PASS"
    assert report["effect_authorized"] is False
    assert report["valid_until"]["postgres"] == "2026-11-30T00:00:00Z"


@pytest.mark.parametrize("file,key,value", [
    ("postgres-run", "head_sha", "f" * 40), ("postgres-run", "run_attempt", 3),
    ("postgres-run", "conclusion", "failure"), ("postgres-run", "workflow_id", 43),
    ("postgres-run", "event", "pull_request"), ("postgres-run", "run_started_at", "2026-10-02T00:00:00Z"),
    ("postgres-artifact", "name", "old"), ("postgres-artifact", "expired", True),
    ("independent", "artifact_id", 42), ("independent", "archive_digest", "wrong"),
])
def test_ci_disagreement(tmp_path, flags, file, key, value):
    argv = bundle(tmp_path, flags)
    path = tmp_path / (file + ".json")
    path.write_text(json.dumps(dict(json.loads(path.read_text()), **{key: value})))
    report = assess(tmp_path, tmp_path / "pins.json", Path(argv[-1]))
    assert report["status"] == ("EXPIRED" if key == "expired" else "BLOCKED")


@pytest.mark.parametrize("file", ["artifact.zip", "acceptance.zip", "postgres-run.json", "acceptance.json"])
def test_missing_evidence(tmp_path, flags, file):
    argv = bundle(tmp_path, flags)
    (tmp_path / file).unlink()
    assert assess(tmp_path, tmp_path / "pins.json", Path(argv[-1]))["status"] == "MISSING"


def test_baseline_loss(monkeypatch):
    lines = Path("tools/ci/acceptance_cases.txt").read_text().splitlines()
    monkeypatch.setattr(Path, "read_bytes", lambda self: "\n".join(lines[1:] + [""]).encode())
    with pytest.raises(ValueError, match="baseline"):
        required()


@pytest.mark.parametrize("result,receipt,ok", [
    ("success", "12", True), ("failure", "12", False), ("cancelled", "12", False), ("skipped", "12", False),
    ("success", "", False), ("success", "0", False), ("success", "none", False),
])
def test_postgres_gate(result, receipt, ok):
    workflow = Path(".github/workflows/runtime-postgres.yml").read_text()
    gate = workflow.split("  postgres-governance:")[1]
    assert "needs: postgres" in gate and "if: always()" in gate
    assert "needs.postgres.result" in gate and "needs.postgres.outputs.receipt" in gate
    script = gate.split("run: |")[1]
    code = subprocess.run(["bash", "-c", script], env={"RESULT": result, "RECEIPT": receipt}).returncode
    assert (code == 0) == ok
