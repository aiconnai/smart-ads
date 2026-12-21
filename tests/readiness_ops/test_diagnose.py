import json
import os
from pathlib import Path
import subprocess
import sys
from dataclasses import asdict
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_operational_composition import dependencies
from tests.readiness_ops.test_operational_host import setup, packet, role_keys
from tests.readiness_ops.test_release_admission import admission_inputs
from tools.readiness_ops.diagnose import main


def write_bundle(directory, args, contract, deps):
    args = args.copy()
    pins = dict(args.pop("pins"), composition_digest=deps.expected_digest,
                host=dict(asdict(contract), journal=str(contract.journal)))
    (directory / "artifact.zip").write_bytes(args.pop("archive"))
    (directory / "candidate.whl").write_bytes(args.pop("wheel"))
    (directory / "packet.json").write_text(json.dumps(args))
    (directory / "pins.json").write_text(json.dumps(pins))
    candidate = asdict(deps.candidate)
    del candidate["connect_timeout_seconds"]  # use the enrolled default without encoding a JSON float
    data = dict(candidate=candidate, reference=asdict(deps.reference),
                clock=deps.clock.attestation.to_dict(), clock_limit=deps.clock.configured_max_uncertainty_ms,
                candidate_slot=deps.candidate_credential_ref, reference_slot=deps.reference_credential_ref)
    (directory / "composition.json").write_text(json.dumps(data))
    return ["--inputs", str(directory), "--pins", str(directory / "pins.json")]


@pytest.fixture
def flags(tmp_path, packet, setup):
    return write_bundle(tmp_path, admission_inputs(packet), setup[0], dependencies(packet[1]))


def test_report_offline(flags, capsys):
    with patch("socket.socket") as sock:
        for command in ("verify-release", "inspect", "rehearse", "report"):
            assert main([command, *flags]) == 0
            raw = capsys.readouterr().out
            result = json.loads(raw)
            assert result["schema"] == "smart_ads/readiness/v1"
            assert result["operational"] == result["authorization"] == "NOT_EVALUATED"
            assert result["effect_authorized"] is result["dispatch_available"] is False
            assert result["engineering"] == ("PASS" if command in ("rehearse", "report") else "NOT_EVALUATED")
            assert "slot:" not in raw and ".invalid" not in raw and flags[1] not in raw
        sock.assert_not_called()


def test_markdown_subprocess(flags):
    root = Path(__file__).resolve().parents[2]
    proc = subprocess.run([sys.executable, "-B", "-m", "tools.readiness_ops.diagnose", "report",
                           *flags, "--format", "markdown"], cwd=root, capture_output=True, text=True,
                          env=dict(os.environ, PYTHONPATH=str(root / "src")), check=True)
    assert "| composition | PASS | operator |" in proc.stdout
    assert "slot:" not in proc.stdout and flags[1] not in proc.stdout


def test_missing_and_inconsistent(flags, tmp_path, capsys):
    (tmp_path / "composition.json").write_text('{"secret":"do-not-print"}')
    assert main(["report", *flags]) == 1
    raw = capsys.readouterr().out
    assert "do-not-print" not in raw and json.loads(raw)["checks"]["composition"] == "MISSING"
    (tmp_path / "artifact.zip").unlink()
    assert main(["report", *flags]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["release"] == "MISSING" and result["checks"]["composition"] == "NOT_EVALUATED"


def test_wrong_instant_and_changed_slot_block_composition(flags, tmp_path, capsys):
    for filename, field, value in (("packet.json", "uncertainty_ms", 1),
                                   ("composition.json", "candidate_slot", "slot:unknown")):
        path = tmp_path / filename
        before = path.read_bytes()
        path.write_text(json.dumps(json.loads(before) | {field: value}))
        assert main(["report", *flags]) == 1
        result = json.loads(capsys.readouterr().out)
        assert result["checks"]["composition"] == "BLOCKED"
        assert result["engineering"] == "NOT_EVALUATED"
        path.write_bytes(before)


@pytest.mark.parametrize("key", ["run", "artifact"])
def test_missing_rest_receipts_are_provenance_gaps(key, flags, tmp_path, capsys):
    path = tmp_path / "packet.json"
    data = json.loads(path.read_bytes())
    del data[key]
    path.write_text(json.dumps(data))
    assert main(["report", *flags]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["release"] == "PASS"
    assert result["checks"]["provenance"] == "MISSING"
    assert result["checks"]["d4"] == "NOT_EVALUATED"
