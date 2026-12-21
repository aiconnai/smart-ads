import hashlib
import json
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_diagnose import flags, packet, role_keys, setup
from tools.readiness_ops.acceptance_report import GROUPS
from tools.readiness_ops.diagnose import main


def receipt(tmp_path, flags, change=None, **overrides):
    sha = json.loads((tmp_path / "packet.json").read_text())["ci"]["head_sha"]
    proof = dict(schema="smart_ads/acceptance_ci/v1", repository="aiconnai/smart-ads",
                 workflow=".github/workflows/runtime-postgres.yml", event="push", ref="refs/heads/main",
                 tested_sha=sha, synthetic=True, effect_authorized=False,
                 run_id=50, run_attempt=2, groups=list(GROUPS))
    proof.update(change or {})
    raw = json.dumps(proof).encode()
    (tmp_path / "acceptance.json").write_bytes(raw)
    pin = dict(digest="sha256:" + hashlib.sha256(raw).hexdigest(), artifact_id=45, head_sha=sha,
               run_id=50, run_attempt=2, conclusion="success", created_at="2026-10-01T00:00:00Z",
               expires_at="2026-11-30T00:00:00Z")
    pin.update(overrides)
    path = tmp_path / "independent.json"
    path.write_text(json.dumps(pin))
    return ["acceptance", *flags, "--acceptance-pin", str(path)]


def test_acceptance_offline(tmp_path, flags, capsys):
    args = receipt(tmp_path, flags)
    with patch("socket.socket") as sock:
        code = main(args)
        report = json.loads(capsys.readouterr().out)
        assert code == 0
        assert report["pending"] == ["custody", "target", "providers", "authorization"]
        assert report["effect_authorized"] is report["dispatch_available"] is False
        assert main([*args, "--format", "markdown"]) == 0
        md = capsys.readouterr().out
        assert "**uncertainty_ms**" in md
        assert str(tmp_path) not in md and report["checkpoint_digest"] in md
        sock.assert_not_called()


@pytest.mark.parametrize("change", [dict(groups=[]), dict(run_attempt=1), dict(event="pull_request"),
                                     dict(tested_sha="b"*40), dict(effect_authorized=True), dict(extra="private")])
def test_wrong_run(tmp_path, flags, capsys, change):
    assert main(receipt(tmp_path, flags, change)) == 1
    raw = capsys.readouterr().out
    assert "private" not in raw and json.loads(raw)["checks"]["ci"] == "BLOCKED"


@pytest.mark.parametrize("pin", [dict(digest="wrong"), dict(conclusion="failure"), dict(artifact_id=True),
                                 dict(expires_at="2026-10-02T00:00:00Z")])
def test_wrong_pin(tmp_path, flags, capsys, pin):
    assert main(receipt(tmp_path, flags, **pin)) == 1
    assert json.loads(capsys.readouterr().out)["checks"]["ci"] in ("BLOCKED", "EXPIRED")


def test_multiple_blockers(tmp_path, flags, capsys):
    (tmp_path / "composition.json").unlink()
    assert main(["acceptance", *flags]) == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["checkpoint"] == checks["ci"] == "MISSING"
