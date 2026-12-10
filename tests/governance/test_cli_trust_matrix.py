"""Characterize trust modes across governance CLI families."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.governance._s16_cli_fixtures import dummy_env
from tools.governance import cli, gate4_cli, post_cutover_cli, pr45_wheel_runner, retirement_cli, rollback_cli


_FAMILIES = (
    (gate4_cli, "verify-gate4-verification"),
    (rollback_cli, "verify-rollback-test-receipt"),
    (post_cutover_cli, "verify-stabilization-hour-bucket"),
    (retirement_cli, "verify-retirement-hour-bucket"),
)


@pytest.mark.parametrize(("module", "command"), _FAMILIES, ids=["gate4", "rollback", "post-cutover", "retirement"])
@pytest.mark.parametrize("mode", ["pinned", "unpinned", "unsigned"])
def test_governance_cli_worker_trust_modes(module, command, mode, tmp_path: Path, monkeypatch, capsys):
    wheel, store = dummy_env(tmp_path)
    params = tmp_path / "params.json"
    params.write_text("{}")
    digest = "sha256:" + "ab" * 32
    flags = {
        "pinned": ["--key-registry-snapshot-digest", digest],
        "unpinned": ["--allow-unpinned"],
        "unsigned": ["--allow-unsigned"],
    }
    status = "UNANCHORED_DIAGNOSTIC" if module is post_cutover_cli and mode != "pinned" else "PASS"
    calls = []

    def worker(**kwargs):
        calls.append(kwargs)
        body = json.dumps({"status": status}).encode()
        return pr45_wheel_runner._parse_worker_response(0, body, b"", allowed_statuses=kwargs.get("allowed_statuses", ("PASS",)))

    monkeypatch.setattr(module, "invoke_pr45_worker", worker)
    argv = [command, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), *flags[mode]]
    if module is retirement_cli and mode != "pinned":
        with pytest.raises(SystemExit) as invalid:
            cli.main(argv)
        assert invalid.value.code == 2 and not calls
        return

    assert cli.main(argv) == 0
    assert len(calls) == 1
    assert calls[0]["require_signed"] is (mode != "unsigned")
    assert calls[0]["params"]["_cli_pinned_registry_digest"] == (digest if mode == "pinned" else None)
    assert calls[0].get("allowed_statuses", ("PASS",)) == (status,)
    assert json.loads(capsys.readouterr().out)["status"] == status
