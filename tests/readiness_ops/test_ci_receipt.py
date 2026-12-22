import hashlib
import json
from xml.etree import ElementTree as ET

import pytest

from tools.ci.acceptance_evidence import receipt, required
from tools.readiness_ops.acceptance_report import _check_proof

SHA = "c" * 40
ENV = dict(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main", GITHUB_SHA=SHA,
           GITHUB_RUN_ID="8", GITHUB_RUN_ATTEMPT="2", GITHUB_REPOSITORY="aiconnai/smart-ads")


def suite():
    root = ET.Element("testsuite")
    for module, name in sorted(required()):
        case = ET.SubElement(root, "testcase", classname=module, name=name)
        ET.SubElement(case, "system-out").text = "private"
    return root


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_receipt_against_offline_verifier(event):
    env = dict(ENV, GITHUB_EVENT_NAME=event)
    if event == "pull_request":
        env["GITHUB_REF"] = "refs/pull/123/merge"
    raw = json.dumps(receipt(suite(), env, SHA)).encode()
    assert b"private" not in raw
    pin = dict(digest="sha256:" + hashlib.sha256(raw).hexdigest(), run_id=8, run_attempt=2,
               artifact_id=88, conclusion="success", head_sha=SHA, created_at="2026-11-10T00:00:00Z",
               expires_at="2026-11-12T00:00:00Z")
    clock = dict(at="2026-11-11T04:12:00Z", uncertainty_ms=1)
    if event == "push":
        assert _check_proof(raw, pin, SHA, clock)["artifact_id"] == 88
    else:
        with pytest.raises(ValueError):
            _check_proof(raw, pin, SHA, clock)


@pytest.mark.parametrize("change", ["missing", "duplicate", "skipped", "error", "failure", "sha"])
def test_no_receipt_for_incomplete_coverage(change):
    root = suite()
    pg = next(c for c in root if c.get("name") == "test_joint_recovery[postgresql]")
    if change == "missing":
        root.remove(pg)
    elif change == "duplicate":
        root.append(pg)
    elif change != "sha":
        ET.SubElement(pg, change)
    with pytest.raises(ValueError):
        receipt(root, ENV, SHA if change != "sha" else "b" * 40)


def test_round_five_case_cannot_disappear(monkeypatch):
    from pathlib import Path
    lines = Path("tools/ci/acceptance_cases.txt").read_text().splitlines()
    monkeypatch.setattr(Path, "read_text", lambda self: "\n".join(lines[:105] + lines[106:]))
    with pytest.raises(ValueError, match="Round 5"):
        required()
