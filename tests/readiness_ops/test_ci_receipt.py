import hashlib
import json
from xml.etree import ElementTree as ET

import pytest

from tools.ci.acceptance_evidence import matrix, receipt, required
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


def evidence(raw):
    pin = dict(matrix_digest=matrix()[1], digest="sha256:" + hashlib.sha256(raw).hexdigest(), run_id=8, run_attempt=2,
               artifact_id=88, conclusion="success", head_sha=SHA, created_at="2026-11-10T00:00:00Z",
               expires_at="2026-11-12T00:00:00Z")
    clock = dict(at="2026-11-11T04:12:00Z", uncertainty_ms=1)
    return pin, clock


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_receipt_against_offline_verifier(event):
    env = dict(ENV, GITHUB_EVENT_NAME=event)
    if event == "pull_request":
        env["GITHUB_REF"] = "refs/pull/123/merge"
    raw = json.dumps(receipt(suite(), env, SHA)).encode()
    assert b"private" not in raw
    pin, clock = evidence(raw)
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
    monkeypatch.setattr(Path, "read_bytes", lambda self: "\n".join(lines[:105] + lines[106:] + [""]).encode())
    with pytest.raises(ValueError, match="baseline"):
        required()


@pytest.mark.parametrize("change", [
    {"schema": "smart_ads/acceptance_ci/v1"}, {"required_cases": 1}, {"passed_cases": 0},
    {"skipped_cases": 1}, {"matrix_digest": "sha256:" + "0"*64}, {"pytest_version": "unknown"},
])
def test_current_decision_refuses_other_coverage(change):
    payload = receipt(suite(), ENV, SHA)
    payload.update(change)
    if payload["schema"].endswith("/v1"):
        for key in ("required_cases", "passed_cases", "skipped_cases", "matrix_digest", "python_version", "pytest_version"):
            del payload[key]
    raw = json.dumps(payload).encode()
    pin, clock = evidence(raw)
    if payload["schema"].endswith("/v1"):
        assert _check_proof(raw, pin, SHA, clock)["artifact_id"] == 88
    with pytest.raises((ValueError, KeyError)):
        _check_proof(raw, pin, SHA, clock, current=True)


@pytest.mark.parametrize("module", ["tests.readiness_ops.test_private_roles", "tests.readiness_ops.test_h22_new", "tests.runtime_host.test_h22_new",
                                    "tests.readiness_ops.test_h31_new", "tests.runtime_host.test_h31_new",
                                    "tests.contract.test_h31_new"])
def test_new_private_case_requires_reviewed_manifest(module):
    root = suite()
    ET.SubElement(root, "testcase", classname=module, name="test_new")
    with pytest.raises(ValueError, match="unlisted private"):
        receipt(root, ENV, SHA)


@pytest.mark.parametrize("mode", ["suite", "case", "unlisted"])
def test_integration_rejects_inconsistent_junit(mode):
    root = suite()
    if mode == "suite":
        root.set("errors", "1")
    elif mode == "case":
        ET.SubElement(ET.SubElement(root, "testcase", classname="other", name="other"), "failure")
    else:
        ET.SubElement(root, "testcase", classname="tests.readiness_ops.test_private_new", name="new")
    with pytest.raises(ValueError):
        receipt(root, ENV, SHA)
