"""Disposable 7A/GOV1 identities and independently pinned D4 receipt."""
import copy

import pytest

from tests.readiness_ops.test_release_manifest import packet, release_inputs, role_keys
from tools.readiness_ops.release_admission import assess_admission


def admission_inputs(packet):
    args = release_inputs(packet)
    ci = args["ci"]
    args["pins"]["github"] = dict(repository_id=42, workflow_id=43)
    repository = dict(id=42, full_name=ci["repository"])
    args["run"] = dict(id=ci["run_id"], workflow_id=43, repository=repository, head_repository=repository.copy(),
                       path=ci["workflow"], run_attempt=ci["run_attempt"], head_sha=ci["head_sha"], head_branch="main",
                       event="push", status="completed", conclusion="success",
                       run_started_at="2026-10-31T23:55:00Z", updated_at="2026-11-01T00:01:00Z")
    link = dict(id=ci["run_id"], repository_id=42, head_repository_id=42, head_sha=ci["head_sha"], head_branch="main")
    args["artifact"] = dict(id=ci["artifact_id"], workflow_run=link, size_in_bytes=len(args["archive"]),
                            **{k: ci[k] for k in ("name", "digest", "created_at", "expires_at", "expired")})
    return args


def test_signed_chain_without_dispatch(packet):
    args = admission_inputs(packet)
    del args["evidence"]["gate3"]
    report = assess_admission(**args)
    assert report["status"] == "PASS" and set(report["checks"].values()) == {"PASS"}
    assert report["effect_authorized"] is False and "material" not in str(report)


@pytest.mark.parametrize("path,value", [
    ("run.run_attempt", 2), ("run.workflow_id", 44), ("run.head_sha", "a" * 40),
    ("run.head_repository.id", 45), ("run.run_started_at", "2026-11-01T00:00:01Z"),
    ("artifact.workflow_run.id", 9), ("artifact.workflow_run.head_branch", "dev"),
    ("artifact.digest", "other"), ("artifact.id", 5), ("artifact.size_in_bytes", 1),
    ("evidence.admission.material.payload.build_run_id", "other"),
    ("evidence.admission.floor_after.epoch", 7), ("evidence.admission.effect_authorized", True),
    ("evidence.registry.epoch", 1), ("evidence.cert7a", {"mode": "candidate", "status": "PASS"}),
])
def test_inconsistent_or_untrusted_evidence(packet, path, value):
    args = admission_inputs(packet)
    parent = args
    *parts, key = path.split(".")
    for part in parts:
        parent = parent[part]
    parent[key] = value
    report = assess_admission(**args)
    assert report["status"] == "BLOCKED" and report["effect_authorized"] is False


def test_independent_receipt_and_expiration(packet):
    args = admission_inputs(packet)
    assert assess_admission(**(args | {"artifact": None}))["status"] == "MISSING"
    assert assess_admission(**(args | {"at": "2026-12-15T00:00:00Z"}))["status"] == "EXPIRED"
    args["pins"]["admission"] = copy.deepcopy(args["evidence"]["admission"])
    args["pins"]["admission"]["floor_after"]["epoch"] += 1
    assert assess_admission(**args)["checks"]["d4"] == "BLOCKED"
