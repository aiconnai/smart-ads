import copy
import io
import json
import zipfile

import pytest

from tests.readiness_ops.test_ceremony import packet, role_keys, AT
from tests.unit.test_certification_7a_record import build_valid_7a_world
from tools.readiness_ops.release_manifest import assess_release, _digest


def release_inputs(packet, *, alter_summary=None):
    _, evidence, pins = packet
    evidence, pins = copy.deepcopy((evidence, pins))
    cert = evidence["cert7a"]
    wheel = build_valid_7a_world().wheel_bytes
    manifest = {k: cert[k] for k in ("source_commit_sha", "build_run_id", "wheel_digest",
                                     "build_backend_digest", "schema_bundle_digest")}
    manifest.update(version="smart_ads/release/v1",
                    oci_image_digest=cert["fixture_evidence"]["cases"][0]["runtime_readback"]["oci_image_digest"])
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as bundle:
        summary = dict(manifest, mode="candidate", authority="none", signable=False, status="PASS",
                       candidate_convergence_verified=True)
        summary["migration_run_context_locator"] = cert["migration_run_context_locator"]
        for key in ("runner_binary_digest", "seccomp_profile_digest"):
            summary[key] = cert["fixture_evidence"]["cases"][0]["runtime_readback"][key]
        if alter_summary:
            alter_summary(summary)
        bundle.writestr("etapa11_oci_summary.json", json.dumps(summary))
        bundle.writestr("wheel/smart_ads-1.whl", wheel)
    archive = data.getvalue()
    ci = dict(repository="aiconnai/smart-ads", workflow=".github/workflows/gov1-etapa11-oci.yml",
              event="push", head_branch="main", conclusion="success", run_id=1, run_attempt=1,
              artifact_id=2, head_sha=cert["source_commit_sha"], name="etapa11-oci-candidates",
              digest=_digest(archive), expired=False, created_at="2026-11-01T00:00:00Z",
              expires_at="2026-11-30T00:00:00Z")
    manifest["ci"] = copy.deepcopy(ci)
    pins["release"] = manifest
    return dict(evidence=evidence, pins=pins, ci=ci, archive=archive, wheel=wheel, at=AT, uncertainty_ms=0)


def test_release(packet):
    report = assess_release(**release_inputs(packet))
    assert report["status"] == "PASS"
    assert report["effect_authorized"] is False


@pytest.mark.parametrize("field", ["source_commit_sha", "build_run_id", "wheel_digest", "build_backend_digest",
                                   "schema_bundle_digest", "oci_image_digest"])
def test_wrong_identity(packet, field):
    args = release_inputs(packet)
    args["pins"]["release"][field] = "sha256:" + "9" * 64
    assert assess_release(**args)["status"] == "BLOCKED"


@pytest.mark.parametrize("field", ["archive", "wheel"])
def test_content(packet, field):
    args = release_inputs(packet)
    args[field] += b"wrong"
    assert assess_release(**args)["status"] == "BLOCKED"
    args[field] = None
    assert assess_release(**args)["status"] == "MISSING"


def test_ci(packet):
    args = release_inputs(packet)
    args["ci"]["run_id"] += 1
    assert assess_release(**args)["status"] == "BLOCKED"
    args["ci"]["expires_at"] = "2026-11-11T04:13:00Z"
    args["pins"]["release"]["ci"] = args["ci"]
    assert assess_release(**args)["status"] == "EXPIRED"
    args["ci"]["repository"] = "private-incorrect"
    assert assess_release(**args)["status"] == "BLOCKED"


def test_mixed_governance(packet):
    args = release_inputs(packet)
    args["evidence"]["gov1"]["build_run_id"] = "other"
    assert assess_release(**args)["status"] == "BLOCKED"


@pytest.mark.parametrize("field", ["migration_run_context_locator", "runner_binary_digest", "seccomp_profile_digest"])
@pytest.mark.parametrize("missing", [True, False])
def test_repinned_summary_must_match_signed_release(packet, field, missing):
    def alter(summary):
        if missing:
            del summary[field]
        elif field == "migration_run_context_locator":
            summary[field] = dict(summary[field], content_digest=_digest(b"other"))
        else:
            summary[field] = _digest(b"other")

    args = release_inputs(packet, alter_summary=alter)
    assert args["pins"]["release"]["ci"]["digest"] == _digest(args["archive"])
    assert assess_release(**args)["status"] == "BLOCKED"
