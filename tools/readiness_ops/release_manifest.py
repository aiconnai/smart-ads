"""Offline release identity only. No network, reservation or authorization."""
from __future__ import annotations

import hashlib
import io
import re
import zipfile

from smart_ads.contracts import canonicalize_jcs
from smart_ads.contracts.jcs import loads_strict_json
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from tools.readiness_ops.ceremony import _Inventory, _Expired, _Missing, _require, _required, _us


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _verify(inv: _Inventory, ci: dict, archive: bytes, wheel: bytes) -> None:
    inv.registry()
    inv.release()
    manifest = _required(inv.pins, "release")
    cert = inv.docs["cert7a"]
    for key in ("source_commit_sha", "build_run_id", "wheel_digest",
                "build_backend_digest", "schema_bundle_digest"):
        _require(_required(manifest, key) == cert[key])
    _require(manifest["schema_bundle_digest"] == compute_schema_bundle_digest())
    image = _required(manifest, "oci_image_digest")
    _require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) is not None)
    cases = cert["fixture_evidence"]["cases"]
    _require(bool(cases) and all(c["runtime_readback"]["oci_image_digest"] == image for c in cases))

    # The independently approved manifest pins the exact CI run AND archive.
    _require(_required(manifest, "version") == "smart_ads/release/v1")
    _require(canonicalize_jcs(_required(manifest, "ci")) == canonicalize_jcs(ci))
    for key in ("run_id", "run_attempt", "artifact_id"):
        _require(type(ci[key]) is int and ci[key] > 0)
    _require(ci["repository"] == "aiconnai/smart-ads" and ci["head_sha"] == cert["source_commit_sha"])
    _require(ci["workflow"] == ".github/workflows/gov1-etapa11-oci.yml")
    _require(ci["event"] == "push" and ci["head_branch"] == "main" and ci["conclusion"] == "success")
    _require(ci["name"] == "etapa11-oci-candidates")
    _require(_us(ci["created_at"]) <= inv.low)
    if ci["expired"] is True or _us(ci["expires_at"]) <= inv.deadline:
        raise _Expired()
    _require(ci["expired"] is False)
    _require(_digest(archive) == ci["digest"] and _digest(wheel) == cert["wheel_digest"])
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        summaries = [m for m in bundle.infolist() if m.filename == "etapa11_oci_summary.json"]
        _require(len(summaries) == 1 and summaries[0].file_size <= 1024 * 1024)
        summary = loads_strict_json(bundle.read(summaries[0]))
        _require(summary["status"] == "PASS" and summary["candidate_convergence_verified"] is True)
        _require(summary["mode"] == "candidate" and summary["authority"] == "none" and summary["signable"] is False)
        for key in ("source_commit_sha", "build_run_id", "wheel_digest", "build_backend_digest",
                    "schema_bundle_digest", "oci_image_digest"):
            _require(summary[key] == manifest[key])
        _require(summary["migration_run_context_locator"] == cert["migration_run_context_locator"])
        for key in ("runner_binary_digest", "seccomp_profile_digest"):
            _require(all(case["runtime_readback"][key] == summary[key] for case in cases))
        members = [m for m in bundle.infolist() if m.filename.endswith(".whl")]
        _require(len(members) == 1 and re.fullmatch(r"wheel/[\w.+-]+\.whl", members[0].filename) is not None)
        _require(members[0].file_size == len(wheel))
        with bundle.open(members[0]) as stream:
            _require(stream.read(len(wheel) + 1) == wheel)


def assess_release(evidence: dict, pins: dict, *, at: str, uncertainty_ms: int,
                   wheel: bytes, archive: bytes, ci: dict) -> dict:
    """Compare reviewed pins with signed evidence and downloaded artifact bytes."""
    result = dict(scope="offline_release", effect_authorized=False, status="BLOCKED")
    try:
        inv = _Inventory(evidence, pins, at, uncertainty_ms)
        result.update(at=at, uncertainty_ms=uncertainty_ms,
                      pins_digest=_digest(canonicalize_jcs(pins)),
                      evidence_digest=_digest(canonicalize_jcs(evidence)))
        if wheel is None or archive is None or ci is None:
            raise _Missing()
        _verify(inv, ci, archive, wheel)
        result["status"] = "PASS"
    except _Missing:
        result["status"] = "MISSING"
    except _Expired:
        result["status"] = "EXPIRED"
    except Exception:
        # Malformed packets and archive errors remain blocked without leaking details.
        pass
    return result
