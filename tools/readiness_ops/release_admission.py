"""NON-PRODUCTION. Verify offline provenance and the independently admitted final chain."""
from __future__ import annotations

from smart_ads.contracts import canonicalize_jcs
from tools.readiness_ops.ceremony import _Expired, _Inventory, _Missing, _require, _required, _us
from tools.readiness_ops.release_manifest import assess_release


def _positive(value: int) -> int:
    _require(type(value) is int and value > 0)
    return value


def _provenance(run: dict, artifact: dict, ci: dict, pins: dict, inv: _Inventory, size: int) -> None:
    """Compare authenticated REST observations with separate, reviewed identities."""
    identity = _required(pins, "github")
    repo = _positive(identity["repository_id"])
    workflow = _positive(identity["workflow_id"])
    _require(_positive(run["workflow_id"]) == workflow and run["status"] == "completed")
    for key in ("repository", "head_repository"):
        _require(_positive(run[key]["id"]) == repo and run[key]["full_name"] == ci["repository"])
    link = artifact["workflow_run"]
    _require(_positive(link["repository_id"]) == repo == _positive(link["head_repository_id"]))
    _require(_positive(link["id"]) == _positive(run["id"]))
    _require(link["head_sha"] == run["head_sha"] and link["head_branch"] == run["head_branch"])
    _require(_positive(artifact["size_in_bytes"]) == size)
    observed = dict(repository=run["repository"]["full_name"], workflow=run["path"],
                    run_id=run["id"], run_attempt=run["run_attempt"], artifact_id=artifact["id"])
    observed.update({k: run[k] for k in ("event", "head_sha", "head_branch", "conclusion")})
    observed.update({k: artifact[k] for k in ("name", "digest", "created_at", "expires_at", "expired")})
    _require(canonicalize_jcs(observed) == canonicalize_jcs(ci))
    # An artifact from a previous attempt can still share run ID, commit and branch.
    _require(_us(run["run_started_at"]) <= _us(artifact["created_at"]) <= _us(run["updated_at"]) <= inv.low)


def assess_admission(*, evidence: dict, pins: dict, at: str, uncertainty_ms: int,
                     archive: bytes, wheel: bytes, ci: dict, run: dict, artifact: dict) -> dict:
    """Check final signed evidence, without issuing it or requesting Gate 3."""
    checks = dict(release="NOT_EVALUATED", provenance="NOT_EVALUATED", d4="NOT_EVALUATED")
    result = dict(scope="offline_admission", checks=checks, status="BLOCKED", effect_authorized=False)
    stage = "release"
    try:
        release = assess_release(evidence, pins, at=at, uncertainty_ms=uncertainty_ms,
                                 archive=archive, wheel=wheel, ci=ci)
        checks[stage] = result["status"] = release["status"]
        if release["status"] != "PASS":
            return result
        result.update(at=at, uncertainty_ms=uncertainty_ms, pins_digest=release["pins_digest"],
                      evidence_digest=release["evidence_digest"])
        inv = _Inventory(evidence, pins, at, uncertainty_ms)
        stage = "provenance"
        if run is None or artifact is None:
            raise _Missing()
        _provenance(run, artifact, ci, pins, inv, len(archive))
        checks[stage] = "PASS"
        stage = "d4"
        inv.d4()
        checks[stage] = "PASS"
    except _Missing:
        checks[stage] = result["status"] = "MISSING"
    except _Expired:
        checks[stage] = result["status"] = "EXPIRED"
    except Exception:
        checks[stage] = result["status"] = "BLOCKED"
    return result
