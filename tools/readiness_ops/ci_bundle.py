"""NON-PRODUCTION. Offline join of separately authenticated OCI and PostgreSQL evidence."""
from pathlib import Path

from tools.governance.release_archive import read_acceptance
from tools.readiness_ops import acceptance_report, ceremony, ceremony_identity
from tools.readiness_ops.release_admission import _provenance, assess_admission
from tools.readiness_ops.release_manifest import _digest


def _postgres(directory, packet, pins, pin):
    ci = packet["ci"]
    clock = dict(at=packet["at"], uncertainty_ms=packet["uncertainty_ms"])
    archive = (directory / "acceptance.zip").read_bytes()
    raw = (directory / "acceptance.json").read_bytes()
    run = acceptance_report._json(directory / "postgres-run.json")
    artifact = acceptance_report._json(directory / "postgres-artifact.json")
    ceremony._require(_digest(archive) == pin["archive_digest"])
    ceremony._require(read_acceptance(archive) == raw)
    receipt = acceptance_report._check_proof(raw, pin, ci["head_sha"], clock, current=True)
    if artifact["expired"] is True:
        raise ceremony._Expired()
    ceremony._require(pin["workflow_id"] != pins["github"]["workflow_id"])
    for key in ("run_id", "artifact_id"):
        ceremony._require(pin[key] != ci[key])
    expected = dict(repository=ci["repository"], workflow=".github/workflows/runtime-postgres.yml",
                    event="push", head_sha=ci["head_sha"], head_branch="main", conclusion="success",
                    name=f"acceptance-7b-{pin['run_id']}-{pin['run_attempt']}", expired=False,
                    digest=pin["archive_digest"], created_at=pin["created_at"], expires_at=pin["expires_at"],
                    run_id=pin["run_id"], run_attempt=pin["run_attempt"], artifact_id=pin["artifact_id"])
    identity = dict(repository_id=pins["github"]["repository_id"], workflow_id=pin["workflow_id"])
    _provenance(run, artifact, expected, dict(github=identity), ceremony._Inventory({}, {}, **clock), len(archive))
    return receipt


def assess(directory: Path, pins_path: Path, pin_path: Path | None) -> dict:
    checks = dict(admission="NOT_EVALUATED", postgres="NOT_EVALUATED")
    result = dict(scope="offline_ci_bundle", status="BLOCKED", effect_authorized=False, checks=checks)
    stage = "admission"
    try:
        packet = acceptance_report._json(directory / "packet.json")
        pins = ceremony_identity.split_pins(acceptance_report._json(pins_path))
        admission = assess_admission(**packet, pins=pins, archive=(directory / "artifact.zip").read_bytes(),
                                     wheel=(directory / "candidate.whl").read_bytes())
        if admission["status"] != "PASS":
            checks[stage] = result["status"] = admission["status"]
            return result
        checks[stage] = "PASS"
        stage = "postgres"
        if pin_path is None:
            raise FileNotFoundError
        receipt = _postgres(directory, packet, pins, acceptance_report._json(pin_path))
        ci = packet["ci"]
        result.update(source_commit_sha=ci["head_sha"], postgres=receipt,
                      valid_until=dict(oci=ci["expires_at"], postgres=receipt["expires_at"]))
        checks[stage] = result["status"] = "PASS"
    except ceremony._Expired:
        checks[stage] = result["status"] = "EXPIRED"
    except (KeyError, FileNotFoundError, ceremony._Missing):
        checks[stage] = result["status"] = "MISSING"
    except Exception:
        checks[stage] = "BLOCKED"
    return result
