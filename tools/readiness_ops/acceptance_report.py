"""NON-PRODUCTION. Offline checklist, never a dispatch or target eligibility decision."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from smart_ads.contracts.jcs import loads_strict_json
from tools.readiness_ops import ceremony, ceremony_identity
from tools.readiness_ops.operational_host import HostContract
from tools.readiness_ops.release_admission import assess_admission

GROUPS = ("identity", "gate3_window", "provider_equivalence", "recovery", "integration")
OWNERS = {"release": "release", "provenance": "release", "d4": "trust", "inventory": "trust",
          "checkpoint": "operator", "ci": "release", **dict.fromkeys(GROUPS, "engineering"),
          "custody": "trust", "target": "operator", "providers": "measurement", "authorization": "approver"}


def _state(error):
    return "MISSING" if isinstance(error, (FileNotFoundError, KeyError)) else "BLOCKED"


def _json(path):
    return loads_strict_json(path.read_bytes())


def _coverage(proof, pin):
    raw = (Path(__file__).resolve().parents[1] / "ci" / "acceptance_cases.txt").read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    count = len(raw.splitlines())
    ceremony._require(count > 0 and pin["matrix_digest"] == digest)
    versions = {}
    for name in ("python_version", "pytest_version"):
        ceremony._require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", proof[name]))
        versions[name] = proof[name]
    return dict(schema="smart_ads/acceptance_ci/v2", matrix_digest=digest, required_cases=count,
                passed_cases=count, skipped_cases=0, **versions)


def _check_proof(raw, pin, sha, clock, *, current=False):
    """Independent receipt for the exact raw file from an authenticated, completed main run."""
    proof = loads_strict_json(raw)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    ceremony._require(re.fullmatch("[0-9a-f]{40}", sha) and digest == pin["digest"])
    for key in ("run_id", "run_attempt", "artifact_id"):
        ceremony._require(type(pin[key]) is int and pin[key] > 0)
    ceremony._require(pin["conclusion"] == "success" and pin["head_sha"] == sha)
    expected = dict(schema="smart_ads/acceptance_ci/v1", repository="aiconnai/smart-ads",
                    workflow=".github/workflows/runtime-postgres.yml", event="push", ref="refs/heads/main",
                    tested_sha=sha, synthetic=True, effect_authorized=False,
                    run_id=pin["run_id"], run_attempt=pin["run_attempt"], groups=list(GROUPS))
    coverage = {}
    if current or proof["schema"] == "smart_ads/acceptance_ci/v2":
        coverage = _coverage(proof, pin)
        expected.update(coverage)
    ceremony._require(ceremony.canonicalize_jcs(proof) == ceremony.canonicalize_jcs(expected))
    window = ceremony._Inventory({}, {}, **clock)
    ceremony._require(ceremony._us(pin["created_at"]) <= window.low)
    if ceremony._us(pin["expires_at"]) <= window.deadline:
        raise ceremony._Expired()
    return dict(digest=digest, run_id=pin["run_id"], run_attempt=pin["run_attempt"],
                artifact_id=pin["artifact_id"], expires_at=pin["expires_at"], **coverage)


def _ci(report, directory, pin_path, sha, clock):
    checks = report["checks"]
    try:
        raw = (directory / "acceptance.json").read_bytes()
        if pin_path is None:
            raise FileNotFoundError
        pin = _json(pin_path)
        if not sha:
            return
        report["ci"] = _check_proof(raw, pin, sha, clock)
        checks["ci"] = "PASS"
        checks.update(dict.fromkeys(GROUPS, "PASS"))
    except ceremony._Expired:
        checks["ci"] = "EXPIRED"
    except Exception as error:
        checks["ci"] = _state(error)


def _admission(report, directory, packet, pins):
    checks = report["checks"]
    try:
        args = dict(packet)
        for key in ("run", "artifact"):
            args.setdefault(key, None)
        admission = assess_admission(**args, pins=pins, archive=(directory / "artifact.zip").read_bytes(),
                                     wheel=(directory / "candidate.whl").read_bytes())
        checks.update(admission["checks"])
        if admission["status"] == "PASS":
            report.update(source_commit_sha=packet["ci"]["head_sha"], artifact_expires_at=packet["ci"]["expires_at"],
                          evidence_digest=admission["evidence_digest"], pins_digest=admission["pins_digest"])
            report["build_digest"] = ceremony_identity._digest(packet["evidence"]["cert7a"]["build_run_id"])
    except Exception as error:
        checks["release"] = _state(error)


def _inventory(report, packet, pins, clock):
    try:
        inv = ceremony.assess(packet["evidence"], pins, **clock)
        report["inventory"] = {k: v for k, v in inv["checks"].items() if k != "live_execution"}
        report["checks"]["inventory"] = inv["status"]
        for key in ("head", "state", "gate3", "candidate", "reference"):
            if inv["checks"]["d4" if key in ("head", "state") else
                             "gate3" if key == "gate3" else "authorizations"] == "PASS":
                end = packet["evidence"][key]["valid_until_utc"]
                ceremony._us(end)
                report["valid_until"][key] = end
    except Exception as error:
        report["checks"]["inventory"] = _state(error)


def _checkpoint(report, directory, packet, trust, pins, dependencies, **succession):
    try:
        data = _json(directory / "composition.json")
        contract = HostContract(**dict(trust["host"], journal=Path(trust["host"]["journal"])))
        deps = dependencies(data, trust)
        att = deps.clock.attestation
        ceremony._require(ceremony._us(packet["at"]) == ceremony._us(att.now_utc))
        ceremony._require(packet["uncertainty_ms"] == att.uncertainty_ms)
        result = ceremony_identity.inspect_checkpoint(contract, packet["evidence"], pins, deps, **succession)
        report["checks"]["checkpoint"] = result["status"]
        if result["status"] == "PASS":
            report.update({k: result[k] for k in ("ceremony_digest", "release_digest", "checkpoint_digest")})
            report["valid_until"]["clock"] = att.valid_until_utc
            return result["checkpoint"]
    except Exception as error:
        report["checks"]["checkpoint"] = _state(error)


def assess(directory, pins_path, pin_path, dependencies):
    checks = dict.fromkeys(OWNERS, "NOT_EVALUATED")
    result = dict(schema="smart_ads/readiness/v2", scope="offline_acceptance", checks=checks,
                  effect_authorized=False, dispatch_available=False, owners=OWNERS.copy(), valid_until={},
                  operational="NOT_EVALUATED", authorization="NOT_EVALUATED", status="BLOCKED")
    packet, pins, clock = {}, {}, {}
    try:
        packet = _json(directory / "packet.json")
        clock = dict(at=packet["at"], uncertainty_ms=packet["uncertainty_ms"])
        ceremony._Inventory({}, {}, **clock)
        result.update(clock)
        trust = _json(pins_path)
        pins = ceremony_identity.split_pins(trust)
        _admission(result, directory, packet, pins)
        _inventory(result, packet, pins, clock)
        _checkpoint(result, directory, packet, trust, pins, dependencies)
    except Exception as error:
        checks["release"] = _state(error)
    _ci(result, directory, pin_path, result.get("source_commit_sha"), clock)
    if all(checks[key] == "PASS" for key in ("release", "provenance", "d4", "inventory", "checkpoint", "ci")):
        result["status"] = "PASS"
    result["pending"] = [key for key, status in checks.items() if status != "PASS"]
    return result


def markdown(report):
    lines = ["# Aceitação offline 7B", "", "Sem autorização de leitura ou despacho.", "",
             "| Requisito | Estado | Responsável |", "| --- | --- | --- |"]
    for key, value in report["checks"].items():
        lines.append(f"| {key} | {value} | {OWNERS[key]} |")
    for section in ("inventory", "valid_until", "ci"):
        for key, value in report.get(section, {}).items():
            lines.append(f"\n**{section}.{key}** `{value}`")
    for key in ("schema", "status", "source_commit_sha", "at", "uncertainty_ms", "artifact_expires_at", "build_digest",
                "release_digest", "ceremony_digest", "checkpoint_digest", "evidence_digest", "pins_digest"):
        if key in report:
            lines.append(f"\n**{key}** `{report[key]}`")
    return "\n".join(lines)
