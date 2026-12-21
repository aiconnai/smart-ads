"""One offline diagnosis. Never dispatch, reserve, publish or consume an authorization."""
from __future__ import annotations

from pathlib import Path

from tools.readiness_ops import ceremony, operational_host, release_manifest
from tools.readiness_ops.execution_host import OfflineHost
from tools.runtime_host.continuity_rehearsal import run_rehearsal


def _overlap(a: Path, b: Path) -> bool:
    a, b = a.resolve(strict=True), b.resolve(strict=True)
    return a.samefile(b) or a in b.parents or b in a.parents


def assess(*, evidence: dict, pins: dict, at: str, uncertainty_ms: int,
           wheel: bytes | None, archive: bytes | None, ci: dict | None,
           contract: operational_host.HostContract | None, executor: OfflineHost | None,
           continuity_dir: Path | None) -> dict:
    """Run in a standalone process with disposable fixtures and independent pins."""
    checks = dict(release="NOT_EVALUATED", inventory="NOT_EVALUATED",
                  contract="NOT_EVALUATED", executor="NOT_EVALUATED", continuity="NOT_EVALUATED")
    report = dict(scope="offline_rehearsal", effect_authorized=False, status="BLOCKED",
                  checks=checks, live_execution="NOT_EVALUATED", operational_targets="NOT_EVALUATED")
    clock = dict(at=at, uncertainty_ms=uncertainty_ms)
    stage = "release"
    try:
        release = release_manifest.assess_release(evidence, pins, **clock, wheel=wheel, archive=archive, ci=ci)
        if release["effect_authorized"] is not False:
            raise ValueError
        checks[stage] = release["status"]
        if release["status"] != "PASS":
            return report
        stage = "inventory"
        inventory = ceremony.assess(evidence, pins, **clock)
        identity = {k: inventory[k] for k in ("evidence_digest", "pins_digest")}
        if inventory["effect_authorized"] is not False or any(release[k] != v for k, v in identity.items()):
            raise ValueError
        report.update(identity, **clock)
        report["inventory_checks"] = inventory["checks"]
        checks[stage] = inventory["status"]
        if checks[stage] != "PASS":
            return report
        stage = "contract"
        if contract is None:
            checks[stage] = "MISSING"
            return report
        host = operational_host.assess(contract, evidence, pins, **clock)
        if (host["status"] != "PASS" or host["effect_authorized"] is not False
                or any(host[k] != v for k, v in identity.items())):
            raise ValueError
        checks[stage] = "PASS"
        stage = "executor"
        if executor is None:
            checks[stage] = "MISSING"
            return report
        if (type(executor) is not OfflineHost or executor.synthetic is not True
                or executor.instant() != (at, uncertainty_ms)
                or executor.evidence_digest != identity["evidence_digest"]
                or executor.pins_digest != identity["pins_digest"]
                or executor.pair.run.content_digest != contract.run_digest
                or _overlap(executor.journal, contract.journal)
                or executor.runner().simulate().status != "ready"):
            raise ValueError
        checks[stage] = "PASS"
        stage = "continuity"
        if continuity_dir is None:
            checks[stage] = "MISSING"
            return report
        if _overlap(continuity_dir, executor.journal) or _overlap(continuity_dir, contract.journal):
            raise ValueError
        outcome = run_rehearsal(continuity_dir)
        if (outcome["status"] != "PASS" or outcome["synthetic"] is not True
                or outcome["effect_authorized"] is not False
                or outcome["operational_targets"] != "NOT_EVALUATED"):
            raise ValueError
        report["restart_ms"] = outcome["restart_ms"]
        report["recovery_ms"] = outcome["recovery_ms"]
        checks[stage] = "PASS"
        report["status"] = "PASS"
    except Exception:
        checks[stage] = "BLOCKED"
    return report
