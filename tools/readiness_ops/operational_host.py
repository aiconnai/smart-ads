"""NON-PRODUCTION read-only single-writer contract for a future 7B host. No live composition."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from smart_ads.contracts.effects import AuthorizationReceipt
from tools.governance.journal_fs import _exclusive, _snapshot, checkpoint_digest, is_fresh, has_only_runner_entries
from tools.readiness_ops import ceremony
from tools.readiness_ops.certification_runner import CertificationRunner


@dataclass(frozen=True, slots=True)
class HostContract:
    journal: Path
    run_digest: str
    checkpoint_digest: str
    candidate_target: str
    reference_target: str
    persistent: bool = False
    fenced: bool = False
    supervised: bool = False


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("host contract refused")


def assess(config: HostContract, evidence: dict, pins: dict, *, at: str, uncertainty_ms: int) -> dict:
    """Diagnose a fresh start only. Previous intent always requires separate recovery."""
    return _inspect(config, evidence, pins, at=at, uncertainty_ms=uncertainty_ms, replacement=False)


def _inspect(config: HostContract, evidence: dict, pins: dict, *, at: str, uncertainty_ms: int,
             replacement: bool) -> dict:
    result = {"scope": "operational_contract", "status": "BLOCKED", "effect_authorized": False,
              "journal_state": "not_evaluated"}
    try:
        _require(type(config) is HostContract)
        _require(config.persistent is True and config.fenced is True and config.supervised is True)
        inventory = ceremony.assess(evidence, pins, at=at, uncertainty_ms=uncertainty_ms)
        _require(inventory["status"] == "PASS" and inventory["effect_authorized"] is False)
        for side, target in (("candidate", config.candidate_target), ("reference", config.reference_target)):
            auth = AuthorizationReceipt.from_dict(evidence[side], require_signed=True)
            _require(auth.subject.provider_target_ref == target)
            _require(auth.migration_run_context_locator.content_digest == config.run_digest)
        runner = CertificationRunner(config.journal, config.run_digest)
        with _exclusive(config.journal, config.run_digest) as directory:
            result["journal_state"] = runner.status().status
            if replacement:
                saved = runner._read("inventory", "evidence", "pins")
                _require(saved is not None and all(
                    saved[key] == inventory[key + "_digest"].removeprefix("sha256:")
                    for key in ("evidence", "pins")
                ))
                _require(has_only_runner_entries(directory, config.run_digest))
                _require(result["journal_state"] in {"sealed", "publication_in_doubt", "recorded"})
            else:
                _require(result["journal_state"] == "new" and is_fresh(directory))
            _require(_snapshot(directory, config.run_digest) == config.checkpoint_digest)
        return dict(result, status="PASS", evidence_digest=inventory["evidence_digest"],
                    pins_digest=inventory["pins_digest"])
    except Exception:
        return result
