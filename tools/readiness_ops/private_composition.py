"""NON-PRODUCTION. Offline inspection of a private composition. It never builds a transport or activates anything.

``inspect`` binds the Pipeboard candidate and Meta reference descriptors to the composition registered by the
custodian, to the v3 decision and to the contract of ``private_contract``, which stays authoritative. It reads no
file, environment, clock, credential or network. See ``PRIVATE_COMPOSITION.md``.
"""
from __future__ import annotations

import re
from typing import Any, Final

from tools.readiness_ops import private_contract as pc
from tools.readiness_ops.ceremony import _require
from tools.readiness_ops.ceremony_identity import _digest

SCHEMA: Final[str] = "smart_ads/private_composition/v1"
REPORT: Final[str] = "smart_ads/private_composition_report/v1"
# Reserved names that never resolve. A reachable destination needs a new reviewed release.
DESTINATIONS: Final[dict[str, str]] = {
    "candidate": "https://candidate.invalid", "reference": "https://reference.invalid",
}
# No free text, so a secret cannot travel as a slot name. The number allows replacing a revoked slot.
_SLOTS: Final[dict[str, str]] = {side: f"slot:synthetic-{side}(-[0-9]{{1,3}})?" for side in pc.PROVIDERS}
# Per side: the descriptor's own field, its format and the Gate 3 fact it must equal.
_PINNED: Final[dict[str, tuple[str, str, str]]] = {
    "candidate": ("driver_contract_digest", "sha256:[0-9a-f]{64}", "candidate_driver_contract_digest"),
    "reference": ("selected_meta_api_version", r"v[0-9]{1,3}(\.[0-9]{1,3})?", "selected_meta_api_version"),
}
ACTIONS: Final[dict[str, str]] = {
    "preparation": "Tratar os bloqueios indicados em private.next_actions",
    "profile": "Conferir descritores, destinos reservados, slots sintéticos e fatos do Gate 3",
    "binding": "Refazer os transportes do contrato a partir dos descritores aprovados",
    "registration": "Obter do custodiante o digest registrado para este SHA, escopo e ambiente",
}


def _entries(descriptors: dict, credential_refs: dict) -> dict[str, dict[str, str]]:
    """Contract transports of the closed synthetic profile. Anything outside it is refused."""
    _require(set(descriptors) == set(credential_refs) == set(pc.PROVIDERS))
    entries = {}
    for side, (field, pattern, _) in _PINNED.items():
        descriptor, slot = descriptors[side], credential_refs[side]
        _require(set(descriptor) == {"provider", "base_url", field})
        _require(descriptor["base_url"] == DESTINATIONS[side])
        _require(re.fullmatch(pattern, descriptor[field]) is not None)
        _require(re.fullmatch(_SLOTS[side], slot) is not None)
        entries[side] = pc.transport_entry(side, descriptor, slot)  # Also refuses the wrong provider.
    return entries


def composition_digest(subject: dict, descriptors: dict, credential_refs: dict) -> str:
    """Custodian enrollment only. ``subject`` comes from ``private_contract.bind``."""
    pc._valid_subject(subject)
    return _digest({"$schema": SCHEMA, "subject": subject, "transports": _entries(descriptors, credential_refs)})


def _checks(contract: Any, evidence: Any, subject: Any, descriptors: Any, registered_digest: Any) -> dict[str, str]:
    """Each step depends on the previous one, so a refusal leaves the following ones blocked."""
    checks = dict.fromkeys(("profile", "binding", "registration"), "BLOCKED")
    try:
        slots = {side: contract["transports"][side]["credential_ref"] for side in pc.PROVIDERS}
        entries = _entries(descriptors, slots)
        _require(all(descriptors[side][field] == evidence["gate3"][fact]
                     for side, (field, _, fact) in _PINNED.items()))
        checks["profile"] = "PASS"
        _require(_digest(contract["transports"]) == _digest(entries))
        checks["binding"] = "PASS"
        _require(type(registered_digest) is str and re.fullmatch(pc._SHA, registered_digest) is not None)
        _require(composition_digest(subject, descriptors, slots) == registered_digest)
        checks["registration"] = "PASS"
    except Exception:  # Never expose the refused value.
        pass
    return checks


def inspect(contract: Any, reference: Any, retained: Any, *, decision_report: Any, evidence: Any,
            environment_ref: str, descriptors: Any, registered_digest: str, at: str, uncertainty_ms: int) -> dict:
    """Report whether the composition is coherent. Activation is always denied, even when every check passes.

    ``decision_report`` is the v3 decision the caller has just recomputed. ``reference``, ``retained`` and
    ``registered_digest`` come from the custodian, never from the package.
    """
    contract, evidence, decision_report, descriptors = map(
        pc._captured, (contract, evidence, decision_report, descriptors))
    try:
        _require(decision_report["at"] == at and type(decision_report["uncertainty_ms"]) is int)
        _require(decision_report["uncertainty_ms"] == uncertainty_ms)
        subject = pc.bind(decision_report, evidence, environment_ref)
    except Exception:
        subject = None
    private = pc.assess(contract, reference, retained, subject, at=at, uncertainty_ms=uncertainty_ms)
    checks = {"preparation": private["preparation"],
              **_checks(contract, evidence, subject, descriptors, registered_digest)}
    blockers = [name for name, state in checks.items() if state != "PASS"]
    result = dict(schema=REPORT, scope="offline_composition_inspection", checks=checks,
                  composition="BLOCKED" if blockers else "PASS", blockers=blockers,
                  next_actions={name: ACTIONS[name] for name in blockers}, private=private, status="BLOCKED",
                  operational="BLOCKED", activation="DENIED", authorization="NOT_GRANTED",
                  dispatch_available=False, effect_authorized=False)
    if "at" in private:
        result.update(at=private["at"], uncertainty_ms=private["uncertainty_ms"])
    if not blockers:
        slots = {side: contract["transports"][side]["credential_ref"] for side in pc.PROVIDERS}
        result["composition_digest"] = composition_digest(subject, descriptors, slots)
    return result
