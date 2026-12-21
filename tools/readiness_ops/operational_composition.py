"""NON-PRODUCTION. Compose a diagnostic only. No transport or credential handle escapes."""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from smart_ads.contracts import canonicalize_jcs
from smart_ads.ports.cell_runtime import ResolvedClockState
from tools.readiness_ops import operational_host as host
from tools.readiness_ops.meta_reference_harness import MetaReferenceConfig
from tools.readiness_ops.pipeboard_transport import PipeboardTransportConfig


@dataclass(frozen=True, slots=True)
class Composition:
    candidate: PipeboardTransportConfig
    reference: MetaReferenceConfig
    clock: ResolvedClockState
    candidate_credential_ref: str
    reference_credential_ref: str
    expected_digest: str


def _binding(candidate, reference, clock, candidate_credential_ref, reference_credential_ref,
                       *, run_digest, candidate_target, reference_target):
    """Independent enrollment only. Bind even non-default transport limits."""
    config = asdict(candidate)
    config["connect_timeout_seconds"] = str(config["connect_timeout_seconds"])
    body = dict(run=run_digest, candidate_target=candidate_target, reference_target=reference_target,
                candidate=config, reference=asdict(reference),
                clock_limit=clock.configured_max_uncertainty_ms,
                candidate_slot=candidate_credential_ref, reference_slot=reference_credential_ref)
    return body


def composition_digest(candidate, reference, clock, candidate_credential_ref, reference_credential_ref,
                       *, run_digest, candidate_target, reference_target):
    body = _binding(candidate, reference, clock, candidate_credential_ref, reference_credential_ref,
                    run_digest=run_digest, candidate_target=candidate_target, reference_target=reference_target)
    body["clock"] = clock.locator.to_dict()
    return "sha256:" + hashlib.sha256(canonicalize_jcs(body)).hexdigest()


def _compose(contract, deps: Composition, gate: dict):
    host._require(type(deps) is Composition)
    a, b, clock = deps.candidate, deps.reference, deps.clock
    host._require(type(a) is PipeboardTransportConfig and type(b) is MetaReferenceConfig)
    host._require(type(clock) is ResolvedClockState)
    slots = (deps.candidate_credential_ref, deps.reference_credential_ref)
    host._require(all(type(slot) is str and re.fullmatch(r"slot:[a-z0-9_-]{1,64}", slot) for slot in slots))
    host._require(slots[0] != slots[1])
    host._require(composition_digest(a, b, clock, *slots, run_digest=contract.run_digest,
                                    candidate_target=contract.candidate_target,
                                    reference_target=contract.reference_target) == deps.expected_digest)
    host._require(not a.allow_insecure_loopback_http and not b.allow_insecure_loopback_http)
    host._require(math.isfinite(a.connect_timeout_seconds))
    host._require(urlsplit(a.base_url).hostname.rstrip(".") != urlsplit(b.base_url).hostname.rstrip("."))
    host._require(a.driver_contract_digest == gate["candidate_driver_contract_digest"])
    host._require(b.selected_meta_api_version == gate["selected_meta_api_version"])
    att = clock.attestation
    host._require(att.integrity is not None and att.integrity.is_signed)
    att.verify_freshness(configured_max_uncertainty_ms=clock.configured_max_uncertainty_ms)
    return att


def assess(contract: host.HostContract, evidence: dict, pins: dict, dependencies: Composition,
           *, replacement: bool = False) -> dict:
    """Compose an inspection from trusted local dependencies and a previously verified clock sample."""
    report = dict(scope="composition_inspection", status="BLOCKED", effect_authorized=False,
                  dispatch_available=False, journal_state="not_evaluated", availability="NOT_EVALUATED")
    try:
        host._require(type(replacement) is bool)
        att = _compose(contract, dependencies, evidence["gate3"])
        result = host._inspect(contract, evidence, pins, at=att.now_utc,
                               uncertainty_ms=att.uncertainty_ms, replacement=replacement)
        report["journal_state"] = result["journal_state"]
        if result["status"] == "PASS":
            report.update(status="PASS", mode="replacement_inspection" if replacement else "fresh_inspection",
                          evidence_digest=result["evidence_digest"], pins_digest=result["pins_digest"],
                          composition_digest=dependencies.expected_digest, at=att.now_utc,
                          uncertainty_ms=att.uncertainty_ms)
    except Exception:
        pass
    return report
