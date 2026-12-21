"""NON-PRODUCTION. Bind the offline provider comparison to the synthetic runner's release."""
from __future__ import annotations

from dataclasses import dataclass

from tools.readiness_ops import ceremony, operational_composition, provider_equivalence, readiness
from tools.readiness_ops.execution_host import OfflineHost
from tools.readiness_ops.release_admission import assess_admission


@dataclass(frozen=True, repr=False)
class ProviderSamples:
    candidate: dict
    reference: dict
    account_id: str
    campaigns: dict[str, str]


def _compare(executor, samples, gate):
    if type(executor) is not OfflineHost or executor.synthetic is not True:
        raise ValueError
    pair = executor.pair
    query = pair.candidate.bundle.admitted.canonical_query_contract
    if query.canonical_query_digest != gate["canonical_query_digest"] or pair.selection != ceremony._loc(gate):
        raise ValueError
    binding = pair.reference.executor._factory._binding
    batch = pair.candidate.executor._factory.batch
    if (batch is None or binding.provider_id_to_resource_ref != samples.campaigns
            or binding.account_id != samples.account_id or binding.currency != query.currency):
        raise ValueError
    return provider_equivalence.assess_pair(
        query=query, profiles=pair.tolerance_profiles, gate3=pair.selection, run=pair.run, scope=pair.scope,
        ids=samples.campaigns, account_id=samples.account_id, version=gate["selected_meta_api_version"],
        candidate=samples.candidate, reference=samples.reference, batch=batch,
    )


def _composition(inputs, contract, dependencies, admission):
    result = operational_composition.assess(contract, inputs["evidence"], inputs["pins"], dependencies)
    if (result["status"] != "PASS" or result["dispatch_available"] is not False
            or result["effect_authorized"] is not False
            or ceremony._us(result["at"]) != ceremony._us(admission["at"])
            or any(result[k] != admission[k] for k in ("uncertainty_ms", "pins_digest", "evidence_digest"))):
        raise ValueError
    return result["composition_digest"]


def rehearse(*, inputs, contract, dependencies, executor, samples: ProviderSamples, continuity_dir, rehearsal):
    """Use trusted injected fixtures only. No call to run(), reserve or publish."""
    stage = "admission"
    checks = dict.fromkeys(("admission", "composition", "equivalence", "simulation"), "NOT_EVALUATED")
    report = dict(schema="smart_ads/integrated_rehearsal/v1", status="BLOCKED", checks=checks,
                  effect_authorized=False, operational="NOT_EVALUATED", authorization="NOT_EVALUATED")
    try:
        admission = assess_admission(**inputs)
        checks[stage] = admission["status"]
        if admission["status"] != "PASS" or admission["effect_authorized"] is not False:
            return report
        stage = "composition"
        report["composition_digest"] = _composition(inputs, contract, dependencies, admission)
        checks[stage] = "PASS"
        stage = "equivalence"
        pair = _compare(executor, samples, inputs["evidence"]["gate3"])
        if pair["status"] != "PASS" or pair["effect_authorized"] is not False:
            raise ValueError
        checks[stage] = "PASS"
        stage = "simulation"
        release = {k: v for k, v in inputs.items() if k not in ("run", "artifact")}
        result = readiness.assess(**release, contract=contract, executor=executor,
                                  continuity_dir=continuity_dir, rehearsal=rehearsal)
        if result["status"] != "PASS" or result["effect_authorized"] is not False:
            raise ValueError
        for key in ("pins_digest", "evidence_digest"):
            if result[key] != admission[key]:
                raise ValueError
            report[key] = result[key]
        report.update(status="PASS", canonical_query_digest=pair["canonical_query_digest"],
                      restart_ms=result["restart_ms"], recovery_ms=result["recovery_ms"])
        checks[stage] = "PASS"
    except Exception:
        checks[stage] = "BLOCKED"
    return report
