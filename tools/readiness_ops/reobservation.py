"""NON-PRODUCTION. Authenticated later observation of a custody head, without moving it."""
from __future__ import annotations

from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, canonicalize_jcs, loads_strict_json
from tools.governance.journal_fs import _exclusive, journal_members
from tools.readiness_ops import ceremony, ceremony_identity as identity, custody
from tools.readiness_ops import operational_composition as composition


def _authenticate(evidence, pins, attestation):
    """Verify the clock signature and grant under the pinned registry. A signed shape is not enough."""
    inventory = ceremony._Inventory(evidence, pins, attestation.now_utc, attestation.uncertainty_ms)
    inventory.registry()
    inventory.signed(attestation.to_dict(), ADR_P1_DOMAIN_PREFIXES[attestation.SCHEMA], "clock", "sign",
                     attestation.issued_at_utc)


def _floor(head, head_digest, previous, trusted_previous_digest):
    ceremony._require((previous is None) == (trusted_previous_digest is None))
    if previous is None:
        return head
    saved = loads_strict_json(canonicalize_jcs(previous))
    ceremony._require(saved["schema"] == identity._OBSERVATION)
    ceremony._require(identity._digest(saved) == trusted_previous_digest and saved["head_digest"] == head_digest)
    return saved


def _observe(contract, evidence, pins, dependencies, head):
    """Require the same phase, scope and journal bytes that the head recorded."""
    report = composition.assess(contract, evidence, pins, dependencies, replacement=head["stage"] != "new")
    ceremony._require(report["status"] == "PASS" and report["effect_authorized"] is False)
    ceremony._require(report["journal_state"] == head["stage"])
    _authenticate(evidence, pins, dependencies.clock.attestation)
    scope = identity._identity(contract, evidence, dependencies, report)
    ceremony._require(all(head[key] == value for key, value in scope.items()))
    with _exclusive(contract.journal, contract.run_digest) as directory:
        members = journal_members(directory)
    ceremony._require(members == head["members"])
    ceremony._require(identity._digest(dict(run=contract.run_digest, files=members)) == head["snapshot"])
    instant = ceremony._us(report["at"])
    return dict(scope, instant_us=instant, lower_us=instant - report["uncertainty_ms"] * 1000,
                composition_digest=report["composition_digest"])


def reobserve(contract, evidence, pins, dependencies, *, head, trusted_head_digest, trusted_checkpoint_digest,
              previous=None, trusted_previous_digest=None):
    """Return a new observation bound to an unchanged head. The head stays the checkpoint of record.

    ``previous`` is the last observation of this head, if any, with its independently kept digest.
    """
    result = dict(status="BLOCKED", effect_authorized=False, dispatch_available=False)
    try:
        ceremony._require("host" not in pins and "composition_digest" not in pins)
        saved = custody._validated(head, trusted_head_digest)
        ceremony._require(trusted_checkpoint_digest == contract.checkpoint_digest == saved["snapshot"])
        floor = _floor(saved, trusted_head_digest, previous, trusted_previous_digest)
        current = _observe(contract, evidence, pins, dependencies, saved)
        ceremony._require(current["instant_us"] > floor["instant_us"] and current["lower_us"] >= floor["lower_us"])
        attestation = dependencies.clock.attestation.to_dict()
        observation = dict(current, schema=identity._OBSERVATION, head_digest=trusted_head_digest,
                           sequence=saved["sequence"], stage=saved["stage"], snapshot=saved["snapshot"],
                           previous_observation=trusted_previous_digest,
                           clock_digest=ceremony._loc(attestation).content_digest)
        result.update(status="PASS", checkpoint_digest=trusted_head_digest, observation=observation,
                      observation_digest=identity._digest(observation))
    except Exception:
        pass
    return result
