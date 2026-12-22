"""NON-PRODUCTION. Verify a checkpoint successor against independently retained anchors."""
from __future__ import annotations

import hashlib

from smart_ads.contracts import canonicalize_jcs
from tools.governance.journal_fs import _exclusive, journal_members
from tools.readiness_ops import ceremony, operational_composition as composition

_SCHEMA = "smart_ads/ceremony_checkpoint/v1"
_STATES = ("new", "sealed", "publication_in_doubt", "recorded")
_OBSERVATION = "smart_ads/ceremony_observation/v1"


def split_pins(pins: dict) -> dict:
    """Enrollment only. All unknown and future pins stay bound to the ceremony."""
    return {k: v for k, v in pins.items() if k not in ("host", "composition_digest")}


def _digest(data):
    return "sha256:" + hashlib.sha256(canonicalize_jcs(data)).hexdigest()


def _identity(contract, evidence, deps, inspection):
    release = _digest({key: ceremony._loc(evidence[key]).to_dict() for key in ("cert7a", "gov1")})
    binding = composition._binding(
        deps.candidate, deps.reference, deps.clock, deps.candidate_credential_ref, deps.reference_credential_ref,
        run_digest=contract.run_digest, candidate_target=contract.candidate_target,
        reference_target=contract.reference_target,
    )
    return dict(release_digest=release, ceremony_digest=_digest(dict(
        release=release, binding=binding, evidence=inspection["evidence_digest"], pins=inspection["pins_digest"],
    )))


def _successor(previous, trusted, current):
    ceremony._require(previous["schema"] == _SCHEMA and _digest(previous) == trusted)
    ceremony._require(previous["ceremony_digest"] == current["ceremony_digest"])
    ceremony._require(previous["release_digest"] == current["release_digest"])
    ceremony._require(type(previous["sequence"]) is int and previous["sequence"] > 0)
    ceremony._require(_STATES.index(previous["stage"]) < _STATES.index(current["stage"]))
    ceremony._require(current["lower_us"] >= previous["lower_us"])
    ceremony._require(current["instant_us"] >= previous["instant_us"])
    ceremony._require(previous["members"].items() <= current["members"].items())
    current.update(sequence=previous["sequence"] + 1, predecessor=trusted)


def inspect_checkpoint(contract, evidence, pins, dependencies, *, previous=None,
                       trusted_previous_digest=None, trusted_checkpoint_digest=None):
    """An offline consistency check, never a substitute for the external head or a live clock."""
    result = dict(status="BLOCKED", effect_authorized=False, dispatch_available=False)
    try:
        ceremony._require("host" not in pins and "composition_digest" not in pins)
        advancing = previous is not None
        ceremony._require(advancing == (trusted_previous_digest is not None))
        if advancing or trusted_checkpoint_digest is not None:
            ceremony._require(trusted_checkpoint_digest == contract.checkpoint_digest)
        report = composition.assess(contract, evidence, pins, dependencies, replacement=advancing)
        ceremony._require(report["status"] == "PASS" and report["effect_authorized"] is False)
        identity = _identity(contract, evidence, dependencies, report)
        instant = ceremony._us(report["at"])
        with _exclusive(contract.journal, contract.run_digest) as directory:
            members = journal_members(directory)
            snapshot = _digest(dict(run=contract.run_digest, files=members))
            ceremony._require(snapshot == contract.checkpoint_digest)
            receipt = dict(schema=_SCHEMA, **identity, sequence=1, predecessor=None, members=members,
                           snapshot=snapshot, stage=report["journal_state"], instant_us=instant,
                           lower_us=instant - report["uncertainty_ms"] * 1000,
                           composition_digest=report["composition_digest"])
            if advancing:
                _successor(previous, trusted_previous_digest, receipt)
        result.update(status="PASS", **identity, checkpoint=receipt, checkpoint_digest=_digest(receipt))
    except Exception:
        pass
    return result
