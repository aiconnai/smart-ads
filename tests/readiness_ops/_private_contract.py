"""Synthetic private preparation shared by the H1 suites. No key, secret, account or reachable host."""
from copy import deepcopy
from dataclasses import dataclass

from tools.readiness_ops import private_contract as pc
from tools.readiness_ops.ceremony import _us
from tools.readiness_ops.ceremony_identity import _digest

AT = "2026-11-11T04:12:00Z"
SUBJECT = dict(repository="aiconnai/smart-ads", branch="main", source_commit_sha="1" * 40,
               ceremony_digest="sha256:" + "2" * 64, checkpoint_digest="sha256:" + "3" * 64,
               scope_digest="sha256:" + "4" * 64, environment=pc.ENVIRONMENT, environment_ref="env:synthetic-h1")
DESCRIPTORS = dict(
    candidate=dict(provider="pipeboard", base_url="https://candidate.invalid",
                   driver_contract_digest="sha256:" + "5" * 64),
    reference=dict(provider="meta", base_url="https://reference.invalid", selected_meta_api_version="v21.0"))
CREDENTIAL_REFS = dict(candidate="slot:synthetic-candidate", reference="slot:synthetic-reference")


@dataclass
class PrivateWorld:
    contract: dict
    reference: dict
    retained: dict
    subject: dict

    def assess(self, *, at=AT, uncertainty_ms=100):
        return pc.assess(self.contract, self.reference, self.retained, self.subject, at=at,
                         uncertainty_ms=uncertainty_ms)


def private_world(mutate=None, *, descriptors=DESCRIPTORS, credential_refs=CREDENTIAL_REFS):
    """Coherent contract and first reference. ``mutate`` edits the contract before the reference pins it."""
    contract = deepcopy({
        "$schema": pc.CONTRACT, "subject": SUBJECT, "policy": pc.POLICY,
        "principals": {role: "principal:synthetic-" + role for role in pc.PERMISSIONS},
        "transports": {side: pc.transport_entry(side, descriptors[side], credential_refs[side]) for side in descriptors},
        "issued_at_utc": "2026-11-11T04:00:00Z", "valid_until_utc": "2026-11-11T04:40:00Z"})
    if mutate:
        mutate(contract)
    floor = _us("2026-11-11T04:10:00Z")
    reference = {"$schema": pc.REFERENCE, "contract_digest": _digest(contract), "sequence": 1, "predecessor": None,
                 "state": "open", "time_floor": dict(instant_us=floor, lower_us=floor), "revoked": [],
                 "issued_at_utc": "2026-11-11T04:10:00Z", "valid_until_utc": "2026-11-11T04:40:00Z"}
    return PrivateWorld(contract, reference, deepcopy(reference), dict(SUBJECT))


def successor(reference, **changes):
    """Next reference in the custodian's chain."""
    return dict(deepcopy(reference), sequence=reference["sequence"] + 1, predecessor=_digest(reference)) | changes
