"""NON-PRODUCTION. Offline ceremony inventory. Never grants admission or authority."""
from __future__ import annotations

import argparse
import hashlib
import sys
from typing import Any

from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.activation_reconciliation import require_utc_micros
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.gate3 import (
    Gate3SelectionReceipt, MAXIMUM_CLOCK_UNCERTAINTY_MS, MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
)
from smart_ads.reconciliation.certification_7a import Certification7ARecord
from tools.readiness_ops.cert7b_run_lineage import check_registry_chain
import tools.governance.p1 as p1
from tools.governance.decomposition_d4_builders import D4_ANCHOR_ACTIONS, D4_CLI_P1_DOMAIN_PREFIXES, verify_d4_bootstrap_envelope
from tools.governance.decomposition_runtime import HEAD, STATE, REGISTRY, validate_registry_entries
from tools.governance.gov1_convergence import _parse_convergence_envelope_header
from tools.governance.gov1_d4_helpers import _D4_SCHEMA_ROLE_ACTION_SPECS
from tools.provider_runtime.revalidation import action_spec_for_side
from tools.readiness_ops.cert7b_cli import _read_regular_json_object
from tools.readiness_ops.cert7b_external_verify import RegistryPinnedEd25519Verifier, check_registry_grant


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("inconsistent evidence")


def _us(value: str) -> int:
    return require_utc_micros(value, field_name="instant")


def _loc(doc: dict) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(doc["$schema"], canonicalize_jcs(doc))


class _Missing(ValueError):
    pass


def _required(mapping: dict, key: str):
    if key not in mapping:
        raise _Missing()
    return mapping[key]


class _Expired(ValueError):
    pass


class _Inventory:
    def __init__(self, evidence: dict, pins: dict, at: str, uncertainty_ms: int):
        _require(type(uncertainty_ms) is int and 0 <= uncertainty_ms <= MAXIMUM_CLOCK_UNCERTAINTY_MS)
        self.low = _us(at) - uncertainty_ms * 1000
        self.deadline = _us(at) + uncertainty_ms * 1000 + MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS * 1_000_000
        self.docs = evidence
        self.pins = pins

    def pinned(self, key: str) -> dict:
        doc = _required(self.docs, key)
        _require(_loc(doc).to_dict() == _required(_required(self.pins, "locators"), key))
        return doc

    def window(self, doc: dict, *, selection: bool = False) -> None:
        start = _us(doc["revalidated_at_utc" if selection else "issued_at_utc"])
        end = _us(doc["valid_until_utc"])
        _require(start <= self.low and start < end)
        if self.deadline > end or (not selection and self.deadline == end):
            raise _Expired()

    def historical(self, doc: dict, issued: str, name: str) -> dict:
        registry = self.pinned("registry")
        loc = doc["integrity"]["key_registry_snapshot_locator"]
        if loc != _loc(registry).to_dict():
            snapshot = self.pinned(name + "_registry")
            _require(loc == _loc(snapshot).to_dict() and snapshot["trust_anchor_id"] == registry["trust_anchor_id"])
            _require(type(snapshot["epoch"]) is int and 0 < snapshot["epoch"] < registry["epoch"])
            _require(_us(snapshot["issued_at_utc"]) <= _us(registry["issued_at_utc"]))
            RegistryPinnedEd25519Verifier(trust_anchor_public_key=_required(self.pins, "trust_anchor_public_key"),
                                         trusted_key_registry_locator=_loc(snapshot)).verify_registry_anchor(snapshot)
            _require(snapshot["$schema"] == REGISTRY)
            validate_registry_entries(snapshot)
            registry = snapshot
        schema = doc["$schema"]
        _, role, action = _D4_SCHEMA_ROLE_ACTION_SPECS[schema]
        p1.verify_historical_signer(doc, registry, p1.domain_prefix_for(schema), action, issued, required_role=role)
        return registry

    def release(self) -> None:
        cert = self.pinned("cert7a")
        record = Certification7ARecord.from_dict(cert, require_signed=True)
        gov = _parse_convergence_envelope_header(self.pinned("gov1"))
        tip = self.pinned("registry")
        snapshots = (self.historical(cert, record.certified_at_utc, "cert7a"),
                     self.historical(self.docs["gov1"], gov["converged_at_utc"], "gov1"))
        _require(snapshots[0]["epoch"] <= snapshots[1]["epoch"])
        prior = {_loc(s).content_digest: s for s in snapshots if s is not tip}
        check_registry_chain(prior.values(), tip)
        _require(gov["certification_7a_record_locator"] == _loc(cert).to_dict())
        for key in ("source_commit_sha", "build_run_id", "wheel_digest", "build_backend_digest", "schema_bundle_digest",
                    "migration_run_context_locator", "sealed_sandbox_profile_locator", "wheel_boundary_report_locator",
                    "negative_security_test_report_locator"):
            _require(gov[key] == cert[key])
        _require(record.source_commit_sha == _required(self.pins, "source_commit_sha"))
        _require(_us(record.certified_at_utc) <= _us(gov["converged_at_utc"]) <= self.low)

    def registry(self) -> None:
        reg = self.pinned("registry")
        _require(reg["$schema"] == REGISTRY and type(reg["epoch"]) is int and reg["epoch"] >= 6)
        _require(_us(reg["issued_at_utc"]) <= self.low)
        validate_registry_entries(reg)
        verifier = RegistryPinnedEd25519Verifier(trust_anchor_public_key=_required(self.pins, "trust_anchor_public_key"),
                                                trusted_key_registry_locator=_loc(reg))
        verifier.verify_registry_anchor(reg)

    def d4(self) -> None:
        head, state = self.pinned("head"), self.pinned("state")
        admission = _required(self.docs, "admission")
        _require(head["$schema"] == HEAD and state["$schema"] == STATE)
        _require(head["current_state_locator"] == _loc(state).to_dict() and head["current_state_digest"] == _loc(state).content_digest)
        _require(head["issued_at_utc"] == state["issued_at_utc"])
        _require(state["registry_locator"] == _loc(self.pinned("registry")).to_dict())
        reg = self.docs["registry"]
        _require(head["cell_id"] == state["cell_id"])
        _require(head["trust_anchor_id"] == state["trust_anchor_id"] == reg["trust_anchor_id"])
        previous = ArtifactLocator.from_dict(head["predecessor_head_locator"], expected_type=HEAD)
        _require(previous.content_digest == head["predecessor_head_digest"])
        ArtifactLocator.from_dict(state["predecessor_state_locator"], expected_type=STATE)
        _require(state["key_states"] == [{key: entry[key] for key in ("key_id", "public_key_sha256", "lifecycle_state")}
                                         for entry in reg["entries"]])
        for item in (head, state):
            _require(verify_d4_bootstrap_envelope(item)["signed"])
            _require(type(item["epoch"]) is int and item["epoch"] >= 2 and item["epoch"] == head["epoch"])
            _require(item["integrity"]["key_registry_snapshot_locator"] == state["registry_locator"])
            _require(item["integrity"]["key_id"] == reg["integrity"]["key_id"])
            self.signed(item, D4_CLI_P1_DOMAIN_PREFIXES[item["$schema"]], "trust_anchor",
                        dict(D4_ANCHOR_ACTIONS)[item["$schema"]], item["issued_at_utc"])
            self.window(item)
            age = item["maximum_age_seconds"]
            _require(type(age) is int and age > 0)
            if self.deadline >= _us(item["issued_at_utc"]) + age * 1_000_000:
                raise _Expired()
        _require(admission["schema"] == self.pinned("gov1")["$schema"])
        _require(admission["material"]["schema"] == admission["schema"])
        _require(admission["material"]["payload"] == _parse_convergence_envelope_header(self.docs["gov1"]))
        _require(admission["material"]["convergence_status"] == "PASS")
        _require(admission["material"]["wheel_digest"] == self.docs["gov1"]["wheel_digest"])
        _require(admission["head_locator"] == _loc(head).to_dict() and admission["authority_epoch"] == head["epoch"])
        _require(admission["verification_status"] == "VERIFIED" and admission["effect_authorized"] is False)
        _require(admission["artifact_locator"] == _loc(self.pinned("gov1")).to_dict())
        _require(admission["floor_after"] == {"epoch": head["epoch"], "head_digest": _loc(head).content_digest})
        _require(canonicalize_jcs(admission) == canonicalize_jcs(_required(self.pins, "admission")))

    def signed(self, doc: dict, domain: str, role: str, action: str, at: str) -> None:
        reg = self.pinned("registry")
        for instant in (_us(at), self.deadline):
            check_registry_grant(reg, doc, trusted_loc=_loc(reg), role=role, action=action, at_us=instant, label=role)
        entry = next(e for e in reg["entries"] if e["key_id"] == doc["integrity"]["key_id"])
        p1.verify_envelope(doc, domain, p1.decode_public_key_entry(entry, role))

    def gate3(self) -> None:
        doc = self.pinned("gate3")
        sel = Gate3SelectionReceipt.from_dict(doc, require_signed=True)
        _require(sel.selection_role == "certification")
        _require(_us(sel.revalidated_at_utc) >= _us(self.pinned("gov1")["converged_at_utc"]))
        _require(doc["migration_run_context_locator"] == self.pinned("cert7a")["migration_run_context_locator"])
        self.signed(doc, sel.P1_DOMAIN_PREFIX, "gate3_selector", "sign", sel.revalidated_at_utc)
        self.window(doc, selection=True)

    def fingerprint(self) -> None:
        fp = Gate3SelectionReceipt.from_dict(self.pinned("gate3"), require_signed=True).certification_fingerprint
        _require(fp.digest() == _required(self.pins, "fingerprint_digest"))
        cert = self.pinned("cert7a")
        cap = cert["capability"]
        _require(fp.authorized_certification_scope == cap["resource_scope_ref"])
        for name in ("driver_contract_locator", "driver_contract_digest"):
            _require(cap[name] == self.docs["gate3"]["candidate_" + name])
        for field in ("parser_code_digest", "adapter_code_digest", "mapping_rules_digest",
                      "schema_bundle_digest", "resource_mapping_contract_digest"):
            _require(fp.to_dict()[field] == cert[field])

    def authorizations(self) -> None:
        selection = self.pinned("gate3")
        targets = []
        for side in ("candidate", "reference"):
            doc = self.pinned(side)
            auth = AuthorizationReceipt.from_dict(doc, require_signed=True)
            spec = action_spec_for_side(side)
            _require((auth.action, auth.dag_slot) == (spec.action, spec.dag_slot))
            _require(auth.subject.call_side == side and auth.subject.canonical_query_digest == selection["canonical_query_digest"])
            _require(auth.subject.resource_scope_ref == selection["authorized_certification_scope"])
            _require(auth.subject.resource_scope_ref == self.pinned("cert7a")["capability"]["resource_scope_ref"])
            _require(auth.migration_run_context_locator.to_dict() == selection["migration_run_context_locator"])
            self.signed(doc, auth.P1_DOMAIN_PREFIX, "readiness_authorizer", spec.action, auth.issued_at_utc)
            self.window(doc)
            targets.append(auth)
        a, b = targets
        _require(a.authorization_id != b.authorization_id and a.single_use_nonce != b.single_use_nonce)
        _require(a.subject.provider_target_ref != b.subject.provider_target_ref)
        for key in ("admitted_collection_locator", "registry_snapshot_locator", "tenant_ref", "binding_ref",
                    "account_ref", "resource_scope_ref", "delegation_context_locator"):
            _require(getattr(a.subject, key) == getattr(b.subject, key))


def assess(evidence: dict, pins: dict, *, at: str, uncertainty_ms: int) -> dict[str, Any]:
    """Only compare an offline inventory to an independently verified manifest."""
    inv = _Inventory(evidence, pins, at, uncertainty_ms)
    states = {}
    for check in (inv.release, inv.registry, inv.d4, inv.gate3, inv.fingerprint, inv.authorizations):
        try:
            check()
            status = "PASS"
        except _Missing:
            status = "MISSING"
        except _Expired:
            status = "EXPIRED"
        except Exception:  # Never expose verifier internals or grant a PASS on a failed check.
            status = "BLOCKED"
        states[check.__name__] = status
    complete = all(value == "PASS" for value in states.values())
    states["live_execution"] = "NOT_APPLICABLE"
    return {"scope": "offline_inventory", "effect_authorized": False, "at": at, "uncertainty_ms": uncertainty_ms,
            "pins_digest": "sha256:" + hashlib.sha256(canonicalize_jcs(pins)).hexdigest(),
            "evidence_digest": "sha256:" + hashlib.sha256(canonicalize_jcs(evidence)).hexdigest(),
            "checks": states, "status": "PASS" if complete else "BLOCKED"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for arg in ("--evidence", "--pins", "--at", "--uncertainty-ms"):
        parser.add_argument(arg, required=True)
    args = parser.parse_args(argv)
    try:
        result = assess(_read_regular_json_object(args.evidence), _read_regular_json_object(args.pins),
                        at=args.at, uncertainty_ms=int(args.uncertainty_ms))
    except (ValueError, TypeError, OSError, RecursionError):
        print("invalid ceremony inputs", file=sys.stderr)
        return 2
    print(canonicalize_jcs(result).decode("utf-8"))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
