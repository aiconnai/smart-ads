"""Contract tests for smart_ads.contracts.gate3 (subprojeto 12 spec §§2.1-2.3, ADR-0001 §5.3)."""
from __future__ import annotations

import ast
import base64
import hashlib
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.gate3 import (
    EVIDENCE_PACKET_SCHEMA,
    FRESHNESS_PROFILE_SCHEMA,
    SELECTION_RECEIPT_SCHEMA,
    Gate3CertificationFingerprintContract,
    Gate3EvidencePacket,
    Gate3FreshnessProfile,
    Gate3ReferenceClientIdentity,
    Gate3SelectionReceipt,
)
from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    P1Integrity,
    canonicalize_jcs,
    jcs_sha256,
    p1_content_digest,
)
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ResolvedGate3SelectionState
from smart_ads.reconciliation.bundle_executions import Gate3CertificationFingerprint

_MODULE_PATH = Path(__file__).resolve().parents[2] / "src" / "smart_ads" / "contracts" / "gate3.py"
_REVALIDATED = "2026-11-30T12:00:00Z"
_VALID_UNTIL = "2026-11-30T12:15:00Z"
_SCOPE = "scope:gate3-cert"


def _d(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _loc(artifact_type: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.from_digest(artifact_type, _d(tag))


def _run_loc() -> ArtifactLocator:
    return _loc("smart_ads/migration_run_context/v1", "run")


def _driver_loc() -> ArtifactLocator:
    return _loc("smart_ads/pipeboard_phase1_contract/v1", "driver")


def _official_locs() -> list[ArtifactLocator]:
    locs = [_loc("smart_ads/git_artifact_provenance/v1", f"src-{i}") for i in range(3)]
    return sorted(locs, key=lambda loc: canonicalize_jcs(loc.to_dict()))


def _l_off_digest(locs: list[ArtifactLocator]) -> str:
    return jcs_sha256([loc.to_dict() for loc in locs])


def _identity() -> Gate3ReferenceClientIdentity:
    return Gate3ReferenceClientIdentity("facebook-business", "21.0.5", _d("sdk-wheel"))


def _fingerprint_dict(**over: Any) -> dict[str, Any]:
    base = {
        "selected_meta_api_version": "v21.0",
        "reference_client_identity_digest": _identity().digest(),
        "official_source_locators_digest": _l_off_digest(_official_locs()),
        "candidate_driver_contract_digest": _driver_loc().content_digest,
        "canonical_query_digest": _d("query"),
        "parser_code_digest": _d("parser"),
        "adapter_code_digest": _d("adapter"),
        "mapping_rules_digest": _d("mapping"),
        "schema_bundle_digest": _d("schema-bundle"),
        "resource_mapping_contract_digest": _d("resource-mapping"),
        "authorized_certification_scope": _SCOPE,
    }
    return {**base, **over}


def _freshness_dict(**over: Any) -> dict[str, Any]:
    base = {
        "$schema": FRESHNESS_PROFILE_SCHEMA,
        "profile_id": "gate3-freshness-2026",
        "policy_owner": "principal:gate3-owner",
        "maximum_age_seconds": 900,
        "maximum_clock_uncertainty_ms": 1000,
        "maximum_provider_dispatch_deadline_seconds": 60,
        "issued_at_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2027-11-01T00:00:00Z",
    }
    return {**base, **over}


def _evidence_dict(**over: Any) -> dict[str, Any]:
    locs = _official_locs()
    versions = ["v20.0", "v21.0"]
    base = {
        "$schema": EVIDENCE_PACKET_SCHEMA,
        "migration_run_context_locator": _run_loc().to_dict(),
        "freshness_profile_locator": _loc(FRESHNESS_PROFILE_SCHEMA, "fresh").to_dict(),
        "authorized_certification_scope": _SCOPE,
        "canonical_query_digest": _d("query"),
        "candidate_driver_contract_locator": _driver_loc().to_dict(),
        "candidate_driver_contract_digest": _driver_loc().content_digest,
        "official_source_locators": [loc.to_dict() for loc in locs],
        "official_source_locators_digest": _l_off_digest(locs),
        "supported_versions": versions,
        "supported_versions_observed_digest": jcs_sha256(versions),
        "revalidated_at_utc": _REVALIDATED,
        "valid_until_utc": _VALID_UNTIL,
        "verifier_principal_ref": "principal:gate3-verifier",
    }
    return {**base, **over}


def _receipt_dict(**over: Any) -> dict[str, Any]:
    base = {
        "$schema": SELECTION_RECEIPT_SCHEMA,
        "migration_run_context_locator": _run_loc().to_dict(),
        "selected_meta_api_version": "v21.0",
        "implementation_kind": "official_sdk",
        "reference_client_identity": _identity().to_dict(),
        "selection_status": "selected",
        "selection_role": "certification",
        "certification_selection_locator": None,
        "certification_fingerprint": _fingerprint_dict(),
        "revalidated_at_utc": _REVALIDATED,
        "maximum_age_seconds": 900,
        "valid_until_utc": _VALID_UNTIL,
        "freshness_profile_locator": _loc(FRESHNESS_PROFILE_SCHEMA, "fresh").to_dict(),
        "candidate_driver_contract_locator": _driver_loc().to_dict(),
        "candidate_driver_contract_digest": _driver_loc().content_digest,
        "canonical_query_digest": _d("query"),
        "authorized_certification_scope": _SCOPE,
        "evidence_packet_locator": _loc(EVIDENCE_PACKET_SCHEMA, "evidence").to_dict(),
        "supported_versions_observed_digest": jcs_sha256(["v20.0", "v21.0"]),
    }
    return {**base, **over}


def _signed(envelope: dict[str, Any], *, tamper: bool = False) -> dict[str, Any]:
    integrity = P1Integrity(
        key_id="key:ed25519:" + "a" * 64,
        key_registry_snapshot_locator=_loc("smart_ads/key_authorization_registry/v1", "registry"),
    )
    unsigned = {**envelope, "integrity": integrity.to_dict()}
    digest = _d("tampered") if tamper else p1_content_digest(unsigned)
    signature = base64.b64encode(bytes(64)).decode("ascii")
    return {**unsigned, "integrity": {**unsigned["integrity"], "content_digest": digest, "signature_base64": signature}}


# --- reference client identity & fingerprint -------------------------------------------------


def test_reference_client_identity_closed_three_keys() -> None:
    ident = Gate3ReferenceClientIdentity.from_dict(_identity().to_dict())
    assert ident == _identity()
    assert ident.digest() == jcs_sha256(ident.to_dict())
    with pytest.raises(ClosedValidationError):
        Gate3ReferenceClientIdentity.from_dict({**ident.to_dict(), "extra": "x"})
    with pytest.raises(ClosedValidationError):
        Gate3ReferenceClientIdentity("Café", "1.0", _d("x"))
    with pytest.raises(ClosedValidationError):
        Gate3ReferenceClientIdentity(" sdk", "1.0", _d("x"))
    with pytest.raises(ClosedValidationError):
        Gate3ReferenceClientIdentity("sdk", "1.0", "sha256:XYZ")


def test_fingerprint_matches_bundle_executions_wire_shape() -> None:
    contract = Gate3CertificationFingerprintContract.from_dict(_fingerprint_dict())
    assert contract.KEYS == Gate3CertificationFingerprint.KEYS
    assert len(contract.KEYS) == 11
    legacy = Gate3CertificationFingerprint.from_dict(contract.to_dict())
    assert legacy.to_dict() == contract.to_dict()
    assert contract.digest() == jcs_sha256(contract.to_dict())


@pytest.mark.parametrize(
    "over",
    [
        {"selected_meta_api_version": "21.0"},
        {"selected_meta_api_version": "v21."},
        {"selected_meta_api_version": "v21.0\n"},
        {"parser_code_digest": "sha256:" + "A" * 64},
        {"authorized_certification_scope": "tenant:x"},
        {"canonical_query_digest": True},
    ],
)
def test_fingerprint_rejects_malformed_members(over: dict[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        Gate3CertificationFingerprintContract.from_dict(_fingerprint_dict(**over))


def test_fingerprint_rejects_missing_or_extra_keys() -> None:
    data = _fingerprint_dict()
    del data["mapping_rules_digest"]
    with pytest.raises(ClosedValidationError):
        Gate3CertificationFingerprintContract.from_dict(data)
    with pytest.raises(ClosedValidationError):
        Gate3CertificationFingerprintContract.from_dict({**_fingerprint_dict(), "extra": _d("x")})


# --- freshness profile -------------------------------------------------------------------------


def test_freshness_profile_round_trip_and_constants() -> None:
    profile = Gate3FreshnessProfile.from_dict(_freshness_dict())
    assert profile.to_dict() == _freshness_dict()
    assert profile.SCHEMA == "smart_ads/gate3_freshness_profile/v1"
    assert profile.P1_DOMAIN_PREFIX == "SMART-ADS:GATE3-FRESHNESS:V1\n"
    assert profile.KEYS == profile.CORE_KEYS | {"integrity"}
    assert profile.locator().artifact_type == FRESHNESS_PROFILE_SCHEMA


@pytest.mark.parametrize(
    "over",
    [
        {"maximum_age_seconds": 901},
        {"maximum_age_seconds": 900.0},
        {"maximum_clock_uncertainty_ms": 999},
        {"maximum_provider_dispatch_deadline_seconds": 61},
        {"policy_owner": "owner:gate3"},
        {"profile_id": ""},
        {"profile_id": "id\x07"},
        {"valid_until_utc": "2026-11-01T00:00:00Z"},
        {"valid_until_utc": "2026-10-01T00:00:00Z"},
        {"issued_at_utc": "2026-11-01T00:00:00+00:00"},
        {"$schema": "smart_ads/gate3_freshness_profile/v2"},
    ],
)
def test_freshness_profile_rejects_invalid_members(over: dict[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        Gate3FreshnessProfile.from_dict(_freshness_dict(**over))


def test_freshness_profile_rejects_bool_as_int() -> None:
    with pytest.raises(ClosedValidationError):
        Gate3FreshnessProfile.from_dict(_freshness_dict(maximum_provider_dispatch_deadline_seconds=True))


def test_freshness_profile_signed_integrity() -> None:
    signed = _signed(_freshness_dict())
    profile = Gate3FreshnessProfile.from_dict(signed, require_signed=True)
    assert profile.integrity is not None and profile.integrity.is_signed
    assert profile.to_dict() == signed
    with pytest.raises(ClosedValidationError):
        Gate3FreshnessProfile.from_dict(_signed(_freshness_dict(), tamper=True))
    with pytest.raises(ClosedValidationError):
        Gate3FreshnessProfile.from_dict(_freshness_dict(), require_signed=True)
    with pytest.raises(ClosedValidationError):
        Gate3FreshnessProfile.from_dict({**_freshness_dict(), "extra": 1})


# --- evidence packet ---------------------------------------------------------------------------


def test_evidence_packet_round_trip_and_constants() -> None:
    packet = Gate3EvidencePacket.from_dict(_evidence_dict())
    assert packet.to_dict() == _evidence_dict()
    assert packet.SCHEMA == "smart_ads/gate3_evidence_packet/v1"
    assert packet.P1_DOMAIN_PREFIX == "SMART-ADS:GATE3-EVIDENCE:V1\n"
    assert packet.supported_versions == ("v20.0", "v21.0")
    assert packet.locator().artifact_type == EVIDENCE_PACKET_SCHEMA
    signed = _signed(_evidence_dict())
    assert Gate3EvidencePacket.from_dict(signed, require_signed=True).to_dict() == signed


def test_evidence_packet_rejects_unsorted_or_duplicate_locators() -> None:
    locs = [loc.to_dict() for loc in _official_locs()]
    with pytest.raises(ClosedValidationError):
        Gate3EvidencePacket.from_dict(_evidence_dict(official_source_locators=list(reversed(locs))))
    dup = [locs[0], locs[0]]
    with pytest.raises(ClosedValidationError):
        Gate3EvidencePacket.from_dict(_evidence_dict(official_source_locators=dup, official_source_locators_digest=jcs_sha256(dup)))
    with pytest.raises(ClosedValidationError):
        Gate3EvidencePacket.from_dict(_evidence_dict(official_source_locators=[], official_source_locators_digest=jcs_sha256([])))
    wrong_type = _loc("smart_ads/migration_run_context/v1", "x").to_dict()
    with pytest.raises(ClosedValidationError):
        Gate3EvidencePacket.from_dict(_evidence_dict(official_source_locators=[wrong_type], official_source_locators_digest=jcs_sha256([wrong_type])))


@pytest.mark.parametrize(
    "over",
    [
        {"official_source_locators_digest": _d("other")},
        {"supported_versions_observed_digest": _d("other")},
        {"supported_versions": ["v21.0", "v20.0"], "supported_versions_observed_digest": jcs_sha256(["v21.0", "v20.0"])},
        {"supported_versions": ["v21.0", "v21.0"], "supported_versions_observed_digest": jcs_sha256(["v21.0", "v21.0"])},
        {"supported_versions": [], "supported_versions_observed_digest": jcs_sha256([])},
        {"supported_versions": ["21.0"], "supported_versions_observed_digest": jcs_sha256(["21.0"])},
        {"supported_versions": ("v21.0",), "supported_versions_observed_digest": jcs_sha256(["v21.0"])},
        {"candidate_driver_contract_digest": _d("other-driver")},
        {"revalidated_at_utc": "2026-11-30T12:00:00.000000Z"},
        {"valid_until_utc": "2026-11-30T12:15:01Z"},
        {"verifier_principal_ref": "scope:x"},
        {"freshness_profile_locator": _loc(EVIDENCE_PACKET_SCHEMA, "x").to_dict()},
    ],
)
def test_evidence_packet_rejects_invalid_members(over: dict[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        Gate3EvidencePacket.from_dict(_evidence_dict(**over))


# --- selection receipt -------------------------------------------------------------------------


def test_selection_receipt_has_exact_adr_core_keys() -> None:
    assert len(Gate3SelectionReceipt.CORE_KEYS) == 19
    assert Gate3SelectionReceipt.CORE_KEYS == frozenset(_receipt_dict())
    assert Gate3SelectionReceipt.KEYS == Gate3SelectionReceipt.CORE_KEYS | {"integrity"}
    assert Gate3SelectionReceipt.P1_DOMAIN_PREFIX == "SMART-ADS:GATE3-RECEIPT:V1\n"
    assert Gate3SelectionReceipt.P1_DOMAIN_PREFIX == ADR_P1_DOMAIN_PREFIXES[SELECTION_RECEIPT_SCHEMA]


def test_selection_receipt_round_trip_both_roles() -> None:
    cert = Gate3SelectionReceipt.from_dict(_receipt_dict())
    assert cert.to_dict() == _receipt_dict()
    renewal_dict = _receipt_dict(
        selection_role="operational_renewal",
        certification_selection_locator=cert.locator().to_dict(),
        implementation_kind="direct_rest",
    )
    renewal = Gate3SelectionReceipt.from_dict(renewal_dict)
    assert renewal.to_dict() == renewal_dict
    signed = _signed(_receipt_dict())
    assert Gate3SelectionReceipt.from_dict(signed, require_signed=True).to_dict() == signed
    with pytest.raises(ClosedValidationError):
        Gate3SelectionReceipt.from_dict(_signed(_receipt_dict(), tamper=True))


@pytest.mark.parametrize(
    "over",
    [
        {"selection_status": "pending"},
        {"selection_role": "renewal"},
        {"selection_role": "operational_renewal"},
        {"certification_selection_locator": _loc(SELECTION_RECEIPT_SCHEMA, "c").to_dict()},
        {"implementation_kind": "pipeboard"},
        {"maximum_age_seconds": 899},
        {"maximum_age_seconds": 900.0},
        {"valid_until_utc": "2026-11-30T12:14:59Z"},
        {"revalidated_at_utc": "2026-11-30T12:00:00.000001Z"},
        {"selected_meta_api_version": "v22.0"},
        {"candidate_driver_contract_digest": _d("x")},
        {"canonical_query_digest": _d("other-query")},
        {"authorized_certification_scope": "scope:other"},
        {"reference_client_identity": {**_identity().to_dict(), "client_version": "21.0.6"}},
        {"evidence_packet_locator": _loc(FRESHNESS_PROFILE_SCHEMA, "e").to_dict()},
        {"supported_versions_observed_digest": "sha256:short"},
    ],
)
def test_selection_receipt_rejects_invalid_members(over: dict[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        Gate3SelectionReceipt.from_dict(_receipt_dict(**over))


def test_selection_receipt_rejects_wrong_certification_locator_type() -> None:
    wrong = _loc(EVIDENCE_PACKET_SCHEMA, "c").to_dict()
    with pytest.raises(ClosedValidationError):
        Gate3SelectionReceipt.from_dict(_receipt_dict(selection_role="operational_renewal", certification_selection_locator=wrong))


def test_selection_receipt_rejects_extra_key_and_unsigned_when_required() -> None:
    with pytest.raises(ClosedValidationError):
        Gate3SelectionReceipt.from_dict({**_receipt_dict(), "extra": None})
    with pytest.raises(ClosedValidationError):
        Gate3SelectionReceipt.from_dict(_receipt_dict(), require_signed=True)


def test_to_resolved_state_dict_builds_port_state() -> None:
    receipt = Gate3SelectionReceipt.from_dict(_signed(_receipt_dict()), require_signed=True)
    resolved = receipt.to_resolved_state_dict(receipt.locator())
    assert resolved["certification_fingerprint_digest"] == jcs_sha256(receipt.certification_fingerprint.to_dict())
    assert resolved["maximum_age_seconds"] == 900
    assert resolved["maximum_clock_uncertainty_ms"] == 1000
    assert resolved["maximum_provider_dispatch_deadline_seconds"] == 60
    assert resolved["schema_bundle_digest"] == _d("schema-bundle")
    state = ResolvedGate3SelectionState(**resolved)
    assert state.locator == receipt.locator()
    with pytest.raises(ClosedValidationError):
        receipt.to_resolved_state_dict(_loc(SELECTION_RECEIPT_SCHEMA, "other"))
    with pytest.raises(ClosedValidationError):
        receipt.to_resolved_state_dict(_loc(EVIDENCE_PACKET_SCHEMA, "other"))


# --- module structure --------------------------------------------------------------------------


def _module_tree() -> ast.Module:
    return ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))


def test_gate3_module_imports_only_pure_layers() -> None:
    allowed = {
        f"smart_ads.contracts.{name}"
        for name in ("activation_reconciliation", "effects", "git_provenance", "jcs", "scalars")
    }
    for node in ast.walk(_module_tree()):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert node.level == 0
            assert not module.startswith("smart_ads") or module in allowed, module
        elif isinstance(node, ast.Import):
            assert all(not alias.name.startswith("smart_ads") for alias in node.names)


def test_gate3_module_line_budgets_and_no_asserts() -> None:
    source = _MODULE_PATH.read_text(encoding="utf-8")
    tree = _module_tree()
    assert len(source.splitlines()) <= 550
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    over = [f.name for f in funcs if f.end_lineno is not None and f.end_lineno - f.lineno + 1 > 49]
    assert over == []
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
    lowered = source.lower()
    assert all(word not in lowered for word in ("claude", "anthropic", "openai", "gemini", "co-authored"))
