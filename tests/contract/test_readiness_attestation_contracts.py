"""Contract tests for the readiness attestation payload, attestation and `readiness_attestation_target` subject."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

import smart_ads.contracts as contracts_pkg
from smart_ads.contracts import readiness_attestation as ra
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.readiness_attestation import (
    ReadinessAttestation,
    ReadinessAttestationPayload,
    ReadinessAttestationTarget,
    validate_readiness_attestation_subject,
)
from smart_ads.contracts.scalars import ClosedValidationError
from tests.contract._s14_instances import (
    _digest,
    _expect,
    _loc,
    _sign,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/readiness_attestation.py"
_RUN = "smart_ads/migration_run_context/v1"
_MANIFEST = "smart_ads/migration_manifest/v1"
_VALIDATION = "smart_ads/manifest_validation_record/v1"
_AUTH = "smart_ads/authorization_receipt/v1"
_RESERVATION = "smart_ads/authorization_reservation_record/v1"
_PAYLOAD = ra.READINESS_ATTESTATION_PAYLOAD_SCHEMA


def _payload_locator() -> dict[str, Any]:
    return _loc(_PAYLOAD, "payload")


def _validation_locator() -> dict[str, Any]:
    return _loc(_VALIDATION, "validation")


def _target() -> dict[str, Any]:
    payload, validation = _payload_locator(), _validation_locator()
    return {
        "subject_kind": "readiness_attestation_target",
        "migration_run_context_locator": _loc(_RUN, "run"),
        "readiness_attestation_payload_locator": payload,
        "readiness_attestation_payload_digest": payload["content_digest"],
        "manifest_locator": _loc(_MANIFEST, "manifest-bytes"),
        "manifest_digest": _digest("manifest-integrity"),
        "manifest_validation_record_locator": validation,
        "manifest_validation_record_digest": validation["content_digest"],
        "resolved_graph_digest": _digest("graph"),
        "tripartite_equality_digest": _digest("tripartite"),
        "effect_proof_set_digest": _digest("effects"),
    }


def _payload_core() -> dict[str, Any]:
    target, validation = _target(), _validation_locator()
    return {
        "$schema": ReadinessAttestationPayload.SCHEMA,
        "payload_id": "payload-0001",
        "migration_run_context_locator": target["migration_run_context_locator"],
        "manifest_locator": target["manifest_locator"],
        "manifest_digest": target["manifest_digest"],
        "manifest_validation_record_locator": validation,
        "manifest_validation_record_digest": validation["content_digest"],
        "resolved_graph_digest": target["resolved_graph_digest"],
        "tripartite_equality_digest": target["tripartite_equality_digest"],
        "effect_proof_set_digest": target["effect_proof_set_digest"],
        "finalized_at_utc": "2026-12-01T10:00:00Z",
        "payload_status": "ready_for_attestation",
    }


def _attestation_core() -> dict[str, Any]:
    payload = _payload_locator()
    return {
        "$schema": ReadinessAttestation.SCHEMA,
        "payload_locator": payload,
        "payload_digest": payload["content_digest"],
        "authorization_locator": _loc(_AUTH, "auth"),
        "reservation_locator": _loc(_RESERVATION, "reservation"),
        "attested_at_utc": "2026-12-01T10:01:00.000000Z",
        "decision": "ready",
    }


CASES = [
    pytest.param(ReadinessAttestationPayload, _payload_core, 11, "SMART-ADS:READINESS-PAYLOAD:V1\n", id="payload"),
    pytest.param(ReadinessAttestation, _attestation_core, 6, "SMART-ADS:READINESS-ATTESTATION:V1\n", id="attestation"),
]
CLS_CASES = [pytest.param(p.values[0], p.values[1], id=p.id) for p in CASES]


def _raises(match: str | None = None) -> Any:
    return pytest.raises(ClosedValidationError, match=match)


# --- module surface -------------------------------------------------------------------


def test_schema_constants_and_all() -> None:
    _expect(ra.READINESS_ATTESTATION_PAYLOAD_SCHEMA == "smart_ads/readiness_attestation_payload/v1")
    _expect(ra.READINESS_ATTESTATION_SCHEMA == "smart_ads/readiness_attestation/v1")
    _expect(ra.READINESS_ATTESTATION_TARGET_KIND == "readiness_attestation_target")
    _expect(ra.READINESS_ATTESTATION_SCHEMAS == (_PAYLOAD, ra.READINESS_ATTESTATION_SCHEMA))
    _expect(ra.__all__ == sorted(ra.__all__, key=lambda n: n.encode("utf-8")) and len(set(ra.__all__)) == 9)
    _expect(all(hasattr(ra, name) for name in ra.__all__))
    _expect(all(getattr(contracts_pkg, name, None) is getattr(ra, name) for name in ra.__all__))


@pytest.mark.parametrize(("cls", "factory", "count", "prefix"), CASES)
def test_core_keys_closed_and_prefixes(cls: Any, factory: Any, count: int, prefix: str) -> None:
    _expect(cls.CORE_KEYS == frozenset(factory()))
    _expect(len(cls.CORE_KEYS) - 1 == count and cls.KEYS == cls.CORE_KEYS | {"integrity"})
    _expect(cls.P1_DOMAIN_PREFIX == prefix == ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA])
    _expect(cls.__dataclass_params__.frozen and hasattr(cls, "__slots__"))
    _expect({f.name for f in dataclasses.fields(cls)} == (cls.KEYS - {"$schema"}))


def test_target_keys_closed() -> None:
    _expect(ra.READINESS_ATTESTATION_TARGET_KEYS == frozenset(_target()))
    _expect(len(ra.READINESS_ATTESTATION_TARGET_KEYS) == 11)
    _expect(ReadinessAttestationTarget.KEYS == ra.READINESS_ATTESTATION_TARGET_KEYS)
    _expect({f.name for f in dataclasses.fields(ReadinessAttestationTarget)} == ra.READINESS_ATTESTATION_TARGET_KEYS)


def test_attestation_has_no_forward_edges() -> None:
    forward = {"execution_locator", "consumption_locator", "effect_proof_locator", "gate4_verification_locator"}
    _expect(not forward & ReadinessAttestation.KEYS)
    for key in sorted(forward):
        with _raises("closed object key mismatch"):
            ReadinessAttestation.from_dict({**_attestation_core(), key: _loc(_AUTH, key)})


def test_module_imports_only_pure_layers() -> None:
    expect_pure_contract_module(MODULE_PATH)


def test_module_line_budgets_and_no_plain_asserts() -> None:
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


# --- envelope round trips, signatures, closed keys -------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core and cls.from_dict(obj.to_dict()) == obj)
    _expect(obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core)))


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_round_trip_and_tamper(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    _expect(obj.to_dict() == signed and obj.integrity.is_signed)
    with _raises():
        cls.from_dict(factory(), require_signed=True)
    tampered = {**signed, "integrity": {**signed["integrity"], "content_digest": _digest("other")}}
    with _raises("content_digest"):
        cls.from_dict(tampered)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_extra_missing_and_schema_keys_rejected(cls: Any, factory: Any) -> None:
    with _raises():
        cls.from_dict({**factory(), "extra": 1})
    for key in factory():
        core = factory()
        del core[key]
        with _raises():
            cls.from_dict(core)
    with _raises("schema"):
        cls.from_dict({**factory(), "$schema": "smart_ads/readiness_other/v1"})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_locator_fields_enforce_artifact_type(cls: Any, factory: Any) -> None:
    for name, expected in cls._LOCATOR_FIELDS.items():
        wrong = "smart_ads/migration_manifest/v1" if expected != _MANIFEST else _RUN
        digest = _digest(f"wrong-{name}")
        core = {**factory(), name: ArtifactLocator.from_digest(wrong, digest).to_dict()}
        with _raises():
            cls.from_dict(core)
        with _raises():
            cls.from_dict({**factory(), name: "not-a-locator"})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_timestamps_validated(cls: Any, factory: Any) -> None:
    field = "finalized_at_utc" if cls is ReadinessAttestationPayload else "attested_at_utc"
    for bad in ("2026-12-01 10:00:00Z", "2026-12-01T10:00:00+00:00", "2026-13-01T10:00:00Z", "", None, 17):
        with _raises():
            cls.from_dict({**factory(), field: bad})
    good = cls.from_dict({**factory(), field: "2026-12-01T10:00:00.123456Z"})
    _expect(getattr(good, field) == "2026-12-01T10:00:00.123456Z")


# --- payload specifics ----------------------------------------------------------------


def test_payload_status_and_id_strict() -> None:
    for bad in ("ready", "READY_FOR_ATTESTATION", "", None, 1, True):
        with _raises("payload_status"):
            ReadinessAttestationPayload.from_dict({**_payload_core(), "payload_status": bad})
    for bad in ("", " padded ", "tab\tid", None, 7):
        with _raises("payload_id"):
            ReadinessAttestationPayload.from_dict({**_payload_core(), "payload_id": bad})


@pytest.mark.parametrize("field", list(ra._BOUND_DIGESTS))
def test_payload_digest_fields_require_sha256(field: str) -> None:
    for bad in ("sha256:xyz", "SHA256:" + "a" * 64, "a" * 64, None, 5, ""):
        with _raises(field):
            ReadinessAttestationPayload.from_dict({**_payload_core(), field: bad})


def test_payload_manifest_digest_is_not_tied_to_manifest_locator() -> None:
    core = _payload_core()
    _expect(core["manifest_digest"] != core["manifest_locator"]["content_digest"])
    _expect(ReadinessAttestationPayload.from_dict(core).manifest_digest == core["manifest_digest"])


def test_payload_validation_digest_must_match_validation_locator() -> None:
    with _raises("manifest_validation_record_digest"):
        ReadinessAttestationPayload.from_dict({**_payload_core(), "manifest_validation_record_digest": _digest("x")})


# --- attestation specifics ------------------------------------------------------------


def test_attestation_payload_digest_must_match_payload_locator() -> None:
    with _raises("payload_digest"):
        ReadinessAttestation.from_dict({**_attestation_core(), "payload_digest": _digest("other-payload")})
    with _raises("payload_digest"):
        ReadinessAttestation.from_dict({**_attestation_core(), "payload_digest": "sha256:nope"})


def test_attestation_decision_must_be_ready() -> None:
    for bad in ("READY", "not_ready", "rejected", "", None, True):
        with _raises("decision"):
            ReadinessAttestation.from_dict({**_attestation_core(), "decision": bad})


def test_attestation_value_equality() -> None:
    _expect(ReadinessAttestation.from_dict(_attestation_core()) == ReadinessAttestation.from_dict(_attestation_core()))
    other = {**_attestation_core(), "authorization_locator": _loc(_AUTH, "other-auth")}
    _expect(ReadinessAttestation.from_dict(other) != ReadinessAttestation.from_dict(_attestation_core()))


# --- target subject -------------------------------------------------------------------


def test_target_round_trip() -> None:
    raw = _target()
    target = ReadinessAttestationTarget.from_dict(raw)
    _expect(target.to_dict() == raw and ReadinessAttestationTarget.from_dict(target.to_dict()) == target)
    _expect(target.manifest_digest != target.manifest_locator.content_digest)


def test_target_closed_keys_rejected() -> None:
    with _raises("closed object key mismatch"):
        ReadinessAttestationTarget.from_dict({**_target(), "extra": 1})
    for key in _target():
        raw = _target()
        del raw[key]
        with _raises("closed object key mismatch"):
            ReadinessAttestationTarget.from_dict(raw)


def test_target_subject_kind_exact() -> None:
    for bad in ("rollback_target", "Readiness_Attestation_Target", "", None, 1):
        with _raises("subject_kind"):
            ReadinessAttestationTarget.from_dict({**_target(), "subject_kind": bad})


@pytest.mark.parametrize(
    ("loc_field", "digest_field"),
    [
        ("readiness_attestation_payload_locator", "readiness_attestation_payload_digest"),
        ("manifest_validation_record_locator", "manifest_validation_record_digest"),
    ],
)
def test_target_locator_digest_pairs(loc_field: str, digest_field: str) -> None:
    with _raises(digest_field):
        ReadinessAttestationTarget.from_dict({**_target(), digest_field: _digest("forged")})
    swapped = {**_target(), loc_field: _loc(ReadinessAttestationTarget._LOCATOR_FIELDS[loc_field], "forged")}
    with _raises(digest_field):
        ReadinessAttestationTarget.from_dict(swapped)


@pytest.mark.parametrize("field", ["manifest_digest", *ra._BOUND_DIGESTS[1:]])
def test_target_plain_digests_require_sha256(field: str) -> None:
    for bad in ("sha256:xyz", "a" * 64, None, 3):
        with _raises(field):
            ReadinessAttestationTarget.from_dict({**_target(), field: bad})


def test_target_locator_types_enforced() -> None:
    for name, expected in ReadinessAttestationTarget._LOCATOR_FIELDS.items():
        wrong = _AUTH if expected != _AUTH else _RUN
        raw = {**_target(), name: _loc(wrong, name)}
        with _raises():
            ReadinessAttestationTarget.from_dict(raw)


# --- public subject validator ---------------------------------------------------------


def test_validator_accepts_mapping_and_typed_subject() -> None:
    validate_readiness_attestation_subject(_target())
    validate_readiness_attestation_subject(ReadinessAttestationTarget.from_dict(_target()))
    with _raises("closed object key mismatch"):
        validate_readiness_attestation_subject({**_target(), "extra": 1})
    for bad in (None, [], "target", 7):
        with _raises("expected mapping"):
            validate_readiness_attestation_subject(bad)  # type: ignore[arg-type]


def test_validator_attestation_parity_ok_for_typed_and_mapping() -> None:
    attestation = ReadinessAttestation.from_dict(_attestation_core())
    validate_readiness_attestation_subject(_target(), attestation)
    validate_readiness_attestation_subject(_target(), _sign(_attestation_core()))
    validate_readiness_attestation_subject(ReadinessAttestationTarget.from_dict(_target()), attestation)


def test_validator_rejects_payload_locator_and_digest_mismatch() -> None:
    other_payload = _loc(_PAYLOAD, "other-payload")
    other = {**_attestation_core(), "payload_locator": other_payload, "payload_digest": other_payload["content_digest"]}
    with _raises("readiness_attestation_payload_locator"):
        validate_readiness_attestation_subject(_target(), ReadinessAttestation.from_dict(other))
    with _raises("readiness_attestation_payload_locator"):
        validate_readiness_attestation_subject(_target(), other)


def test_validator_rejects_invalid_or_forward_attestation() -> None:
    with _raises("decision"):
        validate_readiness_attestation_subject(_target(), {**_attestation_core(), "decision": "not_ready"})
    with _raises("closed object key mismatch"):
        validate_readiness_attestation_subject(_target(), {**_attestation_core(), "execution_locator": _loc(_AUTH, "e")})
    for bad in (7, "attestation", ReadinessAttestationPayload.from_dict(_payload_core())):
        with _raises():
            validate_readiness_attestation_subject(_target(), bad)  # type: ignore[arg-type]
    with _raises("payload_digest"):
        validate_readiness_attestation_subject(_target(), {**_attestation_core(), "payload_digest": _digest("z")})


def test_validator_target_checked_before_attestation() -> None:
    with _raises("subject_kind"):
        validate_readiness_attestation_subject({**_target(), "subject_kind": "rollback_target"}, _attestation_core())  # type: ignore[arg-type]
