"""Contract tests for live-read activation receipts and reservation reconciliation records."""
from __future__ import annotations

import ast
import base64
import copy
import dataclasses
import hashlib
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.activation_reconciliation import (
    RUN_CONTEXT_SCHEMA,
    ReservationReconciliationRecord,
    SmartAdsLiveReadActivationReceipt,
    require_literal_true,
    require_prefixed_ref,
    require_sha256,
    require_utc_micros,
)
from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    P1Integrity,
    canonicalize_jcs,
    p1_content_digest,
)
from smart_ads.contracts.scalars import ClosedValidationError

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/activation_reconciliation.py"
ALLOWED_SMART_ADS_IMPORTS = {"smart_ads.contracts.effects", "smart_ads.contracts.jcs", "smart_ads.contracts.scalars"}
REASONS = ("pre_dispatch_freshness_failure", "pre_mutation_conflict_or_drift", "ambiguous_external_effect")


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def _loc(schema: str, tag: str) -> dict[str, Any]:
    return ArtifactLocator.from_digest(schema, _digest(tag)).to_dict()


def _integrity(*, signed: bool, envelope: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "key_id": "key:ed25519:" + "ab" * 32,
        "key_registry_snapshot_locator": _loc("smart_ads/key_authorization_registry/v1", "registry"),
    }
    if signed and envelope is not None:
        out["content_digest"] = p1_content_digest({**envelope, "integrity": dict(out)})
        out["signature_base64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
    return out


def _sign(core: dict[str, Any]) -> dict[str, Any]:
    return {**core, "integrity": _integrity(signed=True, envelope=core)}


def _activation_core() -> dict[str, Any]:
    return {
        "$schema": SmartAdsLiveReadActivationReceipt.SCHEMA,
        "activation_id": "activation-001",
        "eligibility_only": True,
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "run"),
        "wheel_build_provenance_locator": _loc("smart_ads/wheel_build_provenance/v1", "wheel-prov"),
        "wheel_digest": _digest("wheel"),
        "legacy_seam_release_locator": _loc("smart_ads/legacy_seam_release/v1", "seam"),
        "legacy_seam_release_digest": _digest("seam"),
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": "a" * 40,
        "ibvi_ads_delegation_contract_locator": _loc("smart_ads/ibvi_ads_delegation_contract/v1", "deleg"),
        "ibvi_ads_delegation_contract_digest": _digest("deleg"),
        "consumer_feature_flag_contract_locator": _loc("smart_ads/consumer_feature_flag_contract/v1", "flag"),
        "consumer_feature_flag_contract_digest": _digest("flag"),
        "read_plane_scope": "scope:live-read",
        "approving_principal_ref": "principal:ops-lead",
        "legacy_step2_evidence_locator": _loc("smart_ads/legacy_step2_implementation_evidence/v1", "step2"),
        "legacy_step2_evidence_digest": _digest("step2"),
        "issued_at_utc": "2026-12-01T00:00:00Z",
        "valid_until_utc": "2026-12-01T01:00:00.000000Z",
    }


def _reconciliation_core(reason: str = "pre_dispatch_freshness_failure") -> dict[str, Any]:
    resv = _loc("smart_ads/authorization_reservation_record/v1", "reservation")
    return {
        "$schema": ReservationReconciliationRecord.SCHEMA,
        "reconciliation_id": "reconciliation-001",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "run"),
        "quarantined_reservation_locator": resv,
        "quarantined_reservation_digest": resv["content_digest"],
        "quarantined_reservation_id": "reservation-001",
        "quarantined_single_use_nonce": "nonce-XYZ.123",
        "quarantined_status": "in_doubt",
        "in_doubt_reason": reason,
        "deterministic_pre_effect": reason != "ambiguous_external_effect",
        "never_reopened": True,
        "reconciliation_authority_ref": "principal:reconciler",
        "reconciled_at_utc": "2026-12-01T02:00:00.123456Z",
    }


CASES = [
    pytest.param(SmartAdsLiveReadActivationReceipt, _activation_core, id="activation"),
    pytest.param(ReservationReconciliationRecord, _reconciliation_core, id="reconciliation"),
]


# --- class surface and pure-layer rule -------------------------------------------------


def test_schema_and_prefix_constants() -> None:
    assert SmartAdsLiveReadActivationReceipt.SCHEMA == "smart_ads/smart_ads_live_read_activation_receipt/v1"
    assert SmartAdsLiveReadActivationReceipt.P1_DOMAIN_PREFIX == "SMART-ADS:LIVE-READ-ACTIVATION:V1\n"
    assert ADR_P1_DOMAIN_PREFIXES[SmartAdsLiveReadActivationReceipt.SCHEMA] == SmartAdsLiveReadActivationReceipt.P1_DOMAIN_PREFIX
    assert ReservationReconciliationRecord.SCHEMA == "smart_ads/reservation_reconciliation_record/v1"
    assert ReservationReconciliationRecord.P1_DOMAIN_PREFIX == "SMART-ADS:RESERVATION-RECONCILIATION:V1\n"


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_core_keys_are_closed(cls: Any, factory: Any) -> None:
    assert cls.CORE_KEYS == frozenset(factory())
    assert cls.KEYS == cls.CORE_KEYS | {"integrity"}
    assert len(cls.CORE_KEYS) == (20 if cls is SmartAdsLiveReadActivationReceipt else 13)


def test_module_imports_only_pure_layers() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    smart = {name for name in imported if name.split(".")[0] == "smart_ads"}
    assert smart <= ALLOWED_SMART_ADS_IMPORTS
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))


def test_module_line_budgets() -> None:
    for path in (MODULE_PATH, Path(__file__)):
        source = path.read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 550
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno - node.lineno + 1 <= 49, node.name


# --- round trips, locator, signatures --------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    assert obj.to_dict() == core
    assert obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core))
    with_unsigned = {**core, "integrity": _integrity(signed=False)}
    assert cls.from_dict(with_unsigned).to_dict() == with_unsigned


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_signed_round_trip_with_require_signed(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    assert obj.to_dict() == signed
    assert isinstance(obj.integrity, P1Integrity) and obj.integrity.is_signed


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_require_signed_rejects_unsigned(cls: Any, factory: Any) -> None:
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "integrity": _integrity(signed=False)}, require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=1)


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_signed_content_digest_parity_enforced(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    tampered = copy.deepcopy(signed)
    tampered["integrity"]["content_digest"] = _digest("forged")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(tampered, require_signed=True)
    mutated = copy.deepcopy(signed)
    mutated["migration_run_context_locator"] = _loc("smart_ads/migration_run_context/v1", "other-run")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(mutated, require_signed=True)


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_closed_keys_reject_missing_and_extra(cls: Any, factory: Any) -> None:
    for key in sorted(cls.CORE_KEYS):
        data = factory()
        del data[key]
        with pytest.raises(ClosedValidationError):
            cls.from_dict(data)
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "extra": 1})
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "$schema": "smart_ads/other/v1"})
    with pytest.raises(ClosedValidationError):
        cls.from_dict([factory()])


class _StrSub(str):
    pass


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_strict_json_types_for_string_fields(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if key == "$schema" or not isinstance(value, str):
            continue
        for bad in (_StrSub(value), 1, None, [value]):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_locators_reject_wrong_artifact_type(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if isinstance(value, dict):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: _loc("smart_ads/unrelated_artifact/v1", key)})


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_direct_construction_rejects_raw_dict_locator(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(cls)}
    kwargs["migration_run_context_locator"] = factory()["migration_run_context_locator"]
    with pytest.raises(ClosedValidationError):
        cls(**kwargs)


@pytest.mark.parametrize(("cls", "factory"), CASES)
def test_timestamps_require_canonical_utc(cls: Any, factory: Any) -> None:
    ts_keys = [k for k in factory() if k.endswith("_at_utc") or k == "valid_until_utc"]
    for key in ts_keys:
        for bad in ("2026-12-01T00:00:00+00:00", "2026-12-01 00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-01T00:00:00.1Z"):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: bad})


# --- activation receipt invariants -----------------------------------------------------


@pytest.mark.parametrize("bad", [False, 1, "true", None])
def test_activation_eligibility_only_literal_true(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="eligibility_only"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), "eligibility_only": bad})


@pytest.mark.parametrize("bad", ["limaronaldo/other", "LIMARONALDO/hermes-ronaldo", "limaronaldo/hermes-ronaldo "])
def test_activation_consumer_repository_literal(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="consumer_repository"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), "consumer_repository": bad})


@pytest.mark.parametrize("bad", ["A" * 40, "a" * 39, "a" * 41, "g" * 40])
def test_activation_consumer_commit_sha_hex40(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="consumer_commit_sha"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), "consumer_commit_sha": bad})


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("read_plane_scope", "principal:live-read"),
        ("read_plane_scope", "scope"),
        ("approving_principal_ref", "scope:ops"),
        ("approving_principal_ref", "Principal:ops"),
    ],
)
def test_activation_opaque_ref_prefixes(key: str, bad: str) -> None:
    with pytest.raises(ClosedValidationError, match=key):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), key: bad})


@pytest.mark.parametrize(
    "key",
    [
        "wheel_digest", "legacy_seam_release_digest", "ibvi_ads_delegation_contract_digest",
        "consumer_feature_flag_contract_digest", "legacy_step2_evidence_digest",
    ],
)
def test_activation_digests_are_sha256(key: str) -> None:
    for bad in ("sha256:" + "A" * 64, "sha512:" + "a" * 64, "a" * 64):
        with pytest.raises(ClosedValidationError, match=key):
            SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), key: bad})


@pytest.mark.parametrize("valid_until", ["2026-12-01T00:00:00Z", "2026-11-30T23:59:59.999999Z"])
def test_activation_issued_must_precede_valid_until(valid_until: str) -> None:
    with pytest.raises(ClosedValidationError, match="precede"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), "valid_until_utc": valid_until})


@pytest.mark.parametrize("bad", ["", " activation", "activation\n", "activ\x00ation"])
def test_activation_id_strict(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="activation_id"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), "activation_id": bad})


@pytest.mark.parametrize(
    "key",
    [
        "legacy_seam_release_digest", "ibvi_ads_delegation_contract_digest",
        "consumer_feature_flag_contract_digest", "legacy_step2_evidence_digest",
    ],
)
def test_activation_digest_must_match_locator(key: str) -> None:
    with pytest.raises(ClosedValidationError, match=rf"{key}: must equal .*content_digest"):
        SmartAdsLiveReadActivationReceipt.from_dict({**_activation_core(), key: _digest("other")})


# --- shared pure helpers ---------------------------------------------------------------


def test_require_utc_micros_whole_seconds_only() -> None:
    assert require_utc_micros("1970-01-01T00:00:01Z", field_name="t") == 1_000_000
    assert require_utc_micros("1970-01-01T00:00:01.000002Z", field_name="t") == 1_000_002
    assert require_utc_micros("1970-01-01T00:00:01Z", field_name="t", whole_seconds_only=True) == 1_000_000
    with pytest.raises(ClosedValidationError, match="t: expected YYYY-MM-DDTHH:MM:SSZ"):
        require_utc_micros("1970-01-01T00:00:01.000002Z", field_name="t", whole_seconds_only=True)
    with pytest.raises(ClosedValidationError, match="t: expected str"):
        require_utc_micros(_StrSub("1970-01-01T00:00:01Z"), field_name="t")


def test_shared_scalar_helpers() -> None:
    assert RUN_CONTEXT_SCHEMA == "smart_ads/migration_run_context/v1"
    assert require_sha256(_digest("x"), field_name="d") == _digest("x")
    assert require_prefixed_ref("scope:a", field_name="r", prefix="scope") == "scope:a"
    assert require_literal_true(True, field_name="b") is True
    for bad in (1, "true", False):
        with pytest.raises(ClosedValidationError, match="b: expected JSON literal true"):
            require_literal_true(bad, field_name="b")
    with pytest.raises(ClosedValidationError, match="r"):
        require_prefixed_ref("principal:a", field_name="r", prefix="scope")
    with pytest.raises(ClosedValidationError, match="d"):
        require_sha256(_StrSub(_digest("x")), field_name="d")


# --- reservation reconciliation invariants ---------------------------------------------


@pytest.mark.parametrize("reason", REASONS)
def test_reconciliation_accepts_each_reason_with_matching_determinism(reason: str) -> None:
    rec = ReservationReconciliationRecord.from_dict(_reconciliation_core(reason))
    assert rec.deterministic_pre_effect is (reason != "ambiguous_external_effect")
    assert rec.never_reopened is True


@pytest.mark.parametrize("reason", REASONS)
def test_reconciliation_rejects_mismatched_determinism(reason: str) -> None:
    data = {**_reconciliation_core(reason), "deterministic_pre_effect": reason == "ambiguous_external_effect"}
    with pytest.raises(ClosedValidationError, match="deterministic_pre_effect"):
        ReservationReconciliationRecord.from_dict(data)


@pytest.mark.parametrize("bad", [1, 0, "true", None])
def test_reconciliation_deterministic_pre_effect_strict_bool(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="deterministic_pre_effect"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "deterministic_pre_effect": bad})


@pytest.mark.parametrize("bad", [False, 1, "true", None])
def test_reconciliation_never_reopened_literal_true(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="never_reopened"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "never_reopened": bad})


@pytest.mark.parametrize("bad", ["reserved", "consumed", "IN_DOUBT", "in_doubt "])
def test_reconciliation_status_only_in_doubt(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="quarantined_status"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "quarantined_status": bad})


@pytest.mark.parametrize("bad", ["unknown_reason", "", "Ambiguous_external_effect"])
def test_reconciliation_rejects_unknown_reason(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="in_doubt_reason"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "in_doubt_reason": bad})


def test_reconciliation_digest_must_match_locator() -> None:
    with pytest.raises(ClosedValidationError, match="quarantined_reservation_digest"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "quarantined_reservation_digest": _digest("other")})


@pytest.mark.parametrize("bad", ["", "has space", "x" * 129, "nonceé"])
def test_reconciliation_nonce_validated(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="quarantined_single_use_nonce"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "quarantined_single_use_nonce": bad})


@pytest.mark.parametrize("key", ["reconciliation_id", "quarantined_reservation_id"])
@pytest.mark.parametrize("bad", ["", " id", "id\t", "i\x7fd"])
def test_reconciliation_ids_strict(key: str, bad: str) -> None:
    with pytest.raises(ClosedValidationError, match=key):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), key: bad})


@pytest.mark.parametrize("bad", ["scope:reconciler", "principal", "principal:"])
def test_reconciliation_authority_ref_principal(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="reconciliation_authority_ref"):
        ReservationReconciliationRecord.from_dict({**_reconciliation_core(), "reconciliation_authority_ref": bad})


def test_reconciliation_quarantined_locator_type_bound_to_reservation_schema() -> None:
    other = _loc("smart_ads/authorization_receipt/v1", "reservation")
    data = {**_reconciliation_core(), "quarantined_reservation_locator": other, "quarantined_reservation_digest": other["content_digest"]}
    with pytest.raises(ClosedValidationError):
        ReservationReconciliationRecord.from_dict(data)


def test_records_are_frozen() -> None:
    rec = ReservationReconciliationRecord.from_dict(_reconciliation_core())
    with pytest.raises(AttributeError):
        rec.never_reopened = False  # type: ignore[misc]
