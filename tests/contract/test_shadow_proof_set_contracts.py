"""Contract tests for shadow-mode activation results, operational-read proof sets, and shadow acceptance records."""
from __future__ import annotations

import ast
import base64
import copy
import dataclasses
import hashlib
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    P1Integrity,
    canonicalize_jcs,
    jcs_sha256,
    p1_content_digest,
)
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.shadow_proof_set import (
    SHADOW_TARGET_SUBJECT_KEYS,
    OperationalReadProofSet,
    ShadowAcceptanceRecord,
    ShadowModeActivationResult,
    validate_shadow_target_subject,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/shadow_proof_set.py"
ALLOWED_SMART_ADS_IMPORTS = {
    "smart_ads.contracts.activation_reconciliation", "smart_ads.contracts.effects", "smart_ads.contracts.jcs",
    "smart_ads.contracts.operational_evidence", "smart_ads.contracts.scalars",
    "smart_ads.contracts.shadow_acceptance",
}
_RUN = "smart_ads/migration_run_context/v1"
_HEAD = "smart_ads/live_certification_head/v1"
_EVIDENCE = "smart_ads/operational_read_evidence/v1"
_EFFECT = "smart_ads/effect_proof/v1"
_DAILY = "smart_ads/daily_acceptance_token/v1"
_WEEKLY = "smart_ads/weekly_acceptance_token/v1"


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def _loc(schema: str, tag: str) -> dict[str, Any]:
    return ArtifactLocator.from_digest(schema, _digest(tag)).to_dict()


def _sorted_locs(schema: str, *tags: str) -> list[dict[str, Any]]:
    return sorted((_loc(schema, t) for t in tags), key=canonicalize_jcs)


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
    flag = _loc("smart_ads/consumer_feature_flag_contract/v1", "flag")
    deleg = _loc("smart_ads/ibvi_ads_delegation_context/v1", "deleg")
    return {
        "$schema": ShadowModeActivationResult.SCHEMA,
        "activation_result_id": "shadow-activation-001",
        "migration_run_context_locator": _loc(_RUN, "run"),
        "tenant_ref": "tenant:mbras",
        "binding_ref": "binding:ibvi-ads",
        "consumer_deployment_readback_locator": _loc("smart_ads/consumer_deployment_readback/v1", "readback"),
        "consumer_feature_flag_contract_locator": flag,
        "consumer_feature_flag_contract_digest": flag["content_digest"],
        "ibvi_ads_delegation_context_locator": deleg,
        "ibvi_ads_delegation_context_digest": deleg["content_digest"],
        "live_certification_certificate_locator": _loc("smart_ads/live_certification_certificate/v1", "cert"),
        "live_certification_head_locator": _loc(_HEAD, "head"),
        "live_certification_head_epoch": 3,
        "certified_fingerprint_digest": _digest("fingerprint"),
        "legacy_seam_release_locator": _loc("smart_ads/legacy_seam_release/v1", "seam"),
        "seam_parity_record_locator": _loc("smart_ads/seam_parity_record/v1", "parity"),
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": "c" * 40,
        "routing_target": "/ibvi-ads",
        "flag_key": "ibvi_ads_shadow",
        "default_enabled": False,
        "shadow_mode_enabled": True,
        "activated_at_utc": "2026-12-01T00:00:00Z",
        "shadow_authorization_expires_at_utc": "2026-12-31T00:00:00.000000Z",
    }


def _proof_set_core() -> dict[str, Any]:
    evidence = _sorted_locs(_EVIDENCE, "ev-a", "ev-b", "ev-c")
    effects = _sorted_locs(_EFFECT, "ef-a", "ef-b")
    return {
        "$schema": OperationalReadProofSet.SCHEMA,
        "proof_set_id": "proof-set-001",
        "migration_run_context_locator": _loc(_RUN, "run"),
        "acceptance_profile_locator": _loc("smart_ads/acceptance_profile/v1", "profile"),
        "live_certification_head_locator": _loc(_HEAD, "head"),
        "live_certification_head_epoch": 3,
        "certified_fingerprint_digest": _digest("fingerprint"),
        "operational_read_evidence_locators": evidence,
        "operational_read_evidence_set_digest": jcs_sha256(evidence),
        "operational_read_effect_proof_locators": effects,
        "operational_read_effect_proof_set_digest": jcs_sha256(effects),
        "assembled_at_utc": "2026-12-20T12:00:00Z",
    }


def _acceptance_core() -> dict[str, Any]:
    return {
        "$schema": ShadowAcceptanceRecord.SCHEMA,
        "shadow_acceptance_id": "shadow-acceptance-001",
        "migration_run_context_locator": _loc(_RUN, "run"),
        "acceptance_profile_locator": _loc("smart_ads/acceptance_profile/v1", "profile"),
        "business_calendar_locator": _loc("smart_ads/business_calendar/v1", "calendar"),
        "shadow_mode_effect_proof_locator": _loc(_EFFECT, "shadow-enable"),
        "shadow_mode_activation_result_locator": _loc(ShadowModeActivationResult.SCHEMA, "activation"),
        "live_certification_head_locator": _loc(_HEAD, "head"),
        "live_certification_head_epoch": 3,
        "certified_fingerprint_digest": _digest("fingerprint"),
        "daily_token_locators": [_loc(_DAILY, f"day-{i}") for i in range(5)],
        "weekly_token_locators": [_loc(_WEEKLY, f"week-{i}") for i in range(4)],
        "operational_read_proof_set_locator": _loc(OperationalReadProofSet.SCHEMA, "opset"),
        "operational_read_evidence_set_digest": _digest("ev-set"),
        "operational_read_effect_proof_set_digest": _digest("ef-set"),
        "accepted_at_utc": "2026-12-28T18:00:00.123456Z",
    }


CASES = [
    pytest.param(ShadowModeActivationResult, _activation_core, 23, id="activation"),
    pytest.param(OperationalReadProofSet, _proof_set_core, 11, id="proof_set"),
    pytest.param(ShadowAcceptanceRecord, _acceptance_core, 15, id="acceptance"),
]
CLS_CASES = [pytest.param(p.values[0], p.values[1], id=p.id) for p in CASES]


# --- class surface and pure-layer rule -------------------------------------------------


def test_schema_and_prefix_constants() -> None:
    expected = {
        ShadowModeActivationResult: ("smart_ads/shadow_mode_activation_result/v1", "SMART-ADS:SHADOW-ACTIVATION-RESULT:V1\n"),
        OperationalReadProofSet: ("smart_ads/operational_read_proof_set/v1", "SMART-ADS:OPERATIONAL-READ-PROOF-SET:V1\n"),
        ShadowAcceptanceRecord: ("smart_ads/shadow_acceptance_record/v1", "SMART-ADS:SHADOW-ACCEPTANCE:V1\n"),
    }
    for cls, (schema, prefix) in expected.items():
        assert cls.SCHEMA == schema
        assert cls.P1_DOMAIN_PREFIX == prefix == ADR_P1_DOMAIN_PREFIXES[schema]


@pytest.mark.parametrize(("cls", "factory", "count"), CASES)
def test_core_keys_are_closed(cls: Any, factory: Any, count: int) -> None:
    assert cls.CORE_KEYS == frozenset(factory())
    assert cls.KEYS == cls.CORE_KEYS | {"integrity"}
    assert len(cls.CORE_KEYS) - 1 == count and len(cls.KEYS) - 1 == count + 1
    params = cls.__dataclass_params__
    assert params.frozen and hasattr(cls, "__slots__")
    assert {f.name for f in dataclasses.fields(cls)} == (cls.KEYS - {"$schema"})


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
    assert sum(isinstance(node, ast.Assert) for node in ast.walk(tree)) == 0


def test_module_line_budgets() -> None:
    for path in (MODULE_PATH, Path(__file__)):
        source = path.read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 550
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno - node.lineno + 1 <= 49, node.name


# --- round trips, locator, signatures, closed keys -------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    assert obj.to_dict() == core
    assert obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core))
    with_unsigned = {**core, "integrity": _integrity(signed=False)}
    assert cls.from_dict(with_unsigned).to_dict() == with_unsigned


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_round_trip_and_require_signed(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    assert obj.to_dict() == signed
    assert isinstance(obj.integrity, P1Integrity) and obj.integrity.is_signed
    for bad in (factory(), {**factory(), "integrity": _integrity(signed=False)}):
        with pytest.raises(ClosedValidationError):
            cls.from_dict(bad, require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=1)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_content_digest_parity_enforced(cls: Any, factory: Any) -> None:
    tampered = copy.deepcopy(_sign(factory()))
    tampered["integrity"]["content_digest"] = _digest("forged")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(tampered, require_signed=True)
    mutated = copy.deepcopy(_sign(factory()))
    mutated["migration_run_context_locator"] = _loc(_RUN, "other-run")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(mutated, require_signed=True)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_closed_keys_reject_missing_extra_and_wrong_schema(cls: Any, factory: Any) -> None:
    for key in sorted(cls.CORE_KEYS):
        data = factory()
        del data[key]
        with pytest.raises(ClosedValidationError):
            cls.from_dict(data)
    for bad in ({**factory(), "extra": 1}, {**factory(), "$schema": "smart_ads/other/v1"}, [factory()]):
        with pytest.raises(ClosedValidationError):
            cls.from_dict(bad)


class _StrSub(str):
    pass


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_strict_json_types_for_string_fields(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if key == "$schema" or not isinstance(value, str):
            continue
        for bad in (_StrSub(value), 1, None, [value]):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_locators_reject_wrong_artifact_type(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if isinstance(value, dict):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: _loc("smart_ads/unrelated_artifact/v1", key)})
        elif isinstance(value, list):
            wrong = [*value[:-1], _loc("smart_ads/unrelated_artifact/v1", key)]
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: sorted(wrong, key=canonicalize_jcs)})
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: tuple(value)})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_direct_construction_rejects_raw_dict_locator(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(cls)}
    assert cls(**kwargs) == obj
    kwargs["migration_run_context_locator"] = factory()["migration_run_context_locator"]
    with pytest.raises(ClosedValidationError):
        cls(**kwargs)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_timestamps_require_canonical_utc(cls: Any, factory: Any) -> None:
    for key in [k for k in factory() if k.endswith("_at_utc")]:
        for bad in ("2026-12-01T00:00:00+00:00", "2026-12-01 00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-01T00:00:00.1Z"):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "1", None, 2**53])
def test_head_epoch_exact_positive_int(cls: Any, factory: Any, bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="live_certification_head_epoch"):
        cls.from_dict({**factory(), "live_certification_head_epoch": bad})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_digest_fields_are_sha256(cls: Any, factory: Any) -> None:
    for key in [k for k in factory() if k.endswith("_digest")]:
        for bad in ("sha256:" + "A" * 64, "sha512:" + "a" * 64, "a" * 64):
            with pytest.raises(ClosedValidationError, match=key):
                cls.from_dict({**factory(), key: bad})


# --- shadow mode activation result invariants ------------------------------------------


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("consumer_repository", "limaronaldo/other"),
        ("consumer_repository", "limaronaldo/hermes-ronaldo "),
        ("consumer_commit_sha", "C" * 40),
        ("consumer_commit_sha", "c" * 39),
        ("routing_target", "/ibvi-ads/"),
        ("routing_target", "/other"),
        ("tenant_ref", "binding:mbras"),
        ("tenant_ref", "tenant"),
        ("binding_ref", "tenant:ibvi-ads"),
        ("flag_key", ""),
        ("flag_key", " ibvi_ads_shadow"),
        ("activation_result_id", "bad\nid"),
    ],
)
def test_activation_scalar_constraints(key: str, bad: str) -> None:
    with pytest.raises(ClosedValidationError, match=key):
        ShadowModeActivationResult.from_dict({**_activation_core(), key: bad})


@pytest.mark.parametrize("bad", [True, 0, "false", None])
def test_activation_default_enabled_literal_false(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="default_enabled"):
        ShadowModeActivationResult.from_dict({**_activation_core(), "default_enabled": bad})


@pytest.mark.parametrize("bad", [False, 1, "true", None])
def test_activation_shadow_mode_enabled_literal_true(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="shadow_mode_enabled"):
        ShadowModeActivationResult.from_dict({**_activation_core(), "shadow_mode_enabled": bad})


@pytest.mark.parametrize("prefix", ["consumer_feature_flag_contract", "ibvi_ads_delegation_context"])
def test_activation_locator_digest_pairs_must_match(prefix: str) -> None:
    with pytest.raises(ClosedValidationError, match=f"{prefix}_digest"):
        ShadowModeActivationResult.from_dict({**_activation_core(), f"{prefix}_digest": _digest("other")})


@pytest.mark.parametrize("expires", ["2026-12-01T00:00:00Z", "2026-11-30T23:59:59.999999Z"])
def test_activation_must_precede_expiry(expires: str) -> None:
    with pytest.raises(ClosedValidationError, match="precede"):
        ShadowModeActivationResult.from_dict({**_activation_core(), "shadow_authorization_expires_at_utc": expires})


# --- operational read proof set invariants ---------------------------------------------


@pytest.mark.parametrize(
    ("loc_key", "digest_key"),
    [
        ("operational_read_evidence_locators", "operational_read_evidence_set_digest"),
        ("operational_read_effect_proof_locators", "operational_read_effect_proof_set_digest"),
    ],
)
def test_proof_set_locator_sets_sorted_unique_non_empty(loc_key: str, digest_key: str) -> None:
    core = _proof_set_core()
    locs = core[loc_key]
    for bad in ([], list(reversed(locs)), [locs[0], *locs]):
        with pytest.raises(ClosedValidationError, match=loc_key):
            OperationalReadProofSet.from_dict({**core, loc_key: bad, digest_key: jcs_sha256(bad)})
    with pytest.raises(ClosedValidationError, match=digest_key):
        OperationalReadProofSet.from_dict({**core, digest_key: jcs_sha256(locs[:-1])})
    with pytest.raises(ClosedValidationError, match=loc_key):
        OperationalReadProofSet.from_dict({**core, loc_key: {"items": locs}})


def test_proof_set_direct_construction_normalizes_list_to_tuple() -> None:
    obj = OperationalReadProofSet.from_dict(_proof_set_core())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(OperationalReadProofSet)}
    kwargs["operational_read_evidence_locators"] = list(obj.operational_read_evidence_locators)
    rebuilt = OperationalReadProofSet(**kwargs)
    assert type(rebuilt.operational_read_evidence_locators) is tuple
    assert rebuilt.to_dict() == obj.to_dict()


# --- shadow acceptance record invariants -----------------------------------------------


@pytest.mark.parametrize(("key", "schema", "count"), [("daily_token_locators", _DAILY, 5), ("weekly_token_locators", _WEEKLY, 4)])
def test_acceptance_token_tuples_exact_length_distinct_ordered(key: str, schema: str, count: int) -> None:
    core = _acceptance_core()
    locs = core[key]
    reordered = list(reversed(locs))
    obj = ShadowAcceptanceRecord.from_dict({**core, key: reordered})
    assert [loc.to_dict() for loc in getattr(obj, key)] == reordered
    assert len(getattr(obj, key)) == count
    for bad in (locs[:-1], [*locs, _loc(schema, "extra")], [], [locs[0], *locs[:-1]]):
        with pytest.raises(ClosedValidationError, match=key):
            ShadowAcceptanceRecord.from_dict({**core, key: bad})


def test_acceptance_token_types_are_not_interchangeable() -> None:
    core = _acceptance_core()
    swapped = [_loc(_WEEKLY, f"day-{i}") for i in range(5)]
    with pytest.raises(ClosedValidationError, match="daily_token_locators"):
        ShadowAcceptanceRecord.from_dict({**core, "daily_token_locators": swapped})


# --- shadow_target subject validator ---------------------------------------------------


def _activation() -> ShadowModeActivationResult:
    return ShadowModeActivationResult.from_dict(_activation_core())


def _subject() -> dict[str, Any]:
    core = _activation_core()
    return {"subject_kind": "shadow_target", **{k: core[k] for k in SHADOW_TARGET_SUBJECT_KEYS - {"subject_kind"}}}


def test_subject_key_set_is_closed_eleven() -> None:
    assert len(SHADOW_TARGET_SUBJECT_KEYS) == 11
    assert SHADOW_TARGET_SUBJECT_KEYS - {"subject_kind"} <= ShadowModeActivationResult.CORE_KEYS


def test_subject_accepts_json_and_locator_instances() -> None:
    activation = _activation()
    assert validate_shadow_target_subject(_subject(), activation) is None
    with_objects = {k: getattr(activation, k) if k != "subject_kind" else v for k, v in _subject().items()}
    assert validate_shadow_target_subject(with_objects, activation) is None


def test_subject_rejects_missing_extra_and_non_mapping() -> None:
    activation = _activation()
    for key in sorted(SHADOW_TARGET_SUBJECT_KEYS):
        data = _subject()
        del data[key]
        with pytest.raises(ClosedValidationError):
            validate_shadow_target_subject(data, activation)
    for bad in ({**_subject(), "routing_target": "/ibvi-ads"}, [_subject()], None):
        with pytest.raises(ClosedValidationError):
            validate_shadow_target_subject(bad, activation)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["provider_call_target", "Shadow_target", 1])
def test_subject_kind_must_be_shadow_target(bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="subject_kind"):
        validate_shadow_target_subject({**_subject(), "subject_kind": bad}, _activation())


def test_subject_every_field_must_match_activation() -> None:
    activation = _activation()
    for key, value in _subject().items():
        if key == "subject_kind":
            continue
        if isinstance(value, dict):
            bads: list[object] = [_loc(value["artifact_type"], "mismatch"), _loc("smart_ads/unrelated_artifact/v1", key)]
        else:
            bads = ["tenant:other" if key == "tenant_ref" else "binding:other" if key == "binding_ref" else "d" * 40, _StrSub(value)]
        for bad in bads:
            with pytest.raises(ClosedValidationError, match=key):
                validate_shadow_target_subject({**_subject(), key: bad}, activation)


def test_subject_requires_genuine_activation() -> None:
    with pytest.raises(ClosedValidationError, match="activation"):
        validate_shadow_target_subject(_subject(), _activation_core())  # type: ignore[arg-type]
    tampered = _activation()
    object.__setattr__(tampered, "routing_target", "/other")
    with pytest.raises(ClosedValidationError, match="routing_target"):
        validate_shadow_target_subject(_subject(), tampered)
