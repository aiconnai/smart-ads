"""Contract tests for daily and weekly shadow acceptance tokens (Subprojeto 13, Wave 1B)."""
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
from smart_ads.contracts.shadow_acceptance import (
    DailyAcceptanceToken,
    WeeklyAcceptanceToken,
    operational_read_effect_proof_set_digest,
    require_acceptance_decision,
    require_iso_date,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/shadow_acceptance.py"
ALLOWED_SMART_ADS_IMPORTS = {
    "smart_ads.contracts.activation_reconciliation", "smart_ads.contracts.effects", "smart_ads.contracts.jcs",
    "smart_ads.contracts.operational_evidence", "smart_ads.contracts.scalars",
    "smart_ads.contracts.shadow_calendar", "smart_ads.contracts.seam",
}
EVIDENCE = "smart_ads/operational_read_evidence/v1"
EFFECT_PROOF = "smart_ads/effect_proof/v1"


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


def _common() -> dict[str, Any]:
    proofs = _sorted_locs(EFFECT_PROOF, "proof-a", "proof-b")
    return {
        "token_id": "token-001",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "run"),
        "acceptance_profile_locator": _loc("smart_ads/acceptance_profile/v1", "profile"),
        "business_calendar_locator": _loc("smart_ads/business_calendar/v1", "calendar"),
        "live_certification_head_locator": _loc("smart_ads/live_certification_head/v1", "head"),
        "live_certification_head_epoch": 3,
        "certified_fingerprint_digest": _digest("fingerprint"),
        "operator_principal_ref": "principal:ops-lead",
        "decided_at_utc": "2026-12-01T21:00:00Z",
        "operational_read_evidence_locators": _sorted_locs(EVIDENCE, "ev-a", "ev-b"),
        "operational_read_effect_proof_locators": proofs,
        "operational_read_effect_proof_set_digest": jcs_sha256(proofs),
    }


def _daily_core() -> dict[str, Any]:
    return {
        "$schema": DailyAcceptanceToken.SCHEMA,
        **_common(),
        "business_date": "2026-12-01",
        "report_execution_locator": _loc("smart_ads/report_execution/v1", "report"),
        "reconciliation_locator": _loc("smart_ads/seam_parity_record/v1", "parity"),
        "operator_decision": "accepted",
        "predecessor_daily_token_locator": _loc(DailyAcceptanceToken.SCHEMA, "prev-day"),
    }


def _weekly_core() -> dict[str, Any]:
    return {
        "$schema": WeeklyAcceptanceToken.SCHEMA,
        **_common(),
        "week_start_date": "2026-11-30",
        "week_end_date": "2026-12-06",
        "draft_report_evidence_locator": _loc("smart_ads/report_execution/v1", "draft"),
        "operational_decision": "rejected",
        "predecessor_weekly_token_locator": None,
    }


CASES = [
    pytest.param(DailyAcceptanceToken, _daily_core, "predecessor_daily_token_locator", id="daily"),
    pytest.param(WeeklyAcceptanceToken, _weekly_core, "predecessor_weekly_token_locator", id="weekly"),
]
CASES2 = [pytest.param(*p.values[:2], id=p.id) for p in CASES]


# --- class surface and pure-layer rule -------------------------------------------------


def test_schema_and_prefix_constants() -> None:
    assert DailyAcceptanceToken.SCHEMA == "smart_ads/daily_acceptance_token/v1"
    assert WeeklyAcceptanceToken.SCHEMA == "smart_ads/weekly_acceptance_token/v1"
    assert DailyAcceptanceToken.P1_DOMAIN_PREFIX == "SMART-ADS:DAILY-ACCEPTANCE:V1\n"
    assert WeeklyAcceptanceToken.P1_DOMAIN_PREFIX == "SMART-ADS:WEEKLY-ACCEPTANCE:V1\n"
    for cls in (DailyAcceptanceToken, WeeklyAcceptanceToken):
        assert ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA] == cls.P1_DOMAIN_PREFIX
        params = cls.__dataclass_params__  # type: ignore[attr-defined]
        assert params.frozen and hasattr(cls, "__slots__")
        assert type(cls.__dict__.get("__slots__")) is tuple


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_core_keys_are_closed(cls: Any, factory: Any) -> None:
    assert cls.CORE_KEYS == frozenset(factory())
    assert cls.KEYS == cls.CORE_KEYS | {"integrity"}
    assert len(cls.CORE_KEYS) == 18 and len(cls.KEYS) == 19
    assert {f.name for f in dataclasses.fields(cls)} == cls.KEYS - {"$schema"}


def test_weekly_has_no_daily_token_list() -> None:
    assert not any("daily" in key for key in WeeklyAcceptanceToken.KEYS)
    assert "operational_decision" in WeeklyAcceptanceToken.KEYS and "operator_decision" not in WeeklyAcceptanceToken.KEYS
    assert "operator_decision" in DailyAcceptanceToken.KEYS and "operational_decision" not in DailyAcceptanceToken.KEYS


def test_module_imports_only_pure_layers() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    smart = {name for name in imported if name.split(".")[0] == "smart_ads"}
    assert smart <= ALLOWED_SMART_ADS_IMPORTS
    stdlib = imported - smart
    assert stdlib <= {"__future__", "collections.abc", "dataclasses", "datetime", "re", "types", "typing"}
    assert sum(isinstance(node, ast.Assert) for node in ast.walk(tree)) == 0


def test_module_line_budgets() -> None:
    for path in (MODULE_PATH, Path(__file__)):
        source = path.read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 550
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno - node.lineno + 1 <= 49, node.name


# --- round trips, locator, signatures --------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    assert obj.to_dict() == core
    assert obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core))
    assert isinstance(obj.operational_read_evidence_locators, tuple)
    with_unsigned = {**core, "integrity": _integrity(signed=False)}
    assert cls.from_dict(with_unsigned).to_dict() == with_unsigned


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_signed_round_trip_and_tamper(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    assert obj.to_dict() == signed
    assert isinstance(obj.integrity, P1Integrity) and obj.integrity.is_signed
    tampered = copy.deepcopy(signed)
    tampered["integrity"]["content_digest"] = _digest("forged")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(tampered, require_signed=True)
    mutated = {**copy.deepcopy(signed), "token_id": "token-002"}
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(mutated, require_signed=True)


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_require_signed_rejects_unsigned(cls: Any, factory: Any) -> None:
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "integrity": _integrity(signed=False)}, require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=1)


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_closed_keys_reject_missing_and_extra(cls: Any, factory: Any) -> None:
    for key in sorted(cls.CORE_KEYS):
        data = factory()
        del data[key]
        with pytest.raises(ClosedValidationError):
            cls.from_dict(data)
    for bad in ({**factory(), "extra": 1}, {**factory(), "daily_token_locators": []}, {**factory(), "$schema": "smart_ads/other/v1"}, [factory()]):
        with pytest.raises(ClosedValidationError):
            cls.from_dict(bad)


def test_daily_and_weekly_schemas_not_interchangeable() -> None:
    with pytest.raises(ClosedValidationError):
        WeeklyAcceptanceToken.from_dict({**_weekly_core(), "$schema": DailyAcceptanceToken.SCHEMA})
    with pytest.raises(ClosedValidationError):
        DailyAcceptanceToken.from_dict(_weekly_core())


class _StrSub(str):
    pass


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_strict_json_types_for_string_fields(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if key == "$schema" or not isinstance(value, str):
            continue
        for bad in (_StrSub(value), 1, None, [value]):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_locators_reject_wrong_artifact_type(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if isinstance(value, dict):
            with pytest.raises(ClosedValidationError):
                cls.from_dict({**factory(), key: _loc("smart_ads/unrelated_artifact/v1", key)})


def test_daily_reconciliation_locator_is_seam_parity_only() -> None:
    for schema in ("smart_ads/reservation_reconciliation_record/v1", "smart_ads/report_execution/v1"):
        with pytest.raises(ClosedValidationError):
            DailyAcceptanceToken.from_dict({**_daily_core(), "reconciliation_locator": _loc(schema, "r")})


@pytest.mark.parametrize(("cls", "factory", "pred"), CASES)
def test_predecessor_type_and_nullability(cls: Any, factory: Any, pred: str) -> None:
    assert getattr(cls.from_dict({**factory(), pred: None}), pred) is None
    other = WeeklyAcceptanceToken.SCHEMA if cls is DailyAcceptanceToken else DailyAcceptanceToken.SCHEMA
    for bad in (_loc(other, "p"), "prev", 1, []):
        with pytest.raises(ClosedValidationError):
            cls.from_dict({**factory(), pred: bad})


@pytest.mark.parametrize(("cls", "factory", "pred"), CASES)
def test_predecessor_cannot_be_self(cls: Any, factory: Any, pred: str, monkeypatch: pytest.MonkeyPatch) -> None:
    self_loc = ArtifactLocator.from_dict(factory()[pred]) if factory()[pred] else ArtifactLocator.from_dict(_loc(cls.SCHEMA, "self"))
    data = {**factory(), pred: self_loc.to_dict()}
    monkeypatch.setattr(cls, "locator", lambda _self: self_loc)
    with pytest.raises(ClosedValidationError, match="own predecessor"):
        cls.from_dict(data)


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_direct_construction_rejects_raw_dict_locator(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(cls)}
    for key in ("migration_run_context_locator", "live_certification_head_locator"):
        with pytest.raises(ClosedValidationError):
            cls(**{**kwargs, key: factory()[key]})
    with pytest.raises(ClosedValidationError):
        cls(**{**kwargs, "operational_read_evidence_locators": tuple(factory()["operational_read_evidence_locators"])})
    with pytest.raises(dataclasses.FrozenInstanceError):
        obj.token_id = "x"


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_direct_construction_normalizes_list_to_tuple(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(cls)}
    rebuilt = cls(**{**kwargs, "operational_read_effect_proof_locators": list(obj.operational_read_effect_proof_locators)})
    assert type(rebuilt.operational_read_effect_proof_locators) is tuple and rebuilt == obj


# --- scalar invariants -----------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CASES2)
@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "1", None, 2**53])
def test_epoch_exact_positive_int(cls: Any, factory: Any, bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="live_certification_head_epoch"):
        cls.from_dict({**factory(), "live_certification_head_epoch": bad})


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_digest_principal_and_timestamp_formats(cls: Any, factory: Any) -> None:
    bad_values = {
        "certified_fingerprint_digest": ["sha256:" + "A" * 64, "a" * 64],
        "operator_principal_ref": ["scope:ops", "Principal:ops", "principal"],
        "decided_at_utc": ["2026-12-01T00:00:00+00:00", "2026-12-01 00:00:00Z", "2026-02-30T00:00:00Z"],
        "token_id": ["", " token", "tok\x00en"],
    }
    for key, bads in bad_values.items():
        for bad in bads:
            with pytest.raises(ClosedValidationError, match=key):
                cls.from_dict({**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory", "field"), [
    pytest.param(DailyAcceptanceToken, _daily_core, "operator_decision", id="daily"),
    pytest.param(WeeklyAcceptanceToken, _weekly_core, "operational_decision", id="weekly"),
])
def test_decision_literal(cls: Any, factory: Any, field: str) -> None:
    for ok in ("accepted", "rejected"):
        assert getattr(cls.from_dict({**factory(), field: ok}), field) == ok
    for bad in ("Accepted", "pending", "", "accepted "):
        with pytest.raises(ClosedValidationError, match=field):
            cls.from_dict({**factory(), field: bad})


@pytest.mark.parametrize("bad", ["2026-2-01", "2026-02-30", "20261201", "2026-12-01T00:00:00Z", "２０２６-12-01", ""])
def test_daily_business_date_strict(bad: str) -> None:
    with pytest.raises(ClosedValidationError, match="business_date"):
        DailyAcceptanceToken.from_dict({**_daily_core(), "business_date": bad})


@pytest.mark.parametrize(("start", "end", "match"), [
    ("2026-12-01", "2026-12-07", "week_start_date"),
    ("2026-11-30", "2026-12-05", "week_end_date"),
    ("2026-11-30", "2026-12-13", "week_end_date"),
    ("2026-11-23", "2026-12-06", "week_end_date"),
    ("2026-11-31", "2026-12-06", "week_start_date"),
])
def test_weekly_monday_to_sunday(start: str, end: str, match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        WeeklyAcceptanceToken.from_dict({**_weekly_core(), "week_start_date": start, "week_end_date": end})


# --- operational read locator sets -----------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CASES2)
@pytest.mark.parametrize(("key", "schema"), [
    ("operational_read_evidence_locators", EVIDENCE),
    ("operational_read_effect_proof_locators", EFFECT_PROOF),
])
def test_locator_sets_non_empty_sorted_unique_typed(cls: Any, factory: Any, key: str, schema: str) -> None:
    ordered = _sorted_locs(schema, "x", "y")
    cases = ([], list(reversed(ordered)), [ordered[0], ordered[0]], [_loc("smart_ads/other/v1", "x")], {"a": 1}, "x")
    for bad in cases:
        data = {**factory(), key: bad}
        if key == "operational_read_effect_proof_locators" and isinstance(bad, list):
            data["operational_read_effect_proof_set_digest"] = jcs_sha256(bad)
        with pytest.raises(ClosedValidationError, match=key):
            cls.from_dict(data)


@pytest.mark.parametrize(("cls", "factory"), CASES2)
def test_effect_proof_set_digest_parity(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    expected = jcs_sha256([loc.to_dict() for loc in obj.operational_read_effect_proof_locators])
    assert obj.operational_read_effect_proof_set_digest == expected
    assert operational_read_effect_proof_set_digest(obj.operational_read_effect_proof_locators) == expected
    for bad in (_digest("other"), jcs_sha256(factory()["operational_read_evidence_locators"]), "sha256:" + "A" * 64):
        with pytest.raises(ClosedValidationError, match="operational_read_effect_proof_set_digest"):
            cls.from_dict({**factory(), "operational_read_effect_proof_set_digest": bad})


# --- shared pure helpers ---------------------------------------------------------------


def test_shared_helpers() -> None:
    assert require_iso_date("2024-02-29", field_name="d").isoformat() == "2024-02-29"
    with pytest.raises(ClosedValidationError, match="d: invalid calendar date"):
        require_iso_date("2025-02-29", field_name="d")
    with pytest.raises(ClosedValidationError, match="d: expected str"):
        require_iso_date(_StrSub("2024-02-29"), field_name="d")
    assert require_acceptance_decision("accepted", field_name="x") == "accepted"
    with pytest.raises(ClosedValidationError, match="x: expected str"):
        require_acceptance_decision(_StrSub("accepted"), field_name="x")
