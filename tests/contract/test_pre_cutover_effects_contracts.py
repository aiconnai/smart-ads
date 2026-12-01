"""Contract tests for Subprojeto 15 pre-cutover effect subjects and P1 execution results (ADR-0001 §§12.3, 12.7).

Every check raises explicitly via `_expect` (never a plain ``assert``) so the suite stays live under ``python -O``.
"""
from __future__ import annotations

import copy
import dataclasses
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import pre_cutover_effects as mod
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.pre_cutover_effects import (
    DEPLOYMENT_RESULT_VERIFIED_STATUS,
    PRE_CUTOVER_EFFECT_SCHEMAS,
    DeploymentConfigExecutionResult,
    DeploymentTarget,
    WorkloadIdentityExecutionResult,
    WorkloadIdentityTarget,
    validate_deployment_subject,
    validate_workload_identity_subject,
)
from smart_ads.contracts.scalars import ClosedValidationError
from tests.contract._s14_instances import (
    _digest,
    _expect,
    _integrity,
    _loc,
    _sign,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/pre_cutover_effects.py"
RUN_SCHEMA = "smart_ads/migration_run_context/v1"
WI_SCHEMA = "smart_ads/workload_identity_execution_result/v1"
DEP_SCHEMA = "smart_ads/deployment_config_execution_result/v1"


def _wi_target() -> dict[str, Any]:
    return {
        "subject_kind": "workload_identity_target",
        "migration_run_context_locator": _loc(RUN_SCHEMA, "run"),
        "tenant_ref": "tenant:acme",
        "cell_ref": "cell:br-1",
        "workload_identity_spec_digest": _digest("wi-spec"),
        "target_principal_ref": "principal:smart-ads-runtime",
        "live_read_activation_receipt_locator": _loc("smart_ads/smart_ads_live_read_activation_receipt/v1", "activation"),
    }


def _dep_target() -> dict[str, Any]:
    return {
        "subject_kind": "deployment_target",
        "migration_run_context_locator": _loc(RUN_SCHEMA, "run"),
        "workload_identity_effect_proof_locator": _loc("smart_ads/effect_proof/v1", "wi-proof"),
        "tenant_ref": "tenant:acme",
        "cell_ref": "cell:br-1",
        "deployment_configuration_digest": _digest("deploy-config"),
        "target_runtime_ref": "runtime:fly-gru",
    }


def _wi_result() -> dict[str, Any]:
    return {
        "$schema": WI_SCHEMA,
        "migration_run_context_locator": _loc(RUN_SCHEMA, "run"),
        "tenant_ref": "tenant:acme",
        "cell_ref": "cell:br-1",
        "workload_identity_spec_digest": _digest("wi-spec"),
        "provisioned_principal_ref": "principal:smart-ads-runtime",
        "verification_status": "VERIFIED",
        "verified_at_utc": "2026-12-01T00:00:00Z",
    }


def _dep_result() -> dict[str, Any]:
    return {
        "$schema": DEP_SCHEMA,
        "migration_run_context_locator": _loc(RUN_SCHEMA, "run"),
        "tenant_ref": "tenant:acme",
        "cell_ref": "cell:br-1",
        "deployment_configuration_digest": _digest("deploy-config"),
        "target_runtime_ref": "runtime:fly-gru",
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": "c" * 40,
        "deployed_release_id": "release-v42",
        "runtime_binary_sha256": _digest("binary"),
        "verification_status": "VERIFIED",
        "verified_at_utc": "2026-12-01T00:05:00.123456Z",
    }


SUBJECTS = [
    pytest.param(WorkloadIdentityTarget, _wi_target, id="workload_identity_target"),
    pytest.param(DeploymentTarget, _dep_target, id="deployment_target"),
]
RESULTS = [
    pytest.param(WorkloadIdentityExecutionResult, _wi_result, id="workload_identity_result"),
    pytest.param(DeploymentConfigExecutionResult, _dep_result, id="deployment_result"),
]
ALL = SUBJECTS + RESULTS


def _raises(cls: Any, data: object, match: str | None = None, **kw: Any) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        cls.from_dict(data, **kw)


# --- module surface --------------------------------------------------------------------


def test_module_is_pure_and_within_budgets() -> None:
    expect_pure_contract_module(MODULE_PATH)
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


def test_all_is_sorted_exact_and_collision_free() -> None:
    expected = [
        "DEPLOYMENT_RESULT_VERIFIED_STATUS", "DeploymentConfigExecutionResult", "DeploymentTarget",
        "PRE_CUTOVER_EFFECT_SCHEMAS", "WorkloadIdentityExecutionResult", "WorkloadIdentityTarget",
        "validate_deployment_subject", "validate_workload_identity_subject",
    ]
    _expect(mod.__all__ == expected, f"__all__ mismatch: {mod.__all__}")
    encoded = [name.encode("utf-8") for name in mod.__all__]
    _expect(encoded == sorted(encoded), "__all__ must be sorted by UTF-8 bytes")
    _expect(all(hasattr(mod, name) for name in mod.__all__), "__all__ names must exist")
    import smart_ads.contracts as pkg
    for sibling in Path(pkg.__file__).parent.glob("*.py"):
        if sibling.name in {"__init__.py", "pre_cutover_effects.py"}:
            continue
        other = __import__(f"smart_ads.contracts.{sibling.stem}", fromlist=["__all__"])
        clash = set(getattr(other, "__all__", ())) & set(mod.__all__)
        _expect(not clash, f"{sibling.name} already exports {sorted(clash)}")


def test_schema_and_prefix_constants() -> None:
    _expect(WorkloadIdentityExecutionResult.SCHEMA == WI_SCHEMA, "workload identity schema")
    _expect(DeploymentConfigExecutionResult.SCHEMA == DEP_SCHEMA, "deployment schema")
    _expect(WorkloadIdentityExecutionResult.P1_DOMAIN_PREFIX == "SMART-ADS:WORKLOAD-IDENTITY-RESULT:V1\n", "wi prefix")
    _expect(DeploymentConfigExecutionResult.P1_DOMAIN_PREFIX == "SMART-ADS:DEPLOYMENT-RESULT:V1\n", "dep prefix")
    for schema in PRE_CUTOVER_EFFECT_SCHEMAS:
        _expect(schema in ADR_P1_DOMAIN_PREFIXES, f"{schema} not registered")
    _expect(PRE_CUTOVER_EFFECT_SCHEMAS == (DEP_SCHEMA, WI_SCHEMA), "schemas tuple sorted and exact")
    _expect(DEPLOYMENT_RESULT_VERIFIED_STATUS == "VERIFIED", "verified status literal")


def test_key_counts() -> None:
    _expect(len(WorkloadIdentityTarget.KEYS) == 7 and WorkloadIdentityTarget.KEYS == frozenset(_wi_target()), "wi target keys")
    _expect(len(DeploymentTarget.KEYS) == 7 and DeploymentTarget.KEYS == frozenset(_dep_target()), "dep target keys")
    _expect(len(WorkloadIdentityExecutionResult.CORE_KEYS) == 8, "wi core keys")
    _expect(len(WorkloadIdentityExecutionResult.KEYS) == 9, "wi keys")
    _expect(WorkloadIdentityExecutionResult.CORE_KEYS == frozenset(_wi_result()), "wi core keys exact")
    _expect(len(DeploymentConfigExecutionResult.CORE_KEYS) == 12, "dep core keys")
    _expect(len(DeploymentConfigExecutionResult.KEYS) == 13, "dep keys")
    _expect(DeploymentConfigExecutionResult.CORE_KEYS == frozenset(_dep_result()), "dep core keys exact")


def test_deployment_core_keys_match_predecessor_validator() -> None:
    from smart_ads.application import predecessor_validators as pv
    _expect(pv._DEPLOYMENT_RESULT_CORE_KEYS == DeploymentConfigExecutionResult.CORE_KEYS, "predecessor core-key drift")


# --- round trips -----------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), SUBJECTS)
def test_subject_round_trip(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    _expect(obj.to_dict() == factory(), "subject round trip")
    _expect(obj.subject_kind == cls.SUBJECT_KIND, "subject_kind default")


@pytest.mark.parametrize(("cls", "factory"), RESULTS)
def test_result_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core, "unsigned round trip")
    _expect(obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core)), "locator")
    unsigned = {**core, "integrity": _integrity(signed=False)}
    _expect(cls.from_dict(unsigned).to_dict() == unsigned, "unsigned integrity round trip")


@pytest.mark.parametrize(("cls", "factory"), RESULTS)
def test_result_signed_round_trip_and_tamper(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    _expect(obj.to_dict() == signed, "signed round trip")
    _expect(isinstance(obj.integrity, P1Integrity) and obj.integrity.is_signed, "signed integrity")
    tampered = copy.deepcopy(signed)
    tampered["tenant_ref"] = "tenant:other"
    _raises(cls, tampered, "content_digest", require_signed=True)
    _raises(cls, factory(), require_signed=True)
    _raises(cls, {**factory(), "integrity": _integrity(signed=False)}, require_signed=True)
    _raises(cls, factory(), require_signed=1)


# --- closed shape and strict types -----------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), ALL)
def test_closed_keys_reject_missing_extra_and_non_mapping(cls: Any, factory: Any) -> None:
    for key in sorted(factory()):
        data = factory()
        del data[key]
        _raises(cls, data)
    _raises(cls, {**factory(), "extra": 1})
    _raises(cls, [factory()])
    _raises(cls, None)


@pytest.mark.parametrize(("cls", "factory"), RESULTS)
def test_result_rejects_wrong_schema(cls: Any, factory: Any) -> None:
    other = DEP_SCHEMA if cls.SCHEMA == WI_SCHEMA else WI_SCHEMA
    _raises(cls, {**factory(), "$schema": other}, r"\$schema")


class _StrSub(str):
    pass


@pytest.mark.parametrize(("cls", "factory"), ALL)
def test_strict_json_types_for_string_fields(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if key == "$schema" or not isinstance(value, str):
            continue
        for bad in (_StrSub(value), 1, None, [value], True):
            _raises(cls, {**factory(), key: bad})


@pytest.mark.parametrize(("cls", "factory"), ALL)
def test_locators_reject_wrong_artifact_type(cls: Any, factory: Any) -> None:
    for key, value in factory().items():
        if isinstance(value, dict):
            _raises(cls, {**factory(), key: _loc("smart_ads/unrelated_artifact/v1", key)})


@pytest.mark.parametrize(("cls", "factory"), ALL)
def test_direct_construction_rejects_raw_dict_locator(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(cls)}
    kwargs["migration_run_context_locator"] = factory()["migration_run_context_locator"]
    with pytest.raises(ClosedValidationError, match="migration_run_context_locator"):
        cls(**kwargs)


@pytest.mark.parametrize(("cls", "factory"), ALL)
def test_records_are_frozen(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    with pytest.raises(dataclasses.FrozenInstanceError):
        obj.tenant_ref = "tenant:other"


@pytest.mark.parametrize(("cls", "factory"), ALL)
@pytest.mark.parametrize(("key", "bad"), [
    ("tenant_ref", "cell:acme"), ("tenant_ref", "tenant:"), ("tenant_ref", "Tenant:acme"),
    ("cell_ref", "tenant:br-1"), ("cell_ref", "cell"), ("cell_ref", "cell:br 1"),
])
def test_tenant_and_cell_prefixes(cls: Any, factory: Any, key: str, bad: str) -> None:
    _raises(cls, {**factory(), key: bad}, key)


@pytest.mark.parametrize(("cls", "factory", "key"), [
    (WorkloadIdentityTarget, _wi_target, "workload_identity_spec_digest"),
    (DeploymentTarget, _dep_target, "deployment_configuration_digest"),
    (WorkloadIdentityExecutionResult, _wi_result, "workload_identity_spec_digest"),
    (DeploymentConfigExecutionResult, _dep_result, "deployment_configuration_digest"),
    (DeploymentConfigExecutionResult, _dep_result, "runtime_binary_sha256"),
])
def test_digests_are_sha256(cls: Any, factory: Any, key: str) -> None:
    for bad in ("sha256:" + "A" * 64, "sha512:" + "a" * 64, "a" * 64, "sha256:" + "a" * 63):
        _raises(cls, {**factory(), key: bad}, key)


# --- subject invariants ----------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "other"), [
    (WorkloadIdentityTarget, _wi_target, "deployment_target"),
    (DeploymentTarget, _dep_target, "workload_identity_target"),
])
def test_subject_kind_is_literal(cls: Any, factory: Any, other: str) -> None:
    for bad in (other, "provider_call_target", cls.SUBJECT_KIND.upper(), cls.SUBJECT_KIND + " "):
        _raises(cls, {**factory(), "subject_kind": bad}, "subject_kind")


@pytest.mark.parametrize("bad", ["runtime:smart-ads", "principal", "Principal:x", "principal:"])
def test_wi_target_principal_ref(bad: str) -> None:
    _raises(WorkloadIdentityTarget, {**_wi_target(), "target_principal_ref": bad}, "target_principal_ref")


@pytest.mark.parametrize("bad", ["principal:fly-gru", "runtime", "runtime:", "Runtime:fly"])
def test_deployment_target_runtime_ref(bad: str) -> None:
    _raises(DeploymentTarget, {**_dep_target(), "target_runtime_ref": bad}, "target_runtime_ref")


def test_wi_target_binds_live_read_activation_receipt() -> None:
    bad = _loc("smart_ads/authorization_receipt/v1", "activation")
    _raises(WorkloadIdentityTarget, {**_wi_target(), "live_read_activation_receipt_locator": bad})


def test_deployment_target_binds_effect_proof() -> None:
    bad = _loc("smart_ads/workload_identity_execution_result/v1", "wi-proof")
    _raises(DeploymentTarget, {**_dep_target(), "workload_identity_effect_proof_locator": bad})


# --- result invariants -----------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), RESULTS)
@pytest.mark.parametrize("bad", ["verified", "FAILED", "VERIFIED ", ""])
def test_result_verification_status_literal(cls: Any, factory: Any, bad: str) -> None:
    _raises(cls, {**factory(), "verification_status": bad}, "verification_status")


@pytest.mark.parametrize(("cls", "factory"), RESULTS)
@pytest.mark.parametrize("bad", [
    "2026-12-01T00:00:00+00:00", "2026-12-01 00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-01T00:00:00.1Z",
])
def test_result_verified_at_canonical_utc(cls: Any, factory: Any, bad: str) -> None:
    _raises(cls, {**factory(), "verified_at_utc": bad}, "verified_at_utc")


@pytest.mark.parametrize("bad", ["scope:runtime", "principal", "principal:"])
def test_wi_result_provisioned_principal_ref(bad: str) -> None:
    _raises(WorkloadIdentityExecutionResult, {**_wi_result(), "provisioned_principal_ref": bad}, "provisioned_principal_ref")


@pytest.mark.parametrize("bad", ["limaronaldo/other", "LIMARONALDO/hermes-ronaldo", "limaronaldo/hermes-ronaldo "])
def test_dep_result_consumer_repository_literal(bad: str) -> None:
    _raises(DeploymentConfigExecutionResult, {**_dep_result(), "consumer_repository": bad}, "consumer_repository")


@pytest.mark.parametrize("bad", ["C" * 40, "c" * 39, "c" * 41, "g" * 40])
def test_dep_result_consumer_commit_sha_hex40(bad: str) -> None:
    _raises(DeploymentConfigExecutionResult, {**_dep_result(), "consumer_commit_sha": bad}, "consumer_commit_sha")


@pytest.mark.parametrize("bad", ["", " release", "release\n", "rel\x00ease"])
def test_dep_result_deployed_release_id_strict(bad: str) -> None:
    _raises(DeploymentConfigExecutionResult, {**_dep_result(), "deployed_release_id": bad}, "deployed_release_id")


@pytest.mark.parametrize("bad", ["principal:fly", "runtime", "runtime:"])
def test_dep_result_target_runtime_ref(bad: str) -> None:
    _raises(DeploymentConfigExecutionResult, {**_dep_result(), "target_runtime_ref": bad}, "target_runtime_ref")


# --- public subject validators ---------------------------------------------------------


def _pairs() -> list[Any]:
    return [
        pytest.param(validate_workload_identity_subject, WorkloadIdentityTarget, _wi_target,
                     WorkloadIdentityExecutionResult, _wi_result, id="workload_identity"),
        pytest.param(validate_deployment_subject, DeploymentTarget, _dep_target,
                     DeploymentConfigExecutionResult, _dep_result, id="deployment"),
    ]


@pytest.mark.parametrize(("fn", "scls", "sfac", "rcls", "rfac"), _pairs())
def test_validator_accepts_matching_subject_and_result(fn: Any, scls: Any, sfac: Any, rcls: Any, rfac: Any) -> None:
    subj = scls.from_dict(sfac())
    _expect(fn(subj) == subj, "subject-only validation")
    _expect(fn(subj, None) == subj, "explicit None result")
    _expect(fn(subj, rcls.from_dict(rfac())) == subj, "unsigned parity")
    _expect(fn(subj, rcls.from_dict(_sign(rfac()), require_signed=True), require_signed=True) == subj, "signed parity")


@pytest.mark.parametrize(("fn", "scls", "sfac", "rcls", "rfac"), _pairs())
def test_validator_require_signed_rejects_unsigned_result(fn: Any, scls: Any, sfac: Any, rcls: Any, rfac: Any) -> None:
    with pytest.raises(ClosedValidationError):
        fn(scls.from_dict(sfac()), rcls.from_dict(rfac()), require_signed=True)


@pytest.mark.parametrize(("fn", "scls", "sfac", "rcls", "rfac"), _pairs())
def test_validator_rejects_wrong_types(fn: Any, scls: Any, sfac: Any, rcls: Any, rfac: Any) -> None:
    subj, res = scls.from_dict(sfac()), rcls.from_dict(rfac())
    for bad_subject in (sfac(), res, None):
        with pytest.raises(ClosedValidationError, match="expected"):
            fn(bad_subject)
    for bad_result in (rfac(), subj, "x"):
        with pytest.raises(ClosedValidationError, match="expected"):
            fn(subj, bad_result)


def test_validators_reject_cross_wired_pairs() -> None:
    wi_subj, dep_subj = WorkloadIdentityTarget.from_dict(_wi_target()), DeploymentTarget.from_dict(_dep_target())
    wi_res, dep_res = WorkloadIdentityExecutionResult.from_dict(_wi_result()), DeploymentConfigExecutionResult.from_dict(_dep_result())
    with pytest.raises(ClosedValidationError):
        validate_workload_identity_subject(dep_subj, wi_res)
    with pytest.raises(ClosedValidationError):
        validate_workload_identity_subject(wi_subj, dep_res)
    with pytest.raises(ClosedValidationError):
        validate_deployment_subject(wi_subj, dep_res)
    with pytest.raises(ClosedValidationError):
        validate_deployment_subject(dep_subj, wi_res)


@pytest.mark.parametrize(("field", "value"), [
    ("migration_run_context_locator", _loc(RUN_SCHEMA, "other-run")),
    ("tenant_ref", "tenant:other"),
    ("cell_ref", "cell:other"),
    ("workload_identity_spec_digest", _digest("other-spec")),
    ("provisioned_principal_ref", "principal:other"),
])
def test_workload_identity_parity_mismatch(field: str, value: object) -> None:
    subj = WorkloadIdentityTarget.from_dict(_wi_target())
    res = WorkloadIdentityExecutionResult.from_dict({**_wi_result(), field: value})
    with pytest.raises(ClosedValidationError, match=f"workload_identity_execution_result.{field}: must equal"):
        validate_workload_identity_subject(subj, res)


@pytest.mark.parametrize(("field", "value"), [
    ("migration_run_context_locator", _loc(RUN_SCHEMA, "other-run")),
    ("tenant_ref", "tenant:other"),
    ("cell_ref", "cell:other"),
    ("deployment_configuration_digest", _digest("other-config")),
    ("target_runtime_ref", "runtime:other"),
])
def test_deployment_parity_mismatch(field: str, value: object) -> None:
    subj = DeploymentTarget.from_dict(_dep_target())
    res = DeploymentConfigExecutionResult.from_dict({**_dep_result(), field: value})
    with pytest.raises(ClosedValidationError, match=f"deployment_config_execution_result.{field}: must equal"):
        validate_deployment_subject(subj, res)


@pytest.mark.parametrize(("fn", "scls", "sfac", "rcls", "rfac"), _pairs())
def test_validator_rejects_post_construction_corruption(fn: Any, scls: Any, sfac: Any, rcls: Any, rfac: Any) -> None:
    subj = scls.from_dict(sfac())
    object.__setattr__(subj, "tenant_ref", "cell:corrupt")
    with pytest.raises(ClosedValidationError, match="tenant_ref"):
        fn(subj)
    good_subj, res = scls.from_dict(sfac()), rcls.from_dict(rfac())
    object.__setattr__(res, "verification_status", "FAILED")
    with pytest.raises(ClosedValidationError, match="verification_status"):
        fn(good_subj, res)
    broken = scls.from_dict(sfac())
    object.__setattr__(broken, "migration_run_context_locator", object())
    with pytest.raises(ClosedValidationError):
        fn(broken)
