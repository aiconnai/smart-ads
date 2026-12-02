"""Contract tests for the Gate-4 freshness profile, verification record, cutover result and `cutover_target` subject.

Every check raises explicitly via `_expect` (never a plain ``assert``) so the suite stays live under ``python -O``.
"""
from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

import pytest

import smart_ads.contracts as contracts_pkg
from smart_ads.contracts import gate4_cutover as g4
from smart_ads.contracts.gate4_cutover import (
    CutoverExecutionResult,
    CutoverTarget,
    Gate4FreshnessProfile,
    Gate4VerificationRecord,
    compute_gate4_valid_until_utc,
    validate_cutover_target_subject,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs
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

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/gate4_cutover.py"
_RUN = "smart_ads/migration_run_context/v1"
_MANIFEST = "smart_ads/migration_manifest/v1"
_MVR = "smart_ads/manifest_validation_record/v1"
_PAYLOAD = "smart_ads/readiness_attestation_payload/v1"
_ATTEST = "smart_ads/readiness_attestation/v1"
_EFFECT = "smart_ads/effect_proof/v1"
_HEAD = "smart_ads/live_certification_head/v1"
_CERT = "smart_ads/live_certification_certificate/v1"
_SEAM = "smart_ads/legacy_seam_release/v1"
_CLOCK = "smart_ads/clock_attestation/v1"
_READBACK = "smart_ads/consumer_deployment_readback/v1"
_FLAG_CONTRACT = "smart_ads/consumer_feature_flag_contract/v1"
_DELEG = "smart_ads/ibvi_ads_delegation_contract/v1"
_SHA = "c" * 40
_VERIFIED = "2026-12-01T10:00:00.000000Z"
_VALID_UNTIL = "2026-12-01T10:05:00.000000Z"
_RESOLVED_INPUTS = {
    "migration_run_context_locator": (_RUN, "run"), "manifest_locator": (_MANIFEST, "manifest"),
    "manifest_validation_record_locator": (_MVR, "mvr"), "readiness_attestation_payload_locator": (_PAYLOAD, "payload"),
    "readiness_attestation_locator": (_ATTEST, "attest"), "readiness_attestation_effect_proof_locator": (_EFFECT, "ep"),
    "live_certification_head_locator": (_HEAD, "head"), "live_certification_certificate_locator": (_CERT, "cert"),
    "legacy_seam_release_locator": (_SEAM, "seam"),
    "gate4_freshness_profile_locator": (g4.GATE4_FRESHNESS_PROFILE_SCHEMA, "profile"),
}
_FORBIDDEN_RECORD_TOKENS = ("authoriz", "nonce", "reservation", "execution", "consumption", "cutover")


def _sorted_locs(locs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(locs, key=canonicalize_jcs)


def _profile_core() -> dict[str, Any]:
    return {
        "$schema": g4.GATE4_FRESHNESS_PROFILE_SCHEMA, "profile_id": "gate4-profile-1",
        "policy_owner": "principal:gate4-owner", "maximum_age_seconds": 300, "maximum_clock_uncertainty_ms": 1000,
        "maximum_cutover_dispatch_deadline_seconds": 60,
        "valid_until_derivation_rule": "min(verified_at_utc + 300s, certificate.valid_until_utc)",
        "issued_at_utc": "2026-11-01T00:00:00Z", "valid_until_utc": "2027-11-01T00:00:00Z",
    }


def _record_core() -> dict[str, Any]:
    locs = {name: _loc(schema, tag) for name, (schema, tag) in _RESOLVED_INPUTS.items()}
    return {
        "$schema": g4.GATE4_VERIFICATION_RECORD_SCHEMA, "verification_id": "gate4-verification-1", **locs,
        "manifest_digest": _digest("manifest-integrity"), "manifest_validation_record_digest": _digest("mvr"),
        "live_certification_head_epoch": 7, "live_certification_head_digest": _digest("head"),
        "certified_fingerprint_digest": _digest("fingerprint"),
        "resolved_input_locator_set": _sorted_locs(list(locs.values())),
        "resolved_graph_digest": _digest("graph"), "tripartite_equality_digest": _digest("tripartite"),
        "effect_proof_set_digest": _digest("effects"), "verifier_build_digest": _digest("build"),
        "verifier_profile_digest": _digest("vprofile"), "gate4_freshness_profile_digest": _digest("profile"),
        "clock_attestation_locator": _loc(_CLOCK, "clock-verify"), "verified_at_utc": _VERIFIED,
        "valid_until_utc": _VALID_UNTIL, "verification_status": "PASS",
    }


def _shared_identity() -> dict[str, Any]:
    return {
        "migration_run_context_locator": _loc(_RUN, "run"),
        "gate4_verification_record_locator": _loc(g4.GATE4_VERIFICATION_RECORD_SCHEMA, "g4"),
        "gate4_verification_record_digest": _digest("g4"), "tripartite_cutover_digest": _digest("tripartite"),
        "tenant_ref": "tenant:acme", "binding_ref": "binding:acme-meta", "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": _SHA, "consumer_feature_flag_contract_locator": _loc(_FLAG_CONTRACT, "flag-contract"),
        "ibvi_ads_delegation_contract_locator": _loc(_DELEG, "deleg"),
        "consumer_deployment_readback_locator": _loc(_READBACK, "readback"),
        "consumer_deployment_readback_digest": _digest("readback"), "flag_key": "ibvi_ads_gateway",
        "routing_target": "/ibvi-ads", "live_certification_head_locator": _loc(_HEAD, "head"),
        "live_certification_head_epoch": 7, "live_certification_head_digest": _digest("head"),
        "certified_fingerprint_digest": _digest("fingerprint"),
    }


def _result_core() -> dict[str, Any]:
    return {
        "$schema": g4.CUTOVER_EXECUTION_RESULT_SCHEMA, "cutover_result_id": "cutover-1", **_shared_identity(),
        "reservation_clock_attestation_locator": _loc(_CLOCK, "clock-reservation"),
        "reservation_observed_head_locator": _loc(_HEAD, "head"),
        "reservation_observed_certificate_locator": _loc(_CERT, "cert"),
        "pre_io_clock_attestation_locator": _loc(_CLOCK, "clock-pre-io"),
        "pre_io_observed_head_locator": _loc(_HEAD, "head"), "pre_io_observed_certificate_locator": _loc(_CERT, "cert"),
        "effective_cutover_at_utc": "2026-12-01T10:01:00.250000Z", "cutover_status": "cutover_completed",
    }


def _target() -> dict[str, Any]:
    return {
        "subject_kind": "cutover_target", **_shared_identity(), "manifest_locator": _loc(_MANIFEST, "manifest"),
        "manifest_digest": _digest("manifest-integrity"), "manifest_validation_record_locator": _loc(_MVR, "mvr"),
        "manifest_validation_record_digest": _digest("mvr"), "readiness_attestation_locator": _loc(_ATTEST, "attest"),
        "readiness_attestation_digest": _digest("attest"),
        "readiness_attestation_effect_proof_locator": _loc(_EFFECT, "ep"),
        "readiness_attestation_effect_proof_digest": _digest("ep"), "gate4_valid_until_utc": _VALID_UNTIL,
        "legacy_seam_release_locator": _loc(_SEAM, "seam"), "legacy_seam_release_digest": _digest("seam"),
        "live_certification_certificate_locator": _loc(_CERT, "cert"),
        "live_certification_certificate_valid_until_utc": "2026-12-31T00:00:00Z",
    }


_ENVELOPES = (
    (Gate4FreshnessProfile, _profile_core, 9, "SMART-ADS:GATE4-FRESHNESS:V1\n"),
    (Gate4VerificationRecord, _record_core, 28, "SMART-ADS:GATE4-VERIFICATION:V1\n"),
    (CutoverExecutionResult, _result_core, 28, "SMART-ADS:CUTOVER-RESULT:V1\n"),
)
_PAIRS = [(cls, factory) for cls, factory, _, _ in _ENVELOPES]


def _rejects(fn: Any, match: str | None = None) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        fn()


# --- module shape -------------------------------------------------------------------------
def test_module_is_pure_within_budgets_and_assert_free() -> None:
    expect_pure_contract_module(MODULE_PATH)
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


def test_constants_exports_and_prefix_registration() -> None:
    _expect(g4.GATE4_MAXIMUM_AGE_SECONDS == 300 and g4.GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS == 1000)
    _expect(g4.GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS == 60 and g4.CUTOVER_ROUTING_TARGET == "/ibvi-ads")
    _expect(g4.CUTOVER_TARGET_KIND == "cutover_target")
    _expect(g4.GATE4_VALID_UNTIL_DERIVATION_RULE == "min(verified_at_utc + 300s, certificate.valid_until_utc)")
    exported = list(g4.__all__)
    _expect(exported == sorted(exported, key=lambda s: s.encode("utf-8")) and len(set(exported)) == 17)
    _expect(all(getattr(contracts_pkg, name, None) is getattr(g4, name) for name in exported), "re-export mismatch")
    _expect(all(hasattr(g4, name) for name in exported))
    _expect(g4.GATE4_CUTOVER_SCHEMAS == tuple(cls.SCHEMA for cls, *_ in _ENVELOPES))
    for schema in (_MANIFEST, _MVR, _PAYLOAD, _ATTEST, _HEAD, _CLOCK, *g4.GATE4_CUTOVER_SCHEMAS):
        _expect(schema in ADR_P1_DOMAIN_PREFIXES, f"{schema} not registered")


@pytest.mark.parametrize(("cls", "factory", "count", "prefix"), _ENVELOPES)
def test_core_keys_closed_and_prefixes(cls: Any, factory: Any, count: int, prefix: str) -> None:
    _expect(len(cls.CORE_KEYS) == count and cls.KEYS == cls.CORE_KEYS | {"integrity"})
    _expect(set(factory()) == cls.CORE_KEYS and cls.P1_DOMAIN_PREFIX == prefix)


def test_verification_record_is_strictly_non_authorizing() -> None:
    leaked = sorted(k for k in Gate4VerificationRecord.KEYS for t in _FORBIDDEN_RECORD_TOKENS if t in k)
    _expect(not leaked, f"authority-bearing keys {leaked}")


def test_cutover_target_keys_and_parity_table() -> None:
    _expect(len(g4.CUTOVER_TARGET_KEYS) == 32 and set(_target()) == g4.CUTOVER_TARGET_KEYS)
    parity = g4._SUBJECT_RESULT_PARITY
    _expect(len(parity) == 18 == len(set(parity)) and set(parity) == set(_shared_identity()))
    _expect(set(parity) <= g4.CUTOVER_TARGET_KEYS and set(parity) <= CutoverExecutionResult.CORE_KEYS)


# --- compute_gate4_valid_until_utc --------------------------------------------------------
@pytest.mark.parametrize(("verified", "certificate", "expected"), [
    ("2026-12-01T10:00:00.123456Z", "2026-12-31T00:00:00Z", "2026-12-01T10:05:00.123456Z"),
    ("2026-12-01T10:00:00.123456Z", "2026-12-01T10:03:00Z", "2026-12-01T10:03:00.000000Z"),
    ("2026-12-01T10:00:00.000000Z", "2026-12-01T10:04:59.999999Z", "2026-12-01T10:04:59.999999Z"),
    ("2028-02-29T23:57:30.500000Z", "2030-01-01T00:00:00Z", "2028-03-01T00:02:30.500000Z"),
    ("2026-12-31T23:59:59.999999Z", "2027-06-01T00:00:00.000000Z", "2027-01-01T00:04:59.999999Z"),
])
def test_compute_valid_until(verified: str, certificate: str, expected: str) -> None:
    _expect(compute_gate4_valid_until_utc(verified, certificate) == expected)


def test_compute_valid_until_matches_datetime_across_calendar() -> None:
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    far = "9999-12-31T23:59:59Z"
    for days in (0, 59, 365, 10_956, 11_016, 18_321, 20_513, 47_541, 73_048, 2_932_890):
        for micros in (0, 1, 86_399_999_999 - 300_000_000):
            moment = epoch + datetime.timedelta(days=days, microseconds=micros)
            verified = moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            expected = (moment + datetime.timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _expect(compute_gate4_valid_until_utc(verified, far) == expected, f"{verified} -> {expected}")


@pytest.mark.parametrize(("verified", "certificate", "match"), [
    ("2026-12-01T10:00:00Z", "2026-12-31T00:00:00Z", "verified_at_utc"),
    ("2026-12-01T10:00:00.123Z", "2026-12-31T00:00:00Z", "verified_at_utc"),
    (1, "2026-12-31T00:00:00Z", "verified_at_utc"),
    ("2026-12-01T10:00:00.000000Z", "2026-12-01T10:00:00Z", "precede"),
    ("2026-12-01T10:00:00.000001Z", "2026-12-01T10:00:00Z", "precede"),
    ("2026-12-01T10:00:00.000000Z", "2026-12-31", "certificate_valid_until_utc"),
    ("2026-12-01T10:00:00.000000Z", None, "certificate_valid_until_utc"),
])
def test_compute_valid_until_rejects(verified: Any, certificate: Any, match: str) -> None:
    _rejects(lambda: compute_gate4_valid_until_utc(verified, certificate), match)


# --- generic envelope behaviour -----------------------------------------------------------
@pytest.mark.parametrize(("cls", "factory"), _PAIRS)
def test_round_trip_signed_tamper_and_closed_keys(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core and obj.locator().artifact_type == cls.SCHEMA)
    signed = _sign(core)
    _expect(cls.from_dict(signed, require_signed=True).to_dict() == signed)
    _rejects(lambda: cls.from_dict(core, require_signed=True))
    _rejects(lambda: cls.from_dict({**signed, "$schema": cls.SCHEMA.replace("/v1", "/v2")}), "schema")
    _rejects(lambda: cls.from_dict({**core, "extra": 1}))
    for key in sorted(cls.CORE_KEYS):
        _rejects(lambda key=key: cls.from_dict({k: v for k, v in core.items() if k != key}))
    tampered_key = next(k for k in sorted(cls.CORE_KEYS) if k.endswith("_id"))
    _rejects(lambda: cls.from_dict({**signed, tampered_key: "tampered"}, require_signed=True), "content_digest")


@pytest.mark.parametrize(("cls", "factory"), _PAIRS)
def test_locator_type_confusion_rejected(cls: Any, factory: Any) -> None:
    core = factory()
    for key in sorted(cls._LOCATOR_FIELDS):
        _rejects(lambda key=key: cls.from_dict({**core, key: _loc("smart_ads/unrelated/v1", "x")}))


# --- Gate4FreshnessProfile ----------------------------------------------------------------
@pytest.mark.parametrize(("key", "value"), [
    ("maximum_age_seconds", 299), ("maximum_age_seconds", 900), ("maximum_age_seconds", True),
    ("maximum_age_seconds", "300"), ("maximum_clock_uncertainty_ms", 999), ("maximum_clock_uncertainty_ms", 1000.0),
    ("maximum_cutover_dispatch_deadline_seconds", 61),
    ("valid_until_derivation_rule", "min(verified_at_utc + 900s, certificate.valid_until_utc)"),
    ("policy_owner", "owner:gate4"), ("policy_owner", ""), ("profile_id", " padded "),
    ("issued_at_utc", "2026-11-01T00:00:00.000000Z"), ("valid_until_utc", "2027-11-01T00:00:00.500000Z"),
    ("issued_at_utc", "2027-11-01T00:00:00Z"), ("valid_until_utc", "2026-10-01T00:00:00Z"),
])
def test_profile_field_violations(key: str, value: Any) -> None:
    _rejects(lambda: Gate4FreshnessProfile.from_dict({**_profile_core(), key: value}))


# --- Gate4VerificationRecord --------------------------------------------------------------
def test_record_resolved_set_accepts_any_input_order_only_when_sorted() -> None:
    record = Gate4VerificationRecord.from_dict(_record_core())
    keys = [canonicalize_jcs(loc.to_dict()) for loc in record.resolved_input_locator_set]
    _expect(keys == sorted(keys) and len(keys) == 10)
    reversed_set = list(reversed(_record_core()["resolved_input_locator_set"]))
    _rejects(lambda: Gate4VerificationRecord.from_dict({**_record_core(), "resolved_input_locator_set": reversed_set}))


def _with_set(locs: list[dict[str, Any]]) -> dict[str, Any]:
    return {**_record_core(), "resolved_input_locator_set": locs}


def test_record_resolved_set_violations() -> None:
    base = _record_core()["resolved_input_locator_set"]
    clock = _record_core()["clock_attestation_locator"]
    for bad in (
        base[:9], base + [_loc(_CLOCK, "zzz")], _sorted_locs(base[:9] + [base[0]]),
        _sorted_locs(base[1:] + [clock]), _sorted_locs(base[1:] + [_loc(_RUN, "other-run")]), [], {"a": 1},
    ):
        _rejects(lambda bad=bad: Gate4VerificationRecord.from_dict(_with_set(bad)), "resolved_input_locator_set")


def test_record_resolved_set_must_track_bound_locators() -> None:
    other_head = _loc(_HEAD, "head-2")
    core = {**_record_core(), "live_certification_head_locator": other_head,
            "live_certification_head_digest": other_head["content_digest"]}
    _rejects(lambda: Gate4VerificationRecord.from_dict(core), "resolved_input_locator_set")
    locs = [other_head if loc == _loc(_HEAD, "head") else loc for loc in core["resolved_input_locator_set"]]
    _expect(Gate4VerificationRecord.from_dict({**core, "resolved_input_locator_set": _sorted_locs(locs)}) is not None)


@pytest.mark.parametrize("digest_field", [
    "manifest_validation_record_digest", "live_certification_head_digest", "gate4_freshness_profile_digest",
])
def test_record_locator_digest_pairs(digest_field: str) -> None:
    _rejects(lambda: Gate4VerificationRecord.from_dict({**_record_core(), digest_field: _digest("x")}), digest_field)


def test_record_manifest_digest_is_canonical_identity_not_locator_digest() -> None:
    record = Gate4VerificationRecord.from_dict(_record_core())
    _expect(record.manifest_digest != record.manifest_locator.content_digest)


@pytest.mark.parametrize(("key", "value"), [
    ("manifest_digest", "sha256:XYZ"), ("resolved_graph_digest", "nope"), ("verifier_build_digest", 1),
    ("live_certification_head_epoch", 0), ("live_certification_head_epoch", True),
    ("verification_status", "FAIL"), ("verification_status", "pass"), ("verification_id", ""),
    ("verified_at_utc", "2026-12-01T10:00:00Z"), ("valid_until_utc", "2026-12-01T10:05:00Z"),
    ("valid_until_utc", "2026-12-01T10:05:00.000001Z"), ("valid_until_utc", _VERIFIED),
    ("valid_until_utc", "2026-12-01T09:59:59.999999Z"),
])
def test_record_field_violations(key: str, value: Any) -> None:
    _rejects(lambda: Gate4VerificationRecord.from_dict({**_record_core(), key: value}))


def test_record_validity_window_upper_boundary_inclusive() -> None:
    core = {**_record_core(), "valid_until_utc": "2026-12-01T10:00:00.000001Z"}
    _expect(Gate4VerificationRecord.from_dict(core).valid_until_utc == "2026-12-01T10:00:00.000001Z")


# --- CutoverExecutionResult ---------------------------------------------------------------
@pytest.mark.parametrize(("key", "value"), [
    ("pre_io_clock_attestation_locator", _loc(_CLOCK, "clock-reservation")),
    ("cutover_status", "cutover_pending"), ("consumer_repository", "other/repo"), ("routing_target", "/legacy"),
    ("consumer_commit_sha", "C" * 40), ("tenant_ref", "acme"), ("binding_ref", "tenant:acme"),
    ("effective_cutover_at_utc", "2026-12-01T10:01:00Z"), ("live_certification_head_epoch", 0),
    ("gate4_verification_record_digest", _digest("x")), ("consumer_deployment_readback_digest", _digest("x")),
    ("live_certification_head_digest", _digest("x")), ("flag_key", ""), ("tripartite_cutover_digest", "x"),
    ("reservation_observed_head_locator", _loc(_CERT, "cert")),
])
def test_result_field_violations(key: str, value: Any) -> None:
    _rejects(lambda: CutoverExecutionResult.from_dict({**_result_core(), key: value}))


# --- CutoverTarget / validate_cutover_target_subject --------------------------------------
def test_target_accepts_mapping_locator_objects_and_instances() -> None:
    target = _target()
    parsed = validate_cutover_target_subject(target)
    _expect(type(parsed) is CutoverTarget and parsed.to_dict() == target)
    typed = {k: ArtifactLocator.from_dict(v) if isinstance(v, dict) else v for k, v in target.items()}
    _expect(validate_cutover_target_subject(typed).to_dict() == target)
    _expect(validate_cutover_target_subject(parsed).to_dict() == target)
    result = CutoverExecutionResult.from_dict(_result_core())
    _expect(validate_cutover_target_subject(target, result).to_dict() == target)


@pytest.mark.parametrize("digest_field", [
    "manifest_validation_record_digest", "readiness_attestation_digest", "readiness_attestation_effect_proof_digest",
    "gate4_verification_record_digest", "legacy_seam_release_digest", "consumer_deployment_readback_digest",
    "live_certification_head_digest",
])
def test_target_locator_digest_pairs(digest_field: str) -> None:
    _rejects(lambda: validate_cutover_target_subject({**_target(), digest_field: _digest("x")}), digest_field)


def test_target_manifest_digest_is_unpaired_canonical_identity() -> None:
    parsed = validate_cutover_target_subject({**_target(), "manifest_digest": _digest("any-integrity")})
    _expect(parsed.manifest_digest != parsed.manifest_locator.content_digest)


@pytest.mark.parametrize(("key", "value"), [
    ("subject_kind", "rollback_target"), ("consumer_repository", "other/repo"), ("routing_target", "/legacy"),
    ("gate4_valid_until_utc", "2026-12-01T10:05:00Z"), ("gate4_valid_until_utc", "2026-12-31T00:00:00.000001Z"),
    ("live_certification_certificate_valid_until_utc", "2026-12-31"), ("live_certification_head_epoch", 0),
    ("tenant_ref", "binding:acme"), ("manifest_digest", "sha256:"), ("flag_key", 3),
    ("manifest_locator", _loc(_MVR, "manifest")), ("live_certification_certificate_locator", "not-a-locator"),
])
def test_target_field_violations(key: str, value: Any) -> None:
    _rejects(lambda: validate_cutover_target_subject({**_target(), key: value}))


def test_target_closed_keys_and_instance_type() -> None:
    _rejects(lambda: validate_cutover_target_subject({**_target(), "authorization_locator": _loc(_RUN, "x")}))
    _rejects(lambda: validate_cutover_target_subject({k: v for k, v in _target().items() if k != "flag_key"}))
    _rejects(lambda: validate_cutover_target_subject(["not", "a", "mapping"]))  # type: ignore[arg-type]
    _rejects(lambda: validate_cutover_target_subject(_target(), _result_core()), "cutover_result")  # type: ignore[arg-type]


def test_target_certificate_whole_second_or_micro_bound() -> None:
    edge = {**_target(), "live_certification_certificate_valid_until_utc": _VALID_UNTIL}
    _expect(validate_cutover_target_subject(edge).gate4_valid_until_utc == _VALID_UNTIL)


def _other_value(key: str, current: Any) -> Any:
    if isinstance(current, dict):
        return _loc(current["artifact_type"], f"other-{key}")
    if key == "live_certification_head_epoch":
        return current + 1
    return {"tenant_ref": "tenant:other", "binding_ref": "binding:other", "consumer_commit_sha": "d" * 40,
            "flag_key": "other_flag"}.get(key, _digest(f"other-{key}"))


_DIGEST_OF = {"gate4_verification_record_locator": "gate4_verification_record_digest",
              "consumer_deployment_readback_locator": "consumer_deployment_readback_digest",
              "live_certification_head_locator": "live_certification_head_digest"}
_MUTABLE_PARITY = [
    k for k in g4._SUBJECT_RESULT_PARITY
    if k not in set(_DIGEST_OF.values()) | {"consumer_repository", "routing_target"}
]


@pytest.mark.parametrize("key", _MUTABLE_PARITY)
def test_target_result_parity_mismatch(key: str) -> None:
    target = _target()
    changed = _other_value(key, target[key])
    target[key] = changed
    if key in _DIGEST_OF:
        target[_DIGEST_OF[key]] = changed["content_digest"]
    validate_cutover_target_subject(target)
    result = CutoverExecutionResult.from_dict(_result_core())
    _rejects(lambda: validate_cutover_target_subject(target, result), f"{key}: does not match")
