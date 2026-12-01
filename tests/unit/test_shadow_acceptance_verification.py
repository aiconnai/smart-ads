"""Shadow activation / acceptance chain verifier tests: real Wave 1 contracts, registry-backed P1 loaders."""
from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import replace
import datetime
import inspect
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.analytics.reporting import ReportExecution
from smart_ads.application import non_pr4_effect_verification as npv
from smart_ads.application import shadow_acceptance_verification as m
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY, RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, p1_content_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken, operational_read_effect_proof_set_digest
from smart_ads.contracts.shadow_calendar import ACCEPTANCE_METRIC_SET, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import ShadowModeActivationResult
from smart_ads.domain.catalog import ActivePartitionHead, DatasetCatalog, DatasetCatalogCutReceipt, DatasetSnapshot, GenerationManifest, ParquetObjectLocator
from smart_ads.domain.curation import CurationExecution
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState

_MODULE_PATH = Path(m.__file__).resolve()
_SHA = "sha256:" + "a" * 64
_KEY_ID = "key:ed25519:" + "b" * 64
_OTHER_KEY_ID = "key:ed25519:" + "c" * 64
_OPERATOR = "principal:op1"
_EXPIRES = "2026-12-31T00:00:00.000000Z"
_MONDAYS = ("2026-11-02", "2026-11-09", "2026-11-16", "2026-11-23")
_HEAD_SCHEMA = "smart_ads/live_certification_head/v1"
_PK = "year=2026/month=11"


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


def _key(loc: ArtifactLocator) -> bytes:
    return canonicalize_jcs(loc.to_dict())


def _mut(obj: Any, **fields: Any) -> None:
    for name, value in fields.items():
        object.__setattr__(obj, name, value)


RUN = _loc(RUN_CONTEXT_SCHEMA, "run")
HEAD_BYTES = canonicalize_jcs({"$schema": _HEAD_SCHEMA, "tag": "head"})
HEAD = ArtifactLocator.for_canonical_bytes(_HEAD_SCHEMA, HEAD_BYTES)
CERT = _loc("smart_ads/live_certification_certificate/v1", "cert")
RELEASE = _loc("smart_ads/legacy_seam_release/v1", "release")
ACT_PARITY = _loc("smart_ads/seam_parity_record/v1", "activation-parity")
CAL_LOC = _loc("smart_ads/business_calendar/v1", "calendar")
PROFILE_LOC = _loc("smart_ads/acceptance_profile/v1", "profile")
INTEGRITY = P1Integrity(key_id=_KEY_ID, key_registry_snapshot_locator=_loc("smart_ads/key_authorization_registry/v1", "reg"))
CERT_X = _loc("smart_ads/live_certification_certificate/v1", "x")
_DUMMY = {s: _loc(s, "dummy") for s in ("smart_ads/private_registry_snapshot/v1", CurationExecution.SCHEMA, DatasetCatalog.SCHEMA,
                                         DatasetCatalogCutReceipt.SCHEMA)}


class _Verifier:
    def verify_p1_envelope_signature(self, *, envelope: Any, domain_prefix: str, store: Any) -> None:
        return None


class _World:
    def __init__(self) -> None:
        self.registry: dict[bytes, Any] = {}
        self.proof_kwargs: dict[str, Any] = {}
        self.auth: dict[str, Any] = {"valid_until_utc": _EXPIRES}
        self.proof_out: dict[str, Any] = {"verified_at_utc": "2026-11-02T11:00:00.000000Z"}
        self.subject: dict[str, Any] = {}
        self.monotonic_calls = 0
        self.evidence_calls: list[Any] = []
        self.admitted: dict[bytes, Any] = {}

    def put(self, loc: ArtifactLocator, obj: Any) -> ArtifactLocator:
        self.registry[_key(loc)] = obj
        return loc

    def load_model(self, store: Any, loc: ArtifactLocator, cls: type, **kw: Any) -> Any:
        if _key(loc) not in self.registry:
            raise ClosedValidationError(f"{kw['label']}: unresolved artifact")
        return self.registry[_key(loc)]

    def load_dict(self, store: Any, loc: ArtifactLocator, **kw: Any) -> dict[str, Any]:
        return self.load_model(store, loc, object, **kw).to_dict()

    def proof(self, **kwargs: Any) -> tuple[dict[str, Any], dict[str, Any], ArtifactLocator]:
        self.proof_kwargs = kwargs
        kwargs["subject_validator"](self.subject)
        return dict(self.proof_out), dict(self.auth), kwargs["expected_result_locator"]

    def monotonic(self, previous: Any, current: Any) -> None:
        self.monotonic_calls += 1

    def evidence(self, ev: Any, *, store: Any, require_signed: bool, signature_verifier: Any = None) -> tuple[Any, Any]:
        self.evidence_calls.append(signature_verifier)
        return self.admitted[_key(ev.effect_proof_locator)], None


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> _World:
    w = _World()
    monkeypatch.setattr(m, "_load_verified_p1_model", w.load_model)
    monkeypatch.setattr(m, "_load_verified_p1_dict", w.load_dict)
    monkeypatch.setattr(npv, "_load_verified_p1_model", w.load_model)  # report lineage walks the same registry
    monkeypatch.setattr(m, "verify_non_pr4_four_record_effect_proof", w.proof)
    monkeypatch.setattr(m, "authenticate_clock_attestation", lambda clock, **kw: clock)
    monkeypatch.setattr(m, "verify_clock_monotonicity", w.monotonic)
    monkeypatch.setattr(m, "verify_operational_read_evidence", w.evidence)
    return w


def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info:
        fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")


def _activation_fields() -> dict[str, Any]:
    flag = _loc("smart_ads/consumer_feature_flag_contract/v1", "flag")
    delegation = _loc("smart_ads/ibvi_ads_delegation_context/v1", "delegation")
    return {
        "activation_result_id": "act-1", "migration_run_context_locator": RUN, "tenant_ref": "tenant:t1",
        "binding_ref": "binding:b1", "consumer_deployment_readback_locator": _loc("smart_ads/consumer_deployment_readback/v1", "rb"),
        "consumer_feature_flag_contract_locator": flag, "consumer_feature_flag_contract_digest": flag.content_digest,
        "ibvi_ads_delegation_context_locator": delegation, "ibvi_ads_delegation_context_digest": delegation.content_digest,
        "live_certification_certificate_locator": CERT, "live_certification_head_locator": HEAD,
        "live_certification_head_epoch": 1, "certified_fingerprint_digest": _SHA, "legacy_seam_release_locator": RELEASE,
        "seam_parity_record_locator": ACT_PARITY, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": "d" * 40,
        "routing_target": "/ibvi-ads", "flag_key": "smart_ads_shadow", "default_enabled": False, "shadow_mode_enabled": True,
        "activated_at_utc": "2026-11-02T12:00:00.000000Z", "shadow_authorization_expires_at_utc": _EXPIRES,
    }


def _subject(a: ShadowModeActivationResult) -> dict[str, Any]:
    subject: dict[str, Any] = {"subject_kind": "shadow_target"}
    for name in ("consumer_repository", "consumer_commit_sha", "tenant_ref", "binding_ref"):
        subject[name] = getattr(a, name)
    for name in ("migration_run_context_locator", "seam_parity_record_locator", "live_certification_certificate_locator",
                 "legacy_seam_release_locator", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_context_locator"):
        subject[name] = getattr(a, name).to_dict()
    return subject


def _install_activation(w: _World, **overrides: Any) -> ArtifactLocator:
    unsigned = ShadowModeActivationResult(**{**_activation_fields(), **overrides}, integrity=INTEGRITY)
    a = replace(unsigned, integrity=replace(INTEGRITY, content_digest=p1_content_digest(unsigned.to_dict()), signature_base64="A" * 86 + "=="))
    contract = _loc("smart_ads/ibvi_ads_delegation_contract/v1", "contract")
    common = {"migration_run_context_locator": RUN, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": "d" * 40}
    routes = {"enabled_smart_ads_route": "/ibvi-ads", "disabled_legacy_route": "legacy:direct"}
    w.put(a.consumer_deployment_readback_locator, SimpleNamespace(
        **common, live_flag_key=a.flag_key, feature_flag_contract_locator=a.consumer_feature_flag_contract_locator,
        ibvi_ads_delegation_contract_locator=contract, live_default_enabled=False, captured_at_utc="2026-11-02T10:00:00.000000Z",
        **{f"live_{k}": v for k, v in routes.items()}))
    w.put(a.consumer_feature_flag_contract_locator, SimpleNamespace(
        **common, **routes, flag_key=a.flag_key, default_enabled=False, ibvi_ads_delegation_contract_locator=contract))
    w.put(a.ibvi_ads_delegation_context_locator, SimpleNamespace(
        tenant_ref="tenant:t1", binding_ref="binding:b1", route="/ibvi-ads", issued_at_utc="2026-11-01T00:00:00Z",
        valid_until_utc="2027-01-01T00:00:00Z"))
    w.put(ACT_PARITY, SimpleNamespace(migration_run_context_locator=RUN, legacy_seam_release_locator=RELEASE, parity_status="PASS",
                                      evaluated_at_utc="2026-11-02T09:00:00.000000Z"))
    w.put(RELEASE, SimpleNamespace(migration_run_context_locator=RUN))
    w.subject = _subject(a)
    return w.put(a.locator(), a)


def _clock(now: str = "2026-11-03T00:00:00.000000Z", ident: str = "clock:c1") -> ClockAttestation:
    return ClockAttestation(ident, now, 100, "2026-11-02T23:59:00Z", "2026-11-03T00:05:00Z", 600)


def _resolved(**overrides: Any) -> ResolvedLiveCertificationState:
    fields: dict[str, Any] = {
        "head_locator": HEAD, "transition_locator": _loc("smart_ads/live_certification_transition/v1", "tr"),
        "certificate_locator": CERT, "tenant_ref": "tenant:t1", "binding_ref": "binding:b1", "resource_scope_ref": "scope:s1",
        "driver_id": "pipeboard", "driver_contract_digest": _SHA, "canonical_query_digest": _SHA, "schema_bundle_digest": _SHA,
        "resource_mapping_contract_digest": _SHA, "certificate_issued_at_utc": "2026-11-01T00:00:00Z",
        "certificate_valid_until_utc": "2027-01-31T00:00:00Z", "certified_fingerprint_digest": _SHA,
        "renewal_selection_role": "operational_renewal", "renewal_fingerprint_digest": _SHA,
    }
    return ResolvedLiveCertificationState(**{**fields, **overrides})


def _verify_activation(act_loc: ArtifactLocator, **overrides: Any) -> m.VerifiedShadowModeActivation:
    kwargs: dict[str, Any] = {
        "store": InMemoryCellObjectStore(), "activation_locator": act_loc, "effect_proof_locator": _loc("smart_ads/effect_proof/v1", "proof"),
        "clock": _clock(), "resolved_live_certification": _resolved(), "signature_verifier": _Verifier(), "allow_unpinned": True,
    }
    return m.verify_shadow_mode_activation_result(**{**kwargs, **overrides})


def test_activation_happy_path_binds_effect_proof_and_certification(world: _World) -> None:
    act_loc = _install_activation(world)
    verified = _verify_activation(act_loc, previous_clock=_clock("2026-11-02T23:00:00.000000Z", "clock:c0"))
    _expect(verified.activation_locator == act_loc and verified.authorization_valid_until_utc == _EXPIRES)
    _expect(verified.live_certification_semantics_verified is True and world.monotonic_calls == 1)
    kw = world.proof_kwargs
    _expect(kw["expected_action"] == "shadow_mode_enable" and kw["expected_dag_slot"] == "shadow_mode_effect_proof")
    _expect(kw["expected_result_schema"] == ShadowModeActivationResult.SCHEMA and kw["expected_result_locator"] == act_loc)
    _expect(kw["require_signed"] is True and isinstance(kw["signature_verifier"], _Verifier) and kw["allow_unpinned"] is True)
    _expect(kw["max_verified_at_utc_us"] == verified.clock_upper_us is not None)
    _expect(set(kw["required_predecessor_types"]) == {
        "smart_ads/certification_7b_record/v1", _HEAD_SCHEMA, "smart_ads/legacy_seam_release/v1", "smart_ads/seam_parity_record/v1",
        "smart_ads/consumer_deployment_readback/v1", "smart_ads/ibvi_ads_delegation_context/v1"})
    _expect(_verify_activation(act_loc, allow_unpinned=False).activation_locator == act_loc and world.proof_kwargs["allow_unpinned"] is False)
    _raises("allow_unpinned: expected bool", lambda: _verify_activation(act_loc, allow_unpinned=1))


def test_activation_clock_subject_and_authorization_rules(world: _World) -> None:
    act_loc = _install_activation(world)
    _raises("ClockAttestation required", lambda: _verify_activation(act_loc, clock=None))
    _raises("previous_clock: requires clock", lambda: _verify_activation(act_loc, clock=None, previous_clock=_clock(), require_signed=False))
    _expect(_verify_activation(act_loc, clock=None, require_signed=False).clock_upper_us is None)
    world.subject = {**world.subject, "tenant_ref": "tenant:other"}
    _raises("shadow_target_subject.tenant_ref", lambda: _verify_activation(act_loc))
    world.subject, world.auth = {**world.subject, "tenant_ref": "tenant:t1"}, {"valid_until_utc": "2026-12-30T00:00:00.000000Z"}
    _raises("authorization.valid_until_utc", lambda: _verify_activation(act_loc))
    world.auth, world.proof_out = {"valid_until_utc": _EXPIRES}, {"verified_at_utc": "2026-11-02T12:00:00.000001Z"}
    _raises("verified_at_utc <= activated_at_utc", lambda: _verify_activation(act_loc))
    world.proof_out = {"verified_at_utc": "2026-11-02T11:00:00.000000Z"}
    late = _install_activation(world, activated_at_utc="2026-11-05T00:00:00.000000Z")
    _raises("clock upper bound", lambda: _verify_activation(late))


@pytest.mark.parametrize(("target", "field", "value", "fragment"), [
    ("parity", "parity_status", "FAIL", "seam_parity_record.parity_status"), ("readback", "live_flag_key", "other_flag", "live_flag_key"),
    ("parity", "legacy_seam_release_locator", _loc("smart_ads/legacy_seam_release/v1", "x"), "legacy_seam_release_locator"),
    ("parity", "evaluated_at_utc", "2026-11-02T12:00:00.000001Z", "seam_parity_record.evaluated_at_utc: violates"),
    ("release", "migration_run_context_locator", _loc(RUN_CONTEXT_SCHEMA, "x"), "legacy_seam_release.migration_run"),
    ("readback", "consumer_commit_sha", "e" * 40, "consumer_deployment_readback.consumer_commit_sha"),
    ("readback", "captured_at_utc", "2026-11-02T12:00:01.000000Z", "captured_at_utc: violates"),
    ("readback", "live_enabled_smart_ads_route", "/other", "live_enabled_smart_ads_route"),
    ("readback", "live_disabled_legacy_route", "legacy:other", "live_disabled_legacy_route"),
    ("flag", "flag_key", "other_flag", "consumer_feature_flag_contract.flag_key"), ("delegation", "route", "/other", "ibvi_ads_delegation_context.route"),
    ("flag", "enabled_smart_ads_route", "/other", "consumer_feature_flag_contract.enabled_smart_ads_route"),
    ("delegation", "binding_ref", "binding:other", "ibvi_ads_delegation_context.binding_ref"),
    ("delegation", "issued_at_utc", "2026-11-02T12:00:01Z", "ibvi_ads_delegation_context.issued_at_utc: violates"),
    ("delegation", "valid_until_utc", "2026-12-30T00:00:00Z", "ibvi_ads_delegation_context.valid_until_utc: violates"),
])
def test_activation_rejects_binding_and_precondition_mismatch(world: _World, target: str, field: str, value: Any, fragment: str) -> None:
    act_loc = _install_activation(world)
    a = world.registry[_key(act_loc)]
    locs = {"parity": ACT_PARITY, "release": RELEASE, "readback": a.consumer_deployment_readback_locator,
            "flag": a.consumer_feature_flag_contract_locator, "delegation": a.ibvi_ads_delegation_context_locator}
    setattr(world.registry[_key(locs[target])], field, value)
    _raises(fragment, lambda: _verify_activation(act_loc))


def test_activation_live_certification_requirements(world: _World) -> None:
    act_loc = _install_activation(world)
    _raises("require_live_certification_state=True", lambda: _verify_activation(act_loc, resolved_live_certification=None))
    relaxed = _verify_activation(act_loc, resolved_live_certification=None, require_live_certification_state=False)
    _expect(relaxed.live_certification_semantics_verified is False)
    _raises("expected bool", lambda: _verify_activation(act_loc, require_live_certification_state=1))
    _raises("ResolvedLiveCertificationState", lambda: _verify_activation(act_loc, resolved_live_certification=object()))
    _raises("certificate_valid_until_utc", lambda: _verify_activation(act_loc, resolved_live_certification=_resolved(certificate_valid_until_utc="2026-12-30T00:00:00Z")))
    for name, value in (("head_locator", _loc(_HEAD_SCHEMA, "x")), ("certificate_locator", _loc("smart_ads/live_certification_certificate/v1", "x")),
                        ("certified_fingerprint_digest", "sha256:" + "f" * 64), ("tenant_ref", "tenant:x")):
        _raises(f"resolved_live_certification.{name}", lambda: _verify_activation(act_loc, resolved_live_certification=_resolved(**{name: value})))


def _install_profile(w: _World, **overrides: Any) -> None:
    days = [datetime.date(2026, 11, 2) + datetime.timedelta(days=i) for i in range(28)]
    w.put(CAL_LOC, BusinessCalendar(
        "cal-1", "America/Sao_Paulo", "2026-11-02", "2026-11-29",
        tuple(d.isoformat() for d in days if d.weekday() < 5), tuple(d.isoformat() for d in days if d.weekday() >= 5), True))
    fields: dict[str, Any] = {
        "profile_id": "profile-1", "migration_run_context_locator": RUN, "business_calendar_locator": CAL_LOC,
        "business_calendar_digest": CAL_LOC.content_digest, "reporting_timezone": "America/Sao_Paulo",
        "metric_set": ACCEPTANCE_METRIC_SET, "parity_rules_digest": _SHA, "operator_roles": (_OPERATOR,),
        "live_certification_head_locator": HEAD, "live_certification_head_epoch": 1, "certified_fingerprint_digest": _SHA,
        "issued_at_utc": "2026-11-01T00:00:00.000000Z", "valid_until_utc": "2026-12-31T00:00:00.000000Z",
    }
    w.put(PROFILE_LOC, AcceptanceProfile(**{**fields, **overrides}))


def _install_reads(w: _World, tag: str, report_loc: ArtifactLocator, executed: str) -> dict[str, Any]:
    ev, proof = _loc("smart_ads/operational_read_evidence/v1", tag), _loc("smart_ads/effect_proof/v1", tag)  # report -> snapshot -> manifest
    reads = {"operational_read_evidence_locators": (ev,), "operational_read_effect_proof_locators": (proof,),
             "operational_read_effect_proof_set_digest": operational_read_effect_proof_set_digest((proof,))}
    gm = w.put(_loc(GenerationManifest.SCHEMA, tag), GenerationManifest(
        RUN, f"gen-{tag}", _PK, None, "2026-11-01T00:00:00Z", 0, _SHA, *list(_DUMMY.values())[:3], (ev,), (ParquetObjectLocator(_PK, _SHA, 8),)))
    snap = w.put(_loc(DatasetSnapshot.SCHEMA, tag), DatasetSnapshot(
        f"snapshot:{tag}", 1, _DUMMY[DatasetCatalog.SCHEMA], _DUMMY[DatasetCatalogCutReceipt.SCHEMA], "2026-11-01T00:00:00Z",
        (ActivePartitionHead(_PK, 1, gm),)))
    report = object.__new__(ReportExecution)  # lineage/read/time fields only; full construction is covered by reporting tests
    _mut(report, migration_run_context_locator=RUN, dataset_snapshot_locator=snap, executed_at_utc=executed, **reads)
    w.put(report_loc, report)
    w.put(ev, SimpleNamespace(migration_run_context_locator=RUN, effect_proof_locator=proof))
    prereq = SimpleNamespace(live_certification_head_locator=HEAD, live_certification_certificate_locator=CERT)
    w.admitted[_key(proof)] = SimpleNamespace(collection_purpose="operational_read", purpose_prerequisite_locators=prereq)
    return reads


def _common_token(idx: int, decided: str) -> dict[str, Any]:
    return {
        "token_id": f"token-{idx}", "migration_run_context_locator": RUN, "acceptance_profile_locator": PROFILE_LOC,
        "business_calendar_locator": CAL_LOC, "live_certification_head_locator": HEAD, "live_certification_head_epoch": 1,
        "certified_fingerprint_digest": _SHA, "operator_principal_ref": _OPERATOR, "decided_at_utc": decided, "integrity": INTEGRITY,
    }


Mutator = Callable[[int, dict[str, Any]], None]


def _install_daily(w: _World, mutate: Mutator | None = None, *, dates: tuple[str, ...] | None = None) -> list[ArtifactLocator]:
    _install_profile(w)
    locs: list[ArtifactLocator] = []
    for idx, day in enumerate(dates or ("2026-11-02", "2026-11-03", "2026-11-04", "2026-11-05", "2026-11-06")):
        parity = w.put(_loc("smart_ads/seam_parity_record/v1", f"p{idx}"), SimpleNamespace(
            parity_status="PASS", migration_run_context_locator=RUN, legacy_seam_release_locator=RELEASE,
            evaluated_at_utc=f"{day}T23:00:00.000000Z"))
        report = _loc("smart_ads/report_execution/v1", f"d{idx}")
        fields = {**_common_token(idx, f"{day}T23:30:00.000000Z"), **_install_reads(w, f"d{idx}", report, f"{day}T22:00:00Z"),
                  "business_date": day, "report_execution_locator": report, "reconciliation_locator": parity,
                  "operator_decision": "accepted", "predecessor_daily_token_locator": locs[-1] if locs else None}
        if mutate is not None:
            mutate(idx, fields)
        locs.append(w.put(DailyAcceptanceToken(**fields).locator(), DailyAcceptanceToken(**fields)))
    return locs


def _install_weekly(w: _World, mutate: Mutator | None = None, *, mondays: tuple[str, ...] = _MONDAYS) -> list[ArtifactLocator]:
    _install_profile(w)
    locs: list[ArtifactLocator] = []
    for idx, monday in enumerate(mondays):
        end = (datetime.date.fromisoformat(monday) + datetime.timedelta(days=6)).isoformat()
        report = _loc("smart_ads/report_execution/v1", f"w{idx}")
        fields = {**_common_token(idx, f"{end}T22:00:00.000000Z"), **_install_reads(w, f"w{idx}", report, f"{end}T20:00:00Z"),
                  "week_start_date": monday, "week_end_date": end, "draft_report_evidence_locator": report,
                  "operational_decision": "accepted", "predecessor_weekly_token_locator": locs[-1] if locs else None}
        if mutate is not None:
            mutate(idx, fields)
        locs.append(w.put(WeeklyAcceptanceToken(**fields).locator(), WeeklyAcceptanceToken(**fields)))
    return locs


def _chain_kwargs(locs: list[ArtifactLocator], **overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "store": InMemoryCellObjectStore(), "token_locators": locs, "acceptance_profile_locator": PROFILE_LOC,
        "expected_certificate_locator": CERT, "expected_operator_key_ids": {_OPERATOR: _KEY_ID}, "signature_verifier": _Verifier(),
        "resolved_live_certification": _resolved(),
    }
    return {**kwargs, **overrides}


def _daily(locs: list[ArtifactLocator], **overrides: Any) -> m.VerifiedAcceptanceChain:
    return m.verify_daily_acceptance_chain(**_chain_kwargs(locs, **overrides))


def _weekly(locs: list[ArtifactLocator], **overrides: Any) -> m.VerifiedAcceptanceChain:
    return m.verify_weekly_acceptance_chain(**_chain_kwargs(locs, **overrides))


def _at(idx: int, **values: Any) -> Mutator:
    def mutate(i: int, fields: dict[str, Any]) -> None:
        if i == idx:
            fields.update(values)
    return mutate


def test_daily_chain_happy_path(world: _World) -> None:
    locs = _install_daily(world)
    chain = _daily(locs, excluded_parity_locator=ACT_PARITY, expected_legacy_seam_release_locator=RELEASE,
                   shadow_window_start_utc="2026-11-02T12:00:00.000000Z", shadow_window_end_utc=_EXPIRES)
    _expect(len(chain.tokens) == 5 and chain.head_locator == HEAD and chain.head_epoch == 1)
    _expect(chain.certified_fingerprint_digest == _SHA and chain.live_certification_semantics_verified is True)
    _expect(len(chain.operational_read_evidence_locators) == 5 and len(chain.operational_read_effect_proof_locators) == 5)
    _expect(len(world.evidence_calls) == 5 and all(isinstance(v, _Verifier) for v in world.evidence_calls))


def test_weekly_chain_happy_path_and_standalone_live_certification(world: _World) -> None:
    locs = _install_weekly(world)
    _expect(len(_weekly(locs).tokens) == 4 and _weekly(locs).live_certification_semantics_verified is True)
    _raises("resolved_live_certification: required when require_live_certification_state=True", lambda: _weekly(locs, resolved_live_certification=None))
    relaxed = _weekly(locs, expected_certificate_locator=None, require_live_certification_state=False, resolved_live_certification=None)
    _expect(relaxed.live_certification_semantics_verified is False)
    _raises("expected_certificate_locator: required", lambda: _weekly(locs, expected_certificate_locator=None))
    _raises("resolved_live_certification.certificate_locator", lambda: _weekly(locs, resolved_live_certification=_resolved(certificate_locator=CERT_X)))
    _raises("resolved_live_certification.head_locator", lambda: _weekly(locs, resolved_live_certification=_resolved(head_locator=_loc(_HEAD_SCHEMA, "x"))))
    _raises("resolved_live_certification.certified_fingerprint_digest", lambda: _weekly(
        locs, resolved_live_certification=_resolved(certified_fingerprint_digest="sha256:" + "f" * 64)))
    _raises("precedes weekly_acceptance_chain last decided_at_utc", lambda: _weekly(
        locs, resolved_live_certification=_resolved(certificate_valid_until_utc="2026-11-29T00:00:00Z")))
    _raises("expected ResolvedLiveCertificationState", lambda: _weekly(locs, resolved_live_certification=object()))


def test_chain_token_count_distinct_reports_and_predecessors(world: _World) -> None:
    daily = _install_daily(world)
    _raises("expected exactly 5", lambda: _daily(daily[:4]))
    _raises("duplicate token locator", lambda: _daily([*daily[:4], daily[0]]))
    weekly = _install_weekly(world)
    _raises("expected exactly 4", lambda: _weekly([*weekly, weekly[0]]))
    _raises("duplicate token locator", lambda: _weekly([*weekly[:3], weekly[0]]))
    _raises("expected sequence", lambda: _weekly("not-a-sequence"))  # type: ignore[arg-type]
    shared_daily = _loc("smart_ads/report_execution/v1", "d0")
    _raises("duplicate report_execution_locator", lambda: _daily(_install_daily(world, _at(3, report_execution_locator=shared_daily))))
    shared_weekly = _loc("smart_ads/report_execution/v1", "w0")
    _raises("duplicate draft_report_evidence_locator", lambda: _weekly(_install_weekly(world, _at(2, draft_report_evidence_locator=shared_weekly))))
    _raises("tokens[2].predecessor_daily_token_locator", lambda: _daily(_install_daily(world, _at(2, predecessor_daily_token_locator=None))))
    stray = _loc("smart_ads/weekly_acceptance_token/v1", "stray")
    _raises("tokens[0].predecessor_weekly_token_locator", lambda: _weekly(_install_weekly(world, _at(0, predecessor_weekly_token_locator=stray))))


def test_daily_dates_unbroken_and_weekly_weeks_consecutive_and_covered(world: _World) -> None:
    gap = _install_daily(world, dates=("2026-11-02", "2026-11-03", "2026-11-04", "2026-11-05", "2026-11-09"))
    _raises("unbroken calendar business-day slice", lambda: _daily(gap))
    across_weekend = _install_daily(world, dates=("2026-11-05", "2026-11-06", "2026-11-09", "2026-11-10", "2026-11-11"))
    _expect(len(_daily(across_weekend).tokens) == 5)
    _raises("weeks must be consecutive", lambda: _weekly(_install_weekly(world, mondays=("2026-11-02", "2026-11-09", "2026-11-23", "2026-11-30"))))
    _raises("not covered by the business calendar", lambda: _weekly(_install_weekly(world, mondays=("2026-11-09", "2026-11-16", "2026-11-23", "2026-11-30"))))


def test_daily_parity_rules(world: _World) -> None:
    locs = _install_daily(world)
    first = world.registry[_key(locs[0])]
    _raises("reused or excluded", lambda: _daily(locs, excluded_parity_locator=first.reconciliation_locator))
    _raises("legacy_seam_release_locator", lambda: _daily(locs, expected_legacy_seam_release_locator=_loc("smart_ads/legacy_seam_release/v1", "x")))
    parity = world.registry[_key(world.registry[_key(locs[2])].reconciliation_locator)]
    parity.evaluated_at_utc = "2026-11-04T02:00:00.000000Z"
    _raises("local date differs from business_date", lambda: _daily(locs))
    parity.evaluated_at_utc = "2026-11-05T02:59:59.000000Z"
    _raises("evaluated_at_utc: later than decided_at_utc", lambda: _daily(locs))
    parity.evaluated_at_utc, parity.parity_status = "2026-11-04T23:00:00.000000Z", "FAIL"
    _raises("parity_status", lambda: _daily(locs))
    parity.parity_status, parity.legacy_seam_release_locator = "PASS", _loc("smart_ads/legacy_seam_release/v1", "y")
    _raises("legacy_seam_release_locator", lambda: _daily(locs))
    _raises("reused or excluded", lambda: _daily(_install_daily(world, _at(1, reconciliation_locator=_loc("smart_ads/seam_parity_record/v1", "p0")))))


@pytest.mark.parametrize(("field", "value", "fragment"), [
    ("operator_decision", "rejected", "operator_decision"),
    ("live_certification_head_epoch", 2, "live_certification_head_epoch"),
    ("certified_fingerprint_digest", "sha256:" + "e" * 64, "certified_fingerprint_digest"),
    ("migration_run_context_locator", _loc(RUN_CONTEXT_SCHEMA, "other"), "migration_run_context_locator"),
    ("operator_principal_ref", "principal:intruder", "not in acceptance_profile.operator_roles"),
    ("integrity", replace(INTEGRITY, key_id=_OTHER_KEY_ID), "integrity.key_id"),
])
def test_daily_token_field_violations(world: _World, field: str, value: Any, fragment: str) -> None:
    _raises(fragment, lambda: _daily(_install_daily(world, _at(3, **{field: value}))))


def test_chain_decision_time_rules(world: _World) -> None:
    _raises("not monotonic", lambda: _weekly(_install_weekly(world, _at(3, decided_at_utc="2026-11-22T21:00:00.000000Z"))))
    _raises("local date precedes the end of the accepted period", lambda: _weekly(_install_weekly(world, _at(0, decided_at_utc="2026-11-08T02:59:59.000000Z"))))
    _raises("later than decided_at_utc", lambda: _daily(_install_daily(world, _at(0, decided_at_utc="2026-11-02T22:30:00.000000Z"))))
    locs = _install_daily(world)
    _raises("shadow window", lambda: _daily(locs, shadow_window_end_utc="2026-11-05T00:00:00.000000Z"))
    _raises("precedes shadow window start", lambda: _daily(locs, shadow_window_start_utc="2026-11-03T00:00:00.000000Z"))
    _raises("must not be after", lambda: _daily(locs, shadow_window_start_utc=_EXPIRES, shadow_window_end_utc="2026-11-01T00:00:00.000000Z"))
    _install_profile(world, valid_until_utc="2026-11-04T00:00:00.000000Z")
    _raises("outside acceptance profile validity", lambda: _daily(locs))
    locs = _install_daily(world)
    report = world.registry[_key(world.registry[_key(locs[1])].report_execution_locator)]
    _mut(report, executed_at_utc="2026-11-03T02:00:00Z"); _raises("report_execution.executed_at_utc: local date outside the accepted period", lambda: _daily(locs))
    _mut(report, executed_at_utc="2026-11-03T23:45:00Z"); _raises("report_execution.executed_at_utc: later than decided_at_utc", lambda: _daily(locs))
    weekly = _install_weekly(world)
    _mut(world.registry[_key(world.registry[_key(weekly[2])].draft_report_evidence_locator)], executed_at_utc="2026-11-16T02:00:00Z")
    _raises("local date outside the accepted period", lambda: _weekly(weekly))
    _raises("evaluated_at_utc: precedes shadow window start", lambda: _daily(_install_daily(world), shadow_window_start_utc="2026-11-03T12:00:00.000000Z"))
    _raises("accepted period precedes the shadow window start", lambda: _weekly(_install_weekly(world), shadow_window_start_utc="2026-11-03T12:00:00.000000Z"))
    _raises("ends after the shadow window end", lambda: _weekly(_install_weekly(world), shadow_window_end_utc="2026-11-29T02:00:00.000000Z"))
    _mut(world.registry[_key(world.registry[_key(locs[0])].reconciliation_locator)], evaluated_at_utc="2026-11-02T23:10:00Z")
    _raises("report_execution.executed_at_utc: precedes shadow window start", lambda: _daily(locs, shadow_window_start_utc="2026-11-02T23:05:00Z"))
    _raises("reconciliation_locator.evaluated_at_utc: precedes shadow window start", lambda: _daily(locs, shadow_window_start_utc="2026-11-02T23:15:00Z"))


def test_chain_operator_keys_profile_and_calendar_rules(world: _World) -> None:
    locs = _install_weekly(world)
    _raises("expected_operator_key_ids: required", lambda: _weekly(locs, expected_operator_key_ids=None))
    _raises("integrity.key_id", lambda: _weekly(locs, expected_operator_key_ids={"principal:other": _KEY_ID}))
    _raises("expected mapping", lambda: _weekly(locs, expected_operator_key_ids=[_KEY_ID]))
    _expect(len(_weekly(locs, expected_operator_key_ids=None, require_signed=False, signature_verifier=None).tokens) == 4)
    _install_profile(world, business_calendar_digest="sha256:" + "9" * 64)
    _raises("business_calendar_digest", lambda: _weekly(locs))
    _install_profile(world, operator_roles=("principal:other",))
    _raises("not in acceptance_profile.operator_roles", lambda: _weekly(locs))
    _install_profile(world, live_certification_head_epoch=7)
    _raises("live_certification_head_epoch", lambda: _weekly(locs))


def test_chain_report_lineage_and_evidence_rules(world: _World) -> None:
    locs = _install_weekly(world)
    token = world.registry[_key(locs[1])]
    report = world.registry[_key(token.draft_report_evidence_locator)]
    _mut(report, operational_read_effect_proof_set_digest="sha256:" + "8" * 64)
    _raises("operational_read_effect_proof_set_digest", lambda: _weekly(locs))
    _mut(report, operational_read_effect_proof_set_digest=token.operational_read_effect_proof_set_digest, migration_run_context_locator=_loc(RUN_CONTEXT_SCHEMA, "x"))
    _raises("report_execution.migration_run_context_locator", lambda: _weekly(locs))
    _mut(report, migration_run_context_locator=RUN)
    snapshot = world.registry[_key(report.dataset_snapshot_locator)]
    manifest = world.registry[_key(snapshot.partition_heads[0].generation_manifest_locator)]
    extra = sort_artifact_locators((*manifest.operational_read_evidence_locators, _loc("smart_ads/operational_read_evidence/v1", "unreported")))
    world.put(snapshot.partition_heads[0].generation_manifest_locator, replace(manifest, operational_read_evidence_locators=extra))
    _raises("!= snapshot lineage union", lambda: _weekly(locs))
    world.put(snapshot.partition_heads[0].generation_manifest_locator, manifest)
    evidence = world.registry[_key(token.operational_read_evidence_locators[0])]
    proof, evidence.effect_proof_locator = evidence.effect_proof_locator, _loc("smart_ads/effect_proof/v1", "stray")
    world.admitted[_key(evidence.effect_proof_locator)] = world.admitted[_key(proof)]
    _raises("differ from evidence-derived proofs", lambda: _weekly(locs))
    evidence.migration_run_context_locator = _loc(RUN_CONTEXT_SCHEMA, "x")
    _raises("operational_read_evidence[0].migration_run_context_locator", lambda: _weekly(locs))


@pytest.mark.parametrize(("attr", "value", "fragment"), [
    ("collection_purpose", "certification_read", "collection_purpose"),
    ("head", _loc(_HEAD_SCHEMA, "x"), "admitted.live_certification_head_locator"),
    ("cert", _loc("smart_ads/live_certification_certificate/v1", "x"), "admitted.live_certification_certificate_locator"),
])
def test_chain_admitted_collection_rules(world: _World, attr: str, value: Any, fragment: str) -> None:
    locs = _install_daily(world)
    admitted = world.admitted[_key(world.registry[_key(locs[2])].operational_read_effect_proof_locators[0])]
    target, name = {"collection_purpose": (admitted, "collection_purpose"), "head": (admitted.purpose_prerequisite_locators, "live_certification_head_locator"),
                    "cert": (admitted.purpose_prerequisite_locators, "live_certification_certificate_locator")}[attr]
    setattr(target, name, value)
    _raises(fragment, lambda: _daily(locs))


def test_module_structural_constraints_and_imported_effect_verifier() -> None:
    _expect(m.verify_non_pr4_four_record_effect_proof is verify_non_pr4_four_record_effect_proof)
    params = inspect.signature(verify_non_pr4_four_record_effect_proof).parameters
    _expect({"required_predecessor_types", "allow_unpinned", "max_verified_at_utc_us", "expected_key_ids", "subject_validator"} <= set(params))
    for path in (_MODULE_PATH, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1  # type: ignore[operator]
                _expect(span <= 49, f"{path.name}:{node.name} spans {span} lines")
    module_source = _MODULE_PATH.read_text(encoding="utf-8")
    _expect(not any(isinstance(n, ast.Assert) for n in ast.walk(ast.parse(module_source))), "ast.Assert in module")
    _expect("zoneinfo" not in module_source and ".astimezone" not in module_source, "pure layer must not use tzdata")
    _expect({"VerifiedShadowModeActivation", "VerifiedAcceptanceChain", "verify_shadow_mode_activation_result",
             "verify_daily_acceptance_chain", "verify_weekly_acceptance_chain"} <= set(m.__all__))
