"""Operational-read proof set / shadow acceptance record verifier tests (real S13 contracts, registry-backed loaders)."""
from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import replace
import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads import application as app
from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import non_pr4_effect_verification as npv
from smart_ads.application import shadow_acceptance_verification as sav
from smart_ads.application import shadow_proof_verification as spv
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import EffectProof, sort_artifact_locators
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256, p1_content_digest
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, operational_read_effect_proof_set_digest
from smart_ads.contracts.shadow_calendar import ACCEPTANCE_METRIC_SET, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord, ShadowModeActivationResult
from smart_ads.domain.catalog import ActivePartitionHead, DatasetCatalog, DatasetCatalogCutReceipt, DatasetSnapshot, GenerationManifest, ParquetObjectLocator
from smart_ads.domain.curation import CurationExecution
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract.test_schema_descriptor_parity import _pr4_instances, _pr5_instances
from tests.unit import test_shadow_acceptance_verification as base
from tests.unit.test_curation_and_catalog import CurationWorld, _make_prereqs
from tests.unit.test_non_pr4_effect_verification import _build, _Ed25519Verifier, _gen_key, _Key, _pins, _World as _EffWorld
from tools.governance import p1 as gov_p1

_MODULE_PATH = Path(spv.__file__).resolve()
_HEAD_SCHEMA = "smart_ads/live_certification_head/v1"
_HEAD_BYTES = base.HEAD_BYTES
_ASSEMBLED = "2026-11-30T00:00:00.000000Z"
_ACCEPTED = "2026-11-30T12:00:00.000000Z"
_EFFECT_PROOF = base._loc("smart_ads/effect_proof/v1", "shadow-proof")
_EVIDENCE_FIELDS = (
    ("operational_read_evidence_locators", "operational_read_evidence_set_digest", OperationalReadEvidence.SCHEMA),
    ("operational_read_effect_proof_locators", "operational_read_effect_proof_set_digest", EffectProof.SCHEMA),
)
_expect = base._expect
_raises = base._raises
_key = base._key
Edit = Callable[[dict[str, Any]], None]


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> base._World:
    w = base._World()
    monkeypatch.setattr(sav, "_load_verified_p1_model", w.load_model)
    monkeypatch.setattr(sav, "_load_verified_p1_dict", w.load_dict)
    monkeypatch.setattr(npv, "_load_verified_p1_model", w.load_model)
    monkeypatch.setattr(sav, "verify_non_pr4_four_record_effect_proof", w.proof)
    monkeypatch.setattr(sav, "authenticate_clock_attestation", lambda clock, **kw: clock)
    monkeypatch.setattr(sav, "verify_clock_monotonicity", w.monotonic)
    monkeypatch.setattr(sav, "verify_operational_read_evidence", w.evidence)
    monkeypatch.setattr(spv, "_load_verified_p1_dict", w.load_dict)
    return w


def _late_clock(now: str = "2026-12-01T00:00:00.000000Z", ident: str = "clock:c2") -> ClockAttestation:
    return ClockAttestation(ident, now, 100, "2026-11-30T23:59:00Z", "2026-12-01T00:05:00Z", 600)


def _sign(obj: Any) -> Any:
    integrity = replace(base.INTEGRITY, content_digest=p1_content_digest(obj.to_dict()), signature_base64="A" * 86 + "==")
    return replace(obj, integrity=integrity)


def _digest(locs: tuple[ArtifactLocator, ...]) -> str:
    return jcs_sha256([loc.to_dict() for loc in locs])


def _token_union(w: base._World, locs: list[ArtifactLocator], field: str, schema: str) -> tuple[ArtifactLocator, ...]:
    merged = {_key(loc): loc for t in locs for loc in getattr(w.registry[_key(t)], field)}
    return sort_artifact_locators(merged.values(), expected_type=schema)


def _install_proof_set(w: base._World, locs: list[ArtifactLocator], edit: Edit | None = None) -> ArtifactLocator:
    fields: dict[str, Any] = {
        "proof_set_id": "ps-1", "migration_run_context_locator": base.RUN, "acceptance_profile_locator": base.PROFILE_LOC,
        "live_certification_head_locator": base.HEAD, "live_certification_head_epoch": 1,
        "certified_fingerprint_digest": base._SHA, "assembled_at_utc": _ASSEMBLED,
    }
    for name, _, schema in _EVIDENCE_FIELDS:
        fields[name] = _token_union(w, locs, name, schema)
    if edit is not None:
        edit(fields)
    for name, digest_name, schema in _EVIDENCE_FIELDS:
        fields[name] = sort_artifact_locators(fields[name], expected_type=schema)
        fields[digest_name] = _digest(fields[name])
    ps = _sign(OperationalReadProofSet(**fields, integrity=base.INTEGRITY))
    return w.put(ps.locator(), ps)


def _install_record(w: base._World, s: SimpleNamespace, **overrides: Any) -> ArtifactLocator:
    ps = w.registry[_key(s.ps)]
    fields: dict[str, Any] = {
        "shadow_acceptance_id": "sa-1", "migration_run_context_locator": base.RUN,
        "acceptance_profile_locator": base.PROFILE_LOC, "business_calendar_locator": base.CAL_LOC,
        "shadow_mode_effect_proof_locator": _EFFECT_PROOF, "shadow_mode_activation_result_locator": s.act,
        "live_certification_head_locator": base.HEAD, "live_certification_head_epoch": 1,
        "certified_fingerprint_digest": base._SHA, "daily_token_locators": tuple(s.daily),
        "weekly_token_locators": tuple(s.weekly), "operational_read_proof_set_locator": s.ps,
        "operational_read_evidence_set_digest": ps.operational_read_evidence_set_digest,
        "operational_read_effect_proof_set_digest": ps.operational_read_effect_proof_set_digest,
        "accepted_at_utc": _ACCEPTED,
    }
    record = _sign(ShadowAcceptanceRecord(**{**fields, **overrides}, integrity=base.INTEGRITY))
    return w.put(record.locator(), record)


def _scenario(
    w: base._World, *, daily_mutate: base.Mutator | None = None, act: dict[str, Any] | None = None,
    ps_edit: Edit | None = None, **record_overrides: Any,
) -> SimpleNamespace:
    s = SimpleNamespace(act=base._install_activation(w, **(act or {})))
    s.daily = base._install_daily(w, daily_mutate)
    s.weekly = base._install_weekly(w)
    s.ps = _install_proof_set(w, [*s.daily, *s.weekly], ps_edit)
    s.record = _install_record(w, s, **record_overrides)
    s.store = InMemoryCellObjectStore()
    s.store.put_bytes(_HEAD_BYTES)
    return s


def _ps(s: SimpleNamespace, **overrides: Any) -> spv.VerifiedOperationalReadProofSet:
    kwargs: dict[str, Any] = {
        "store": s.store, "proof_set_locator": s.ps, "daily_token_locators": s.daily, "weekly_token_locators": s.weekly,
        "clock": _late_clock(), "resolved_live_certification": base._resolved(),
        "excluded_parity_locator": base.ACT_PARITY, "expected_legacy_seam_release_locator": base.RELEASE,
        "expected_operator_key_ids": {base._OPERATOR: base._KEY_ID}, "signature_verifier": base._Verifier(),
    }
    return spv.verify_operational_read_proof_set(**{**kwargs, **overrides})


def _rec(s: SimpleNamespace, **overrides: Any) -> spv.VerifiedShadowAcceptanceRecord:
    kwargs: dict[str, Any] = {
        "store": s.store, "record_locator": s.record, "clock": _late_clock(), "resolved_live_certification": base._resolved(),
        "expected_operator_key_ids": {base._OPERATOR: base._KEY_ID}, "signature_verifier": base._Verifier(), "allow_unpinned": True,
        "current_live_certification_head_bytes": _HEAD_BYTES, "current_live_certification_head_locator": base.HEAD,
    }
    return spv.verify_shadow_acceptance_record(**{**kwargs, **overrides})


def _unsigned() -> dict[str, Any]:
    return {"clock": None, "require_signed": False, "signature_verifier": None, "expected_operator_key_ids": None}


def test_proof_set_happy_path_derives_nine_token_union(world: base._World) -> None:
    s = _scenario(world)
    verified = _ps(s, previous_clock=_late_clock("2026-11-30T23:59:30.000000Z", "clock:c1"))
    _expect(verified.proof_set_locator == s.ps and world.monotonic_calls == 1)
    _expect(len(verified.daily_chain.tokens) == 5 and len(verified.weekly_chain.tokens) == 4)
    _expect(len(verified.operational_read_evidence_locators) == 9)
    _expect(len(verified.operational_read_effect_proof_locators) == 9)
    _expect(verified.live_certification_semantics_verified is True and len(world.evidence_calls) == 9)
    _expect(verified.clock_lower_us is not None and verified.clock_upper_us is not None)
    ps = verified.proof_set
    _expect(ps.operational_read_effect_proof_set_digest == _digest(verified.operational_read_effect_proof_locators))


def test_proof_set_clock_is_mandatory_when_signed(world: base._World) -> None:
    s = _scenario(world)
    _raises("ClockAttestation required", lambda: _ps(s, clock=None))
    _raises("previous_clock: requires clock", lambda: _ps(s, **{**_unsigned(), "previous_clock": _late_clock()}))
    relaxed = _ps(s, **_unsigned())
    _expect(relaxed.clock_lower_us is None and relaxed.clock_upper_us is None)


def test_proof_set_rejects_assembly_after_clock_or_before_decisions(world: base._World) -> None:
    s = _scenario(world)
    _raises("assembled_at_utc: later than the authenticated clock", lambda: _ps(s, clock=base._clock()))

    def early(fields: dict[str, Any]) -> None:
        fields["assembled_at_utc"] = "2026-11-29T00:00:00.000000Z"

    _raises("precedes the last acceptance decision", lambda: _ps(_scenario(world, ps_edit=early)))


def test_proof_set_rejects_extra_evidence(world: base._World) -> None:
    def extra(fields: dict[str, Any]) -> None:
        stray = base._loc(OperationalReadEvidence.SCHEMA, "stray")
        fields["operational_read_evidence_locators"] = (*fields["operational_read_evidence_locators"], stray)

    _raises("operational_read_evidence_locators: does not equal", lambda: _ps(_scenario(world, ps_edit=extra)))


def test_proof_set_rejects_missing_effect_proof(world: base._World) -> None:
    def missing(fields: dict[str, Any]) -> None:
        fields["operational_read_effect_proof_locators"] = fields["operational_read_effect_proof_locators"][1:]

    _raises("operational_read_effect_proof_locators: does not equal", lambda: _ps(_scenario(world, ps_edit=missing)))


@pytest.mark.parametrize(("field", "value", "fragment"), [
    ("live_certification_head_epoch", 2, "operational_read_proof_set.live_certification_head_epoch"),
    ("migration_run_context_locator", base._loc(RUN_CONTEXT_SCHEMA, "x"), "operational_read_proof_set.migration_run"),
    ("acceptance_profile_locator", base._loc("smart_ads/acceptance_profile/v1", "x"), "unresolved artifact"),
])
def test_proof_set_identity_mismatch(world: base._World, field: str, value: Any, fragment: str) -> None:
    def edit(fields: dict[str, Any]) -> None:
        fields[field] = value

    _raises(fragment, lambda: _ps(_scenario(world, ps_edit=edit)))


def test_proof_set_live_certification_requirements(world: base._World) -> None:
    s = _scenario(world)
    _raises("required when require_live_certification_state=True", lambda: _ps(s, resolved_live_certification=None))
    _raises("expected ResolvedLiveCertificationState", lambda: _ps(s, resolved_live_certification=object()))
    _raises("expected bool", lambda: _ps(s, require_live_certification_state="yes"))
    short = base._resolved(certificate_valid_until_utc="2026-11-29T00:00:00Z")
    _raises("precedes operational_read_proof_set.assembled_at_utc", lambda: _ps(s, resolved_live_certification=short))
    other_head = base._resolved(head_locator=base._loc(_HEAD_SCHEMA, "x"))
    _raises("resolved_live_certification.head_locator", lambda: _ps(s, resolved_live_certification=other_head))
    other_fp = base._resolved(certified_fingerprint_digest="sha256:" + "f" * 64)
    _raises("certified_fingerprint_digest", lambda: _ps(s, resolved_live_certification=other_fp))
    other_cert = base._resolved(certificate_locator=base._loc("smart_ads/live_certification_certificate/v1", "x"))
    _raises("admitted.live_certification_certificate_locator", lambda: _ps(s, resolved_live_certification=other_cert))
    relaxed = _ps(s, resolved_live_certification=None, require_live_certification_state=False)
    _expect(relaxed.live_certification_semantics_verified is False)


def test_proof_set_chain_inputs_are_verified(world: base._World) -> None:
    s = _scenario(world)
    _raises("expected exactly 5", lambda: _ps(s, daily_token_locators=s.daily[:4]))
    _raises("expected exactly 4", lambda: _ps(s, weekly_token_locators=s.weekly[:3]))
    _raises("expected_operator_key_ids: required", lambda: _ps(s, expected_operator_key_ids=None))
    _raises("integrity.key_id", lambda: _ps(s, expected_operator_key_ids={base._OPERATOR: base._OTHER_KEY_ID}))
    _raises("operational_read_proof_set_locator", lambda: _ps(s, proof_set_locator=s.record))


_NO_HEAD = {"current_live_certification_head_bytes": None, "current_live_certification_head_locator": None}


def test_record_happy_path_with_head_continuity(world: base._World) -> None:
    s = _scenario(world)
    verified = _rec(s)
    _expect(verified.record_locator == s.record and verified.head_continuity_verified is True)
    _expect(verified.activation.activation_locator == s.act and verified.proof_set.proof_set_locator == s.ps)
    _expect(verified.live_certification_semantics_verified is True and verified.proof_set.weekly_chain.live_certification_semantics_verified)
    _expect(world.proof_kwargs["expected_result_locator"] == s.act and world.proof_kwargs["allow_unpinned"] is True)
    _expect(verified.clock_upper_us is not None)
    _expect(_rec(s, allow_unpinned=False).record_locator == s.record and world.proof_kwargs["allow_unpinned"] is False)
    _raises("current_live_certification_head_bytes/_locator: required", lambda: _rec(s, **_NO_HEAD))
    _expect(_rec(s, **_NO_HEAD, allow_unverified_head_continuity=True).head_continuity_verified is False)
    _expect(_rec(s, **_NO_HEAD, require_live_certification_state=False).head_continuity_verified is False)
    _raises("allow_unverified_head_continuity: expected bool", lambda: _rec(s, allow_unverified_head_continuity="yes"))


def test_record_clock_rules(world: base._World) -> None:
    s = _scenario(world)
    _raises("ClockAttestation required", lambda: _rec(s, clock=None))
    _raises("accepted_at_utc: later than the authenticated clock", lambda: _rec(s, clock=base._clock()))
    _rec(s, previous_clock=_late_clock("2026-11-30T23:59:30.000000Z", "clock:c1"))
    _expect(world.monotonic_calls >= 1)
    relaxed = _rec(s, **_unsigned())
    _expect(relaxed.clock_lower_us is None and relaxed.activation.clock_upper_us is None)


def test_record_rejects_activation_parity_reused_as_daily_reconciliation(world: base._World) -> None:
    def reuse(idx: int, fields: dict[str, Any]) -> None:
        if idx == 0:
            fields["reconciliation_locator"] = base.ACT_PARITY

    _raises("reused or excluded", lambda: _rec(_scenario(world, daily_mutate=reuse)))


def test_record_tokens_must_fall_inside_authorization_window(world: base._World) -> None:
    s = _scenario(world, act={"activated_at_utc": "2026-11-03T00:00:00.000000Z"})
    _raises("outside shadow window", lambda: _rec(s))
    pre_activation = _scenario(world, act={"activated_at_utc": "2026-11-03T12:00:00.000000Z"})
    _raises("accepted period precedes the shadow window start", lambda: _rec(pre_activation))


def test_assembly_and_acceptance_bounded_by_profile_validity(world: base._World) -> None:
    s = _scenario(world)
    base._install_profile(world, valid_until_utc="2026-11-29T23:00:00.000000Z")
    _raises("assembled_at_utc: later than acceptance_profile.valid_until_utc", lambda: _ps(s))
    base._install_profile(world, valid_until_utc="2026-11-30T06:00:00.000000Z")
    _expect(_ps(s).proof_set_locator == s.ps)
    _raises("accepted_at_utc: later than acceptance_profile.valid_until_utc", lambda: _rec(s))


@pytest.mark.parametrize(("field", "value", "fragment"), [
    ("live_certification_head_epoch", 2, "shadow_acceptance_record.live_certification_head_epoch"),
    ("migration_run_context_locator", base._loc(RUN_CONTEXT_SCHEMA, "x"), "shadow_acceptance_record.migration_run"),
    ("business_calendar_locator", base._loc("smart_ads/business_calendar/v1", "x"), "business_calendar_locator"),
    ("acceptance_profile_locator", base._loc("smart_ads/acceptance_profile/v1", "x"), "acceptance_profile_locator"),
    ("operational_read_evidence_set_digest", "sha256:" + "7" * 64, "operational_read_evidence_set_digest"),
    ("operational_read_effect_proof_set_digest", "sha256:" + "7" * 64, "operational_read_effect_proof_set_digest"),
])
def test_record_binding_mismatch(world: base._World, field: str, value: Any, fragment: str) -> None:
    s = _scenario(world, **{field: value})
    _raises(fragment, lambda: _rec(s))


def test_record_acceptance_time_rules(world: base._World) -> None:
    early = _scenario(world, accepted_at_utc="2026-11-29T23:00:00.000000Z")
    _raises("precedes operational_read_proof_set.assembled_at_utc", lambda: _rec(early))
    late = _scenario(world, accepted_at_utc="2027-01-01T00:00:00.000000Z")
    _raises("outside the shadow authorization period", lambda: _rec(late, **_unsigned()))


def test_record_activation_effect_chain_is_verified(world: base._World) -> None:
    s = _scenario(world)
    world.subject = {**world.subject, "binding_ref": "binding:other"}
    _raises("shadow_target_subject.binding_ref", lambda: _rec(s))
    world.subject = {**world.subject, "binding_ref": "binding:b1"}
    world.auth = {"valid_until_utc": "2026-12-30T00:00:00.000000Z"}
    _raises("authorization.valid_until_utc", lambda: _rec(s))


def test_record_live_certification_requirements(world: base._World) -> None:
    s = _scenario(world)
    _raises("required when require_live_certification_state=True", lambda: _rec(s, resolved_live_certification=None))
    other = base._resolved(head_locator=base._loc(_HEAD_SCHEMA, "x"))
    _raises("resolved_live_certification.head_locator", lambda: _rec(s, resolved_live_certification=other))
    relaxed = _rec(s, resolved_live_certification=None, require_live_certification_state=False)
    _expect(relaxed.live_certification_semantics_verified is False and relaxed.head_continuity_verified is True)
    _expect(relaxed.proof_set.daily_chain.live_certification_semantics_verified is False)


def test_record_head_continuity_failures(world: base._World) -> None:
    s = _scenario(world)
    other_bytes = canonicalize_jcs({"$schema": _HEAD_SCHEMA, "tag": "other"})
    other_loc = ArtifactLocator.for_canonical_bytes(_HEAD_SCHEMA, other_bytes)
    cases: tuple[tuple[str, dict[str, Any]], ...] = (
        ("supplied together", {"current_live_certification_head_bytes": _HEAD_BYTES, "current_live_certification_head_locator": None}),
        ("supplied together", {"current_live_certification_head_bytes": None, "current_live_certification_head_locator": base.HEAD}),
        ("expected bytes", {"current_live_certification_head_bytes": bytearray(_HEAD_BYTES),
                            "current_live_certification_head_locator": base.HEAD}),
        ("does not match locator content_digest", {"current_live_certification_head_bytes": other_bytes,
                                                   "current_live_certification_head_locator": base.HEAD}),
        ("differs from the acceptance head", {"current_live_certification_head_bytes": other_bytes,
                                              "current_live_certification_head_locator": other_loc}),
        ("current_live_certification_head_locator", {
            "current_live_certification_head_bytes": _HEAD_BYTES,
            "current_live_certification_head_locator": base._loc("smart_ads/live_certification_certificate/v1", "head")}),
        ("expected a JSON object with $schema", _head_kwargs({"$schema": "smart_ads/other/v1", "tag": "head"})),
        ("expected a JSON object with $schema", _head_kwargs(["not", "an", "object"])),
        ("not a UTF-8 JSON document", {"current_live_certification_head_bytes": b"\xff", "current_live_certification_head_locator":
                                       ArtifactLocator.for_canonical_bytes(_HEAD_SCHEMA, b"\xff")}),
    )
    for fragment, kwargs in cases:
        _raises(fragment, lambda kw=kwargs: _rec(s, **kw))  # type: ignore[misc]
    _raises("stored acceptance head unreadable: object_store: missing object", lambda: _rec(s, store=InMemoryCellObjectStore()))


def _head_kwargs(doc: object) -> dict[str, Any]:
    raw = canonicalize_jcs(doc)
    return {"current_live_certification_head_bytes": raw, "current_live_certification_head_locator": ArtifactLocator.for_canonical_bytes(_HEAD_SCHEMA, raw)}


def test_record_locator_type_enforced(world: base._World) -> None:
    s = _scenario(world)
    _raises("shadow_acceptance_record_locator", lambda: _rec(s, record_locator=s.ps))


# --- End-to-end: real signed store, real ClockAttestation, real Ed25519 verifier, no monkeypatching ---

_E2E_PREREQ = _make_prereqs("operational_read")
_E2E_HEAD, _E2E_CERT = _E2E_PREREQ.live_certification_head_locator, _E2E_PREREQ.live_certification_certificate_locator
_E2E_ACT, _E2E_EXPIRES = "2026-11-12T13:00:00.000000Z", "2026-11-12T20:00:00.000000Z"
_E2E_DAYS = ("2026-11-16", "2026-11-17", "2026-11-18", "2026-11-19", "2026-11-20")
_REG_SCHEMA = "smart_ads/key_authorization_registry/v1"


class _SigningStore(InMemoryCellObjectStore):
    """Real in-memory cell store whose writer Ed25519-signs every P1 envelope (integrity block) on ingress."""

    def __init__(self, key: _Key) -> None:
        super().__init__()
        self.key = key
        self.reg = super().put_json_artifact(_REG_SCHEMA, {"$schema": _REG_SCHEMA, "keys": [key.key_id]})

    def put_json_artifact(self, schema_id: str, payload: Any) -> ArtifactLocator:
        if "integrity" not in payload or schema_id not in ADR_P1_DOMAIN_PREFIXES:
            return super().put_json_artifact(schema_id, payload)
        body = {**{k: v for k, v in payload.items() if k != "integrity"}, "integrity": P1Integrity(self.key.key_id, self.reg).to_dict()}
        return super().put_json_artifact(schema_id, gov_p1.sign_envelope(body, ADR_P1_DOMAIN_PREFIXES[schema_id], self.key.pem))

    def sign(self, obj: Any) -> ArtifactLocator:
        return self.put_json_artifact(obj.SCHEMA, {**obj.to_dict(), "integrity": None})


def _e2e_world(tmp: Path) -> SimpleNamespace:
    key = _gen_key(tmp, "s13")
    cw, store = CurationWorld(), _SigningStore(key)
    cw.store = store
    cw.driver_contract, cw.driver_loc = cw._store_driver_contract()
    return SimpleNamespace(cw=cw, store=store, run=cw.run_loc, eff=_EffWorld(store, store.reg, cw.run_loc, key, key),
                           verifier=_Ed25519Verifier({key.key_id: key.raw32}), key_id=key.key_id)


def _e2e_activation(w: SimpleNamespace, *, drop_7b: bool = False) -> tuple[ArtifactLocator, ArtifactLocator]:
    pr5, run, sign = _pr5_instances(), w.run, w.store.sign
    rel = sign(replace(pr5["smart_ads/legacy_seam_release/v1"], migration_run_context_locator=run))
    par = sign(replace(pr5["smart_ads/seam_parity_record/v1"], migration_run_context_locator=run, legacy_seam_release_locator=rel,
                       legacy_seam_release_digest=rel.content_digest, evaluated_at_utc="2026-11-12T12:00:00Z"))
    ff = sign(replace(pr5["smart_ads/consumer_feature_flag_contract/v1"], migration_run_context_locator=run))
    rb = sign(replace(pr5["smart_ads/consumer_deployment_readback/v1"], migration_run_context_locator=run, feature_flag_contract_locator=ff,
                      feature_flag_contract_digest=ff.content_digest, capture_replay_digest=""))
    dl = sign(replace(pr5["smart_ads/ibvi_ads_delegation_context/v1"], tenant_ref="tenant:t1", binding_ref="binding:b1",
                      issued_at_utc="2026-11-12T12:00:00Z", valid_until_utc="2026-11-12T21:00:00Z"))
    act = ShadowModeActivationResult(
        "act-1", run, "tenant:t1", "binding:b1", rb, ff, ff.content_digest, dl, dl.content_digest, _E2E_CERT, _E2E_HEAD, 1, base._SHA,
        rel, par, "limaronaldo/hermes-ronaldo", "3" * 40, "/ibvi-ads", "ibvi_ads.smart_ads_v1", False, True, _E2E_ACT, _E2E_EXPIRES)
    act_loc, subj = sign(act), base._subject(act)
    seven_b = () if drop_7b else (ArtifactLocator.for_canonical_bytes("smart_ads/certification_7b_record/v1", b"{}"),)
    preds = sort_artifact_locators((_E2E_HEAD, rel, par, rb, dl, *seven_b))
    patches = {
        "authorization": {"subject": subj, "predecessor_locators": [p.to_dict() for p in preds],
                          "issued_at_utc": "2026-11-12T12:10:00Z", "valid_until_utc": _E2E_EXPIRES},
        "reservation": {"subject": subj, "reserved_at_utc": "2026-11-12T12:11:00Z"},
        "execution": {"subject": subj, "action_result_locator": act_loc.to_dict(), "executed_at_utc": "2026-11-12T12:12:00Z"},
        "consumption": {"consumed_at_utc": "2026-11-12T12:13:00Z"},
        "effect_proof": {"action_result_locator": act_loc.to_dict(), "verified_at_utc": "2026-11-12T12:14:00Z"},
    }
    return act_loc, _build(w.eff, patches=patches)


def _e2e_day(w: SimpleNamespace, idx: int, day: str, parity: Any) -> dict[str, Any]:
    ev, _, _, _ = w.cw.store_operational_read(tag=f"d{idx}")
    ev_loc, proofs, pk = w.store.sign(ev), (ev.effect_proof_locator,), "year=2026/month=11"
    dummy = [ArtifactLocator.for_canonical_bytes(s, b"{}") for s in (
        "smart_ads/private_registry_snapshot/v1", CurationExecution.SCHEMA, DatasetCatalog.SCHEMA, DatasetCatalogCutReceipt.SCHEMA)]
    gm = w.store.sign(GenerationManifest(w.run, f"gen-{idx}", pk, None, "2026-11-12T10:00:00Z", 0, base._SHA, *dummy[:3], (ev_loc,),
                                         (ParquetObjectLocator(pk, base._SHA, 8),)))
    snap = w.store.sign(DatasetSnapshot(f"snapshot:s{idx}", 1, dummy[2], dummy[3], "2026-11-12T10:00:00Z", (ActivePartitionHead(pk, 1, gm),)))
    report = replace(_pr4_instances()["smart_ads/report_execution/v1"], report_id=f"report:d{idx}", migration_run_context_locator=w.run,
                     dataset_snapshot_locator=snap, operational_read_evidence_locators=(ev_loc,), operational_read_effect_proof_locators=proofs,
                     operational_read_effect_proof_set_digest="", executed_at_utc=f"{day}T15:00:00Z")
    return {"report_execution_locator": w.store.sign(report), "operational_read_evidence_locators": (ev_loc,),
            "reconciliation_locator": w.store.sign(replace(parity, evaluated_at_utc=f"{day}T16:00:00Z")),
            "operational_read_effect_proof_locators": proofs, "operational_read_effect_proof_set_digest": operational_read_effect_proof_set_digest(proofs)}


def _e2e_daily(w: SimpleNamespace, *, duplicate_report: bool = False) -> tuple[list[ArtifactLocator], ArtifactLocator]:
    days = [datetime.date(2026, 11, 2) + datetime.timedelta(days=i) for i in range(28)]
    cal = w.store.sign(BusinessCalendar("cal-1", "America/Sao_Paulo", "2026-11-02", "2026-11-29", tuple(d.isoformat() for d in days if d.weekday() < 5),
                                        tuple(d.isoformat() for d in days if d.weekday() >= 5), True))
    profile = w.store.sign(AcceptanceProfile("profile-1", w.run, cal, cal.content_digest, "America/Sao_Paulo", ACCEPTANCE_METRIC_SET, base._SHA,
                                             (base._OPERATOR,), _E2E_HEAD, 1, base._SHA, "2026-11-01T00:00:00.000000Z", "2026-12-31T00:00:00.000000Z"))
    parity = replace(_pr5_instances()["smart_ads/seam_parity_record/v1"], migration_run_context_locator=w.run)
    arts = [_e2e_day(w, i, day, parity) for i, day in enumerate(_E2E_DAYS)]
    if duplicate_report:
        arts[1] = {**arts[0], "reconciliation_locator": arts[1]["reconciliation_locator"]}
    locs: list[ArtifactLocator] = []
    for idx, day in enumerate(_E2E_DAYS):
        common = {**base._common_token(idx, f"{day}T20:00:00.000000Z"), "migration_run_context_locator": w.run, "acceptance_profile_locator": profile,
                  "business_calendar_locator": cal, "live_certification_head_locator": _E2E_HEAD}
        locs.append(w.store.sign(DailyAcceptanceToken(**common, **arts[idx], business_date=day, operator_decision="accepted",
                                                      predecessor_daily_token_locator=locs[-1] if locs else None)))
    return locs, profile


def _e2e_resolved() -> Any:
    return base._resolved(head_locator=_E2E_HEAD, certificate_locator=_E2E_CERT, certificate_valid_until_utc="2026-12-31T00:00:00Z")


def test_e2e_real_signed_activation_and_daily_chain(tmp_path: Path) -> None:
    w = _e2e_world(tmp_path)
    act_loc, proof_loc = _e2e_activation(w)
    clock = ClockAttestation("clock:s13", "2026-11-12T13:30:00.000000Z", 500, "2026-11-12T13:00:00Z", "2026-11-12T14:00:00Z", 3600)
    clock = replace(clock, integrity=P1Integrity.from_dict(w.store.get_json_artifact(w.store.sign(clock))["integrity"], require_signed=True))
    kw: dict[str, Any] = {"store": w.store, "signature_verifier": w.verifier, "require_signed": True}
    act = sav.verify_shadow_mode_activation_result(activation_locator=act_loc, effect_proof_locator=proof_loc, clock=clock,
                                                   resolved_live_certification=_e2e_resolved(), expected_key_ids=_pins(w.eff.key_a), **kw)
    _expect(act.activation_locator == act_loc and act.live_certification_semantics_verified)
    act_kw = {"clock": clock, "resolved_live_certification": _e2e_resolved(), **kw}
    _raises("expected_key_ids: required", lambda: sav.verify_shadow_mode_activation_result(activation_locator=act_loc, effect_proof_locator=proof_loc, **act_kw))
    no_7b = dict(zip(("activation_locator", "effect_proof_locator"), _e2e_activation(w, drop_7b=True)))
    _raises("missing required predecessor types ['smart_ads/certification_7b_record/v1']", lambda: sav.verify_shadow_mode_activation_result(
        **no_7b, expected_key_ids=_pins(w.eff.key_a), **act_kw))
    locs, profile = _e2e_daily(w)
    chain_kw = {**kw, "acceptance_profile_locator": profile, "expected_certificate_locator": _E2E_CERT,
                "expected_operator_key_ids": {base._OPERATOR: w.key_id}, "resolved_live_certification": _e2e_resolved()}
    chain = sav.verify_daily_acceptance_chain(token_locators=locs, **chain_kw)
    _expect(len(chain.tokens) == 5 and len(chain.operational_read_evidence_locators) == 5 and chain.live_certification_semantics_verified)
    _raises("duplicate report_execution_locator", lambda: sav.verify_daily_acceptance_chain(token_locators=_e2e_daily(w, duplicate_report=True)[0], **chain_kw))


def test_application_package_exports() -> None:
    names = (
        "verify_non_pr4_four_record_effect_proof", "VerifiedShadowModeActivation", "verify_shadow_mode_activation_result",
        "VerifiedAcceptanceChain", "verify_daily_acceptance_chain", "verify_weekly_acceptance_chain",
        "VerifiedOperationalReadProofSet", "verify_operational_read_proof_set", "VerifiedShadowAcceptanceRecord",
        "verify_shadow_acceptance_record",
    )
    for name in names:
        _expect(name in app.__all__ and hasattr(app, name), name)
    _expect(app.verify_shadow_acceptance_record is spv.verify_shadow_acceptance_record)
    _expect(set(spv.__all__) == {"VerifiedOperationalReadProofSet", "VerifiedShadowAcceptanceRecord",
                                 "verify_operational_read_proof_set", "verify_shadow_acceptance_record"})


def test_module_structural_constraints() -> None:
    for path in (_MODULE_PATH, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1  # type: ignore[operator]
                _expect(span <= 49, f"{path.name}:{node.name} spans {span} lines")
    module_tree = ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))
    _expect(not any(isinstance(n, ast.Assert) for n in ast.walk(module_tree)), "ast.Assert in module")
