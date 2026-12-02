"""Subproject 13 retention closure: closed-key rejection and transitive reachability for the 7 S13 schemas."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from datetime import date, timedelta
from typing import Any

import pytest

from smart_ads.application import retention_service
from smart_ads.application.retention_service import compute_retention_reachability_graph
from smart_ads.contracts import (
    AcceptanceProfile,
    ArtifactLocator,
    BusinessCalendar,
    ClosedValidationError,
    ConsumerDeploymentReadback,
    ConsumerFeatureFlagContract,
    DailyAcceptanceToken,
    OperationalReadProofSet,
    P1Integrity,
    ShadowAcceptanceRecord,
    ShadowModeActivationResult,
    WeeklyAcceptanceToken,
    canonicalize_jcs,
    jcs_sha256,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
)
from smart_ads.contracts.shadow_proof_set import DAILY_TOKEN_COUNT, WEEKLY_TOKEN_COUNT
from tests.contract import _s12_prereqs as _s12
from tests.contract import test_shadow_acceptance_contracts as _acc
from tests.contract import test_shadow_calendar_contracts as _cal
from tests.contract import test_shadow_proof_set_contracts as _proof
from tests.contract._s13_instances import S13_P1_TYPES, s13_instances
from tests.unit.test_pr5_contracts_and_retention_bijection import _populate_pr5_seam_store
from tests.unit.test_retention_graph_and_cas import RetentionWorld, _put_signed_envelope, _put_signed_model

_EVIDENCE = "smart_ads/operational_read_evidence/v1"
_EFFECT = "smart_ads/effect_proof/v1"
_DEPLOYMENT_RESULT = "smart_ads/deployment_config_execution_result/v1"
_ACTION, _SLOT = "shadow_mode_enable", "shadow_mode_effect_proof"
_S13_SCHEMAS = tuple(cls.SCHEMA for cls in S13_P1_TYPES)
_CORE_ATTR = {ShadowModeActivationResult: "activation_core", ShadowAcceptanceRecord: "record_core", OperationalReadProofSet: "proof_set_core"}
_ENVELOPE_TYPES = tuple(_CORE_ATTR)


def _expect(condition: bool, message: str) -> None:
    """Explicit check that still fails under ``python -O`` (plain ``assert`` is stripped there)."""
    if not condition:
        raise AssertionError(message)


# ------------------------------------------------------------------ parser registration / closed keys


def test_s13_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    parsers = retention_service._schema_parsers()
    _expect(len(_S13_SCHEMAS) == len(set(_S13_SCHEMAS)) == 7, "expected 7 distinct S13 schemas")
    for cls in S13_P1_TYPES:
        _expect(cls.SCHEMA in parsers, f"{cls.SCHEMA} has no typed parser")
        _expect(cls.SCHEMA not in retention_service._OTHER_ADR_STANDALONE_SCHEMAS, f"{cls.SCHEMA} is a standalone stand-in")


@pytest.mark.parametrize("cls", S13_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_accepts_valid_and_rejects_extra_key(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s13_instances()[cls.SCHEMA].to_dict()
    _expect(type(parser(doc, False)) is cls, "parser must return the typed class")
    with pytest.raises(ClosedValidationError):
        parser({**doc, "extra_field": 1}, False)


@pytest.mark.parametrize("cls", S13_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_rejects_missing_key_and_unsigned_when_required(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s13_instances()[cls.SCHEMA].to_dict()
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    with pytest.raises(ClosedValidationError):
        parser({k: v for k, v in doc.items() if k != victim}, False)
    with pytest.raises(ClosedValidationError):
        parser(doc, True)


# ------------------------------------------------------------------ real S13 retention world


def _sorted_dicts(locs: Iterable[ArtifactLocator]) -> list[dict[str, Any]]:
    return sorted((loc.to_dict() for loc in locs), key=canonicalize_jcs)


def _copy_closure(src: Any, dst: Any, roots: tuple[ArtifactLocator, ...]) -> None:
    """Replicate a verified reachability closure through the public store API (content-addressed)."""
    for ref in compute_retention_reachability_graph(roots, store=src).reachable_object_refs:
        _expect(dst.put_bytes(src.get_bytes(ref)) == ref, f"closure copy changed object_ref {ref!r}")


def _put_shadow_effect_chain(rw: RetentionWorld, result_loc: ArtifactLocator) -> ArtifactLocator:
    """Four-record ``shadow_mode_enable`` chain whose action result is the stored activation result."""
    store, key_reg, run = rw.store, rw.key_reg_loc, rw.run_loc.to_dict()
    subject = {"subject_kind": "shadow_target", "migration_run_context_locator": run, "target_ref": "target:shadow-s13"}
    base = {"migration_run_context_locator": run, "action": _ACTION, "dag_slot": _SLOT}
    nonce = "nonce-shadow-s13"

    def put(schema: str, body: dict[str, Any]) -> ArtifactLocator:
        return _put_signed_envelope(store, schema, {**base, **body}, key_reg)[1]

    auth = put(AuthorizationReceipt.SCHEMA, {
        "authorization_id": "auth:shadow-s13", "subject": subject, "parameters_digest": "sha256:" + "1" * 64,
        "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "single_use_nonce": nonce,
        "issued_at_utc": "2026-11-20T10:00:00Z", "valid_until_utc": "2026-11-20T11:00:00Z",
    })
    resv = put(AuthorizationReservationRecord.SCHEMA, {
        "reservation_id": "resv:shadow-s13", "authorization_locator": auth.to_dict(),
        "authorization_receipt_digest": auth.content_digest, "single_use_nonce": nonce, "subject": subject,
        "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-11-20T10:01:00Z",
    })
    execution = put(ExecutionReceipt.SCHEMA, {
        "execution_id": "exec:shadow-s13", "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
        "single_use_nonce": nonce, "subject": subject, "execution_status": "succeeded",
        "action_result_locator": result_loc.to_dict(), "executed_at_utc": "2026-11-20T10:02:00Z",
    })
    cons = put(AuthorizationConsumptionRecord.SCHEMA, {
        "consumption_id": "cons:shadow-s13", "authorization_locator": auth.to_dict(),
        "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(),
        "execution_locator": execution.to_dict(), "single_use_nonce": nonce, "consumption_status": "consumed",
        "consumed_at_utc": "2026-11-20T10:03:00Z",
    })
    return put(EffectProof.SCHEMA, {
        "effect_proof_id": "proof:shadow-s13", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "execution_locator": execution.to_dict(),
        "consumption_locator": cons.to_dict(), "action_result_locator": result_loc.to_dict(),
        "verified_at_utc": "2026-11-20T10:04:00Z",
    })


class _S13World:
    """RetentionWorld store extended with seam/consumer stacks and every S13 schema, children included."""

    def __init__(self) -> None:
        rw = RetentionWorld()
        seam_store, _, _, seam_info = _populate_pr5_seam_store()
        _copy_closure(seam_store, rw.store, (seam_info["p_loc"],))
        base = compute_retention_reachability_graph((rw.rep2_loc,), store=rw.store, parquet_codec=rw.codec)
        by_type: dict[str, list[ArtifactLocator]] = {}
        for loc in base.reachable_artifact_locators:
            by_type.setdefault(loc.artifact_type, []).append(loc)
        self.store, self.codec, self.rw = rw.store, rw.codec, rw
        self.report_loc, self.parity_loc, self.seam_info = rw.rep2_loc, seam_info["p_loc"], seam_info
        self.evidence, self.effects = tuple(by_type[_EVIDENCE]), tuple(by_type[_EFFECT])
        self.head_loc = rw.prereqs.live_certification_head_locator
        self.certificate_loc = rw.prereqs.live_certification_certificate_locator
        self.deleg_context_loc = rw.prereqs.delegation_context_locator
        self.integrity = P1Integrity(key_id=_proof._integrity(signed=False)["key_id"], key_registry_snapshot_locator=rw.key_reg_loc).to_dict()
        self._build_calendar_and_profile()
        self._build_tokens_and_proof_set()
        self._build_consumer_stack()
        self.activation_loc = self.put(ShadowModeActivationResult, self.activation_core())
        self.effect_proof_loc = _put_shadow_effect_chain(rw, self.activation_loc)
        self.record_loc = self.put(ShadowAcceptanceRecord, self.record_core())

    def put(self, cls: type[Any], core: dict[str, Any]) -> ArtifactLocator:
        obj = cls.from_dict({**core, "integrity": self.integrity})
        return self.store.put_json_artifact(cls.SCHEMA, obj.to_dict())

    def _build_calendar_and_profile(self) -> None:
        self.calendar_loc = self.put(BusinessCalendar, _cal._calendar_core())
        self.profile_loc = self.put(AcceptanceProfile, {
            **_cal._profile_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "business_calendar_locator": self.calendar_loc.to_dict(),
            "business_calendar_digest": self.calendar_loc.content_digest,
            "live_certification_head_locator": self.head_loc.to_dict(),
        })

    def common(self, core: dict[str, Any]) -> dict[str, Any]:
        return {
            **core,
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "acceptance_profile_locator": self.profile_loc.to_dict(),
            "business_calendar_locator": self.calendar_loc.to_dict(),
            "live_certification_head_locator": self.head_loc.to_dict(),
            "operational_read_evidence_locators": _sorted_dicts(self.evidence),
            "operational_read_effect_proof_locators": _sorted_dicts(self.effects),
            "operational_read_effect_proof_set_digest": jcs_sha256(_sorted_dicts(self.effects)),
        }

    def daily_core(self, index: int, predecessor: ArtifactLocator | None) -> dict[str, Any]:
        return self.common({
            **_acc._daily_core(), "token_id": f"token-daily-{index}",
            "business_date": (date(2026, 12, 1) + timedelta(days=index)).isoformat(),
            "report_execution_locator": self.report_loc.to_dict(),
            "reconciliation_locator": self.parity_loc.to_dict(),
            "predecessor_daily_token_locator": None if predecessor is None else predecessor.to_dict(),
        })

    def weekly_core(self, index: int, predecessor: ArtifactLocator | None) -> dict[str, Any]:
        start = date(2026, 11, 30) + timedelta(days=7 * index)
        return self.common({
            **_acc._weekly_core(), "token_id": f"token-weekly-{index}",
            "week_start_date": start.isoformat(), "week_end_date": (start + timedelta(days=6)).isoformat(),
            "draft_report_evidence_locator": self.report_loc.to_dict(),
            "predecessor_weekly_token_locator": None if predecessor is None else predecessor.to_dict(),
        })

    def _build_tokens_and_proof_set(self) -> None:
        daily: list[ArtifactLocator] = []
        for i in range(DAILY_TOKEN_COUNT):
            daily.append(self.put(DailyAcceptanceToken, self.daily_core(i, daily[-1] if daily else None)))
        weekly: list[ArtifactLocator] = []
        for i in range(WEEKLY_TOKEN_COUNT):
            weekly.append(self.put(WeeklyAcceptanceToken, self.weekly_core(i, weekly[-1] if weekly else None)))
        self.dailies, self.weeklies = tuple(daily), tuple(weekly)
        self.daily_loc, self.weekly_loc = daily[-1], weekly[-1]
        self.proof_set_core = {
            **_proof._proof_set_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "acceptance_profile_locator": self.profile_loc.to_dict(),
            "live_certification_head_locator": self.head_loc.to_dict(),
            "operational_read_evidence_locators": _sorted_dicts(self.evidence),
            "operational_read_evidence_set_digest": jcs_sha256(_sorted_dicts(self.evidence)),
            "operational_read_effect_proof_locators": _sorted_dicts(self.effects),
            "operational_read_effect_proof_set_digest": jcs_sha256(_sorted_dicts(self.effects)),
        }
        self.proof_set_loc = self.put(OperationalReadProofSet, self.proof_set_core)

    def _build_consumer_stack(self) -> None:
        """Real flag contract, delegation contract and deployment readback bound to the run context."""
        store, run = self.store, self.rw.run_loc

        def put_model(obj: Any) -> ArtifactLocator:
            return _put_signed_model(store, obj, self.rw.key_reg_loc)[1]

        prov_loc = _s12._prov(put_model, "aiconnai/smart-ads", "src/smart_ads/contracts/seam.py")
        self.deleg_contract_loc, self.flag_loc = _s12._consumer_contracts(run, put_model, prov_loc)
        flag = ConsumerFeatureFlagContract.from_dict(store.get_json_artifact(self.flag_loc), require_signed=True)
        adapter, flags = flag.adapter_git_artifact, flag.feature_flag_git_artifact
        for raw in (b"adp", b"flags"):  # live blobs whose SHA-256 equals the tripartite artifact digests
            store.put_bytes(raw)
        self.deployment_result_loc = _put_signed_envelope(store, _DEPLOYMENT_RESULT, {
            "migration_run_context_locator": run.to_dict(), "tenant_ref": "tenant:ibvi", "cell_ref": self.rw.cell_ref,
            "deployment_configuration_digest": _s12._digest("deployment-config"), "target_runtime_ref": "runtime:hermes-prod",
            "consumer_repository": flag.consumer_repository, "consumer_commit_sha": flag.consumer_commit_sha,
            "deployed_release_id": "release:hermes-s13", "runtime_binary_sha256": _s12._digest("runtime"),
            "verification_status": "VERIFIED", "verified_at_utc": "2026-11-11T02:59:00Z",
        }, self.rw.key_reg_loc)[1]
        self.readback_loc = _put_signed_model(store, ConsumerDeploymentReadback(
            run, flag.consumer_repository, flag.consumer_commit_sha, self.deployment_result_loc, "release:hermes-s13",
            _s12._digest("runtime"), self.rw.clock_loc, "2026-11-11T03:00:00.500000Z",
            replace(flag.routing_verifier_identity, schema_id=ConsumerDeploymentReadback.SCHEMA), _s12._digest("capture"),
            adapter, f"cell-object:{adapter.file_content_sha256}", flags, f"cell-object:{flags.file_content_sha256}",
            flag.flag_key, flag.default_enabled, flag.disabled_legacy_route, flag.enabled_smart_ads_route,
            self.flag_loc, self.flag_loc.content_digest, self.deleg_contract_loc, self.deleg_contract_loc.content_digest,
        ), self.rw.key_reg_loc)[1]

    def activation_core(self) -> dict[str, Any]:
        return {
            **_proof._activation_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "consumer_deployment_readback_locator": self.readback_loc.to_dict(),
            "consumer_feature_flag_contract_locator": self.flag_loc.to_dict(),
            "consumer_feature_flag_contract_digest": self.flag_loc.content_digest,
            "ibvi_ads_delegation_context_locator": self.deleg_context_loc.to_dict(),
            "ibvi_ads_delegation_context_digest": self.deleg_context_loc.content_digest,
            "live_certification_certificate_locator": self.certificate_loc.to_dict(),
            "live_certification_head_locator": self.head_loc.to_dict(),
            "legacy_seam_release_locator": self.seam_info["r_loc"].to_dict(),
            "seam_parity_record_locator": self.parity_loc.to_dict(),
        }

    def record_core(self) -> dict[str, Any]:
        return {
            **_proof._acceptance_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "acceptance_profile_locator": self.profile_loc.to_dict(),
            "business_calendar_locator": self.calendar_loc.to_dict(),
            "shadow_mode_effect_proof_locator": self.effect_proof_loc.to_dict(),
            "shadow_mode_activation_result_locator": self.activation_loc.to_dict(),
            "live_certification_head_locator": self.head_loc.to_dict(),
            "daily_token_locators": [loc.to_dict() for loc in self.dailies],
            "weekly_token_locators": [loc.to_dict() for loc in self.weeklies],
            "operational_read_proof_set_locator": self.proof_set_loc.to_dict(),
            "operational_read_evidence_set_digest": self.proof_set_core["operational_read_evidence_set_digest"],
            "operational_read_effect_proof_set_digest": self.proof_set_core["operational_read_effect_proof_set_digest"],
        }

    def walk(self, *roots: ArtifactLocator) -> Any:
        return compute_retention_reachability_graph(roots, store=self.store, parquet_codec=self.codec)


@pytest.fixture(scope="module")
def world() -> _S13World:
    """One expensive world per module; tests only append content-addressed artifacts to its store."""
    return _S13World()


def _assert_reaches(world: _S13World, root: ArtifactLocator, expected: Iterable[ArtifactLocator]) -> None:
    refs = set(world.walk(root).reachable_object_refs)
    missing = [loc.artifact_type for loc in (root, *expected) if loc.object_ref not in refs]
    _expect(not missing, f"not reached: {missing}")


# ------------------------------------------------------------------ closed keys through the graph walk


@pytest.mark.parametrize("cls", S13_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_stored_artifact_with_extra_key(world: _S13World, cls: type[Any]) -> None:
    doc = {**s13_instances()[cls.SCHEMA].to_dict(), "integrity": world.integrity, "extra_field": 1}
    loc = world.store.put_json_artifact(cls.SCHEMA, doc)
    with pytest.raises(ClosedValidationError, match="extra"):
        world.walk(loc)


@pytest.mark.parametrize("cls", _ENVELOPE_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_real_envelope_tampered_with_extra_key(world: _S13World, cls: type[Any]) -> None:
    core = {"activation_core": world.activation_core(), "record_core": world.record_core(), "proof_set_core": world.proof_set_core}[_CORE_ATTR[cls]]
    loc = world.store.put_json_artifact(cls.SCHEMA, {**cls.from_dict({**core, "integrity": world.integrity}).to_dict(), "extra_field": 1})
    with pytest.raises(ClosedValidationError, match="extra"):
        world.walk(loc)


# ------------------------------------------------------------------ transitive reachability (positive)


def test_world_has_real_evidence_and_effect_proofs(world: _S13World) -> None:
    _expect(bool(world.evidence and world.effects), "world lacks evidence or effect proofs")
    _expect(len(world.dailies) == DAILY_TOKEN_COUNT and len(world.weeklies) == WEEKLY_TOKEN_COUNT, "token chain sizes")


def test_profile_walk_reaches_calendar_head_and_run_context(world: _S13World) -> None:
    _assert_reaches(world, world.profile_loc, (world.calendar_loc, world.head_loc, world.rw.run_loc))


def test_daily_token_walk_reaches_report_parity_chain_and_all_proofs(world: _S13World) -> None:
    expected = (*world.dailies, world.profile_loc, world.calendar_loc, world.head_loc, world.report_loc, world.parity_loc, *world.evidence, *world.effects, world.seam_info["c_loc"], world.seam_info["r_loc"])
    _assert_reaches(world, world.daily_loc, expected)


def test_weekly_token_and_proof_set_walks_reach_evidence_and_effect_proofs(world: _S13World) -> None:
    for root in (world.weekly_loc, world.proof_set_loc):
        _assert_reaches(world, root, (world.profile_loc, world.head_loc, *world.evidence, *world.effects))


def test_activation_result_walk_reaches_every_declared_child(world: _S13World) -> None:
    core_fields = ShadowModeActivationResult._LOCATOR_FIELDS
    children = tuple(ArtifactLocator.from_dict(world.activation_core()[name], expected_type=schema) for name, schema in core_fields.items())
    _expect(len(children) == 8, "activation declares 8 typed child locators")
    transitive = (world.deleg_contract_loc, world.deployment_result_loc, world.rw.clock_loc, world.seam_info["c_loc"])
    _assert_reaches(world, world.activation_loc, (*children, *transitive))


def test_activation_result_walk_reaches_readback_live_blobs(world: _S13World) -> None:
    refs = set(world.walk(world.activation_loc).reachable_object_refs)
    blob_refs = {world.store.put_bytes(b"adp"), world.store.put_bytes(b"flags")}
    _expect(blob_refs <= refs, "readback live adapter/flag blobs must be pinned")


def test_shadow_effect_proof_walk_closes_over_the_activation_result(world: _S13World) -> None:
    closure = world.walk(world.effect_proof_loc)
    reached = {loc.artifact_type for loc in closure.reachable_artifact_locators}
    _expect({EffectProof.SCHEMA, AuthorizationReceipt.SCHEMA, ShadowModeActivationResult.SCHEMA} <= reached, "effect chain must reach the activation result")
    _assert_reaches(world, world.effect_proof_loc, (world.activation_loc, world.readback_loc, world.flag_loc, world.certificate_loc))


def test_acceptance_record_walk_reaches_every_declared_child(world: _S13World) -> None:
    core = world.record_core()
    singles = tuple(ArtifactLocator.from_dict(core[n], expected_type=t) for n, t in ShadowAcceptanceRecord._LOCATOR_FIELDS.items())
    _expect(len(singles) == 7, "record declares 7 single typed child locators")
    transitive = (*world.dailies, *world.weeklies, *world.evidence, *world.effects, world.readback_loc, world.parity_loc, world.report_loc)
    _assert_reaches(world, world.record_loc, (*singles, *transitive))


def test_joint_walk_reaches_all_seven_s13_schemas_and_is_deterministic(world: _S13World) -> None:
    roots = (world.record_loc, world.proof_set_loc, world.weekly_loc, world.daily_loc, world.activation_loc)
    first, second = world.walk(*roots), world.walk(*reversed(roots))
    _expect(first.reachability_graph_digest == second.reachability_graph_digest, "graph digest must be order independent")
    _expect(set(_S13_SCHEMAS) <= {loc.artifact_type for loc in first.reachable_artifact_locators}, "all 7 S13 schemas must be reached")


# ------------------------------------------------------------------ fail closed on dangling children


def _dangling(core: dict[str, Any], field: str, schema: str) -> dict[str, Any]:
    """Replace ``field`` (single locator or first tuple member) with a never-stored locator of ``schema``."""
    absent = ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"absent": field}))
    value = core[field]
    out = {**core, field: [absent.to_dict(), *value[1:]] if isinstance(value, list) else absent.to_dict()}
    digest_key = field.removesuffix("_locator") + "_digest"
    if digest_key in out:
        out[digest_key] = absent.content_digest
    return out


def _dangling_cases() -> list[Any]:
    cases: list[Any] = []
    for cls, factory in ((ShadowModeActivationResult, "activation_core"), (ShadowAcceptanceRecord, "record_core")):
        fields = {**cls._LOCATOR_FIELDS, **getattr(cls, "_LOCATOR_TUPLE_FIELDS", {})}
        cases.extend(pytest.param(cls, factory, name, schema, id=f"{cls.__name__}.{name}") for name, schema in fields.items())
    return cases


@pytest.mark.parametrize(("cls", "factory", "field", "schema"), _dangling_cases())
def test_walk_fails_closed_when_an_envelope_child_is_dangling(world: _S13World, cls: type[Any], factory: str, field: str, schema: str) -> None:
    loc = world.put(cls, _dangling(getattr(world, factory)(), field, schema))
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(loc)


_DAILY_CHILD_SCHEMAS = {
    "report_execution_locator": "smart_ads/report_execution/v1",
    "reconciliation_locator": "smart_ads/seam_parity_record/v1",
    "predecessor_daily_token_locator": DailyAcceptanceToken.SCHEMA,
}


@pytest.mark.parametrize("field", sorted(_DAILY_CHILD_SCHEMAS))
def test_walk_fails_closed_when_a_daily_token_child_is_missing(world: _S13World, field: str) -> None:
    schema = _DAILY_CHILD_SCHEMAS[field]
    core = world.daily_core(0, world.dailies[0])
    loc = world.put(DailyAcceptanceToken, _dangling({**core, "token_id": f"token-dangling-{field}"}, field, schema))
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(loc)
