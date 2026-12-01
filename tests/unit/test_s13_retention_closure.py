"""Subproject 13 retention closure: closed-key rejection and transitive reachability for the 7 S13 schemas."""
from __future__ import annotations

from typing import Any

import pytest

from smart_ads.application import retention_service
from smart_ads.application.retention_service import compute_retention_reachability_graph
from smart_ads.contracts import (
    AcceptanceProfile,
    ArtifactLocator,
    BusinessCalendar,
    ClosedValidationError,
    DailyAcceptanceToken,
    OperationalReadProofSet,
    P1Integrity,
    WeeklyAcceptanceToken,
    canonicalize_jcs,
    jcs_sha256,
)
from tests.contract import test_shadow_acceptance_contracts as _acc
from tests.contract import test_shadow_calendar_contracts as _cal
from tests.contract import test_shadow_proof_set_contracts as _proof
from tests.contract._s13_instances import S13_P1_TYPES, s13_instances
from tests.unit.test_pr5_contracts_and_retention_bijection import _populate_pr5_seam_store
from tests.unit.test_retention_graph_and_cas import RetentionWorld

_HEAD = "smart_ads/live_certification_head/v1"
_EVIDENCE = "smart_ads/operational_read_evidence/v1"
_EFFECT = "smart_ads/effect_proof/v1"
_S13_SCHEMAS = tuple(cls.SCHEMA for cls in S13_P1_TYPES)


# ------------------------------------------------------------------ parser registration / closed keys


def test_s13_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    parsers = retention_service._schema_parsers()
    assert len(_S13_SCHEMAS) == len(set(_S13_SCHEMAS)) == 7
    for cls in S13_P1_TYPES:
        assert cls.SCHEMA in parsers
        assert cls.SCHEMA not in retention_service._OTHER_ADR_STANDALONE_SCHEMAS


@pytest.mark.parametrize("cls", S13_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_accepts_valid_and_rejects_extra_key(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s13_instances()[cls.SCHEMA].to_dict()
    assert type(parser(doc, False)) is cls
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


@pytest.mark.parametrize("cls", S13_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_stored_artifact_with_extra_key(cls: type[Any]) -> None:
    world = _world()
    doc = {**s13_instances()[cls.SCHEMA].to_dict(), "integrity": world.integrity, "extra_field": 1}
    loc = world.store.put_json_artifact(cls.SCHEMA, doc)
    with pytest.raises(ClosedValidationError, match="extra"):
        compute_retention_reachability_graph((loc,), store=world.store, parquet_codec=world.codec)


# ------------------------------------------------------------------ transitive reachability


def _sorted_dicts(locs: tuple[ArtifactLocator, ...]) -> list[dict[str, Any]]:
    return sorted((loc.to_dict() for loc in locs), key=canonicalize_jcs)


class _S13World:
    """RetentionWorld store extended with the seam stack and a calendar/profile/token/proof-set chain."""

    def __init__(self) -> None:
        rw = RetentionWorld()
        seam_store, _, _, seam_info = _populate_pr5_seam_store()
        rw.store._blobs.update(seam_store._blobs)  # content-addressed merge of the seam stack
        base = compute_retention_reachability_graph((rw.rep2_loc,), store=rw.store, parquet_codec=rw.codec)
        by_type: dict[str, list[ArtifactLocator]] = {}
        for loc in base.reachable_artifact_locators:
            by_type.setdefault(loc.artifact_type, []).append(loc)
        self.store, self.codec, self.rw = rw.store, rw.codec, rw
        self.report_loc, self.parity_loc, self.seam_info = rw.rep2_loc, seam_info["p_loc"], seam_info
        self.evidence = tuple(by_type[_EVIDENCE])
        self.effects = tuple(by_type[_EFFECT])
        self.integrity = P1Integrity(key_id=_proof._integrity(signed=False)["key_id"], key_registry_snapshot_locator=rw.key_reg_loc).to_dict()
        self.head_loc = self.store.put_json_artifact(_HEAD, {"$schema": _HEAD, "v": 1})
        self._build_calendar_and_profile()
        self._build_tokens_and_proof_set()

    def _put(self, cls: type[Any], core: dict[str, Any]) -> ArtifactLocator:
        obj = cls.from_dict({**core, "integrity": self.integrity})
        return self.store.put_json_artifact(cls.SCHEMA, obj.to_dict())

    def _build_calendar_and_profile(self) -> None:
        self.calendar_loc = self._put(BusinessCalendar, _cal._calendar_core())
        self.profile_loc = self._put(AcceptanceProfile, {
            **_cal._profile_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "business_calendar_locator": self.calendar_loc.to_dict(),
            "business_calendar_digest": self.calendar_loc.content_digest,
            "live_certification_head_locator": self.head_loc.to_dict(),
        })

    def _common(self, core: dict[str, Any]) -> dict[str, Any]:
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

    def _build_tokens_and_proof_set(self) -> None:
        self.daily_loc = self._put(DailyAcceptanceToken, self._common({
            **_acc._daily_core(),
            "report_execution_locator": self.report_loc.to_dict(),
            "reconciliation_locator": self.parity_loc.to_dict(),
            "predecessor_daily_token_locator": None,
        }))
        self.weekly_loc = self._put(WeeklyAcceptanceToken, self._common({
            **_acc._weekly_core(),
            "draft_report_evidence_locator": self.report_loc.to_dict(),
        }))
        self.proof_set_loc = self._put(OperationalReadProofSet, {
            **_proof._proof_set_core(),
            "migration_run_context_locator": self.rw.run_loc.to_dict(),
            "acceptance_profile_locator": self.profile_loc.to_dict(),
            "live_certification_head_locator": self.head_loc.to_dict(),
            "operational_read_evidence_locators": _sorted_dicts(self.evidence),
            "operational_read_evidence_set_digest": jcs_sha256(_sorted_dicts(self.evidence)),
            "operational_read_effect_proof_locators": _sorted_dicts(self.effects),
            "operational_read_effect_proof_set_digest": jcs_sha256(_sorted_dicts(self.effects)),
        })


_WORLD: list[_S13World] = []


def _world() -> _S13World:
    if not _WORLD:
        _WORLD.append(_S13World())
    return _WORLD[0]


def test_world_has_real_evidence_and_effect_proofs() -> None:
    world = _world()
    assert world.evidence and world.effects


def test_profile_walk_reaches_calendar_head_and_run_context() -> None:
    world = _world()
    closure = compute_retention_reachability_graph((world.profile_loc,), store=world.store, parquet_codec=world.codec)
    refs = set(closure.reachable_object_refs)
    for loc in (world.profile_loc, world.calendar_loc, world.head_loc, world.rw.run_loc):
        assert loc.object_ref in refs, loc.artifact_type


def test_daily_token_walk_reaches_report_parity_chain_and_all_proofs() -> None:
    world = _world()
    closure = compute_retention_reachability_graph((world.daily_loc,), store=world.store, parquet_codec=world.codec)
    refs = set(closure.reachable_object_refs)
    expected = {world.daily_loc, world.profile_loc, world.calendar_loc, world.head_loc, world.report_loc, world.parity_loc, *world.evidence, *world.effects}
    assert {loc.object_ref for loc in expected} <= refs
    assert {world.seam_info["c_loc"].object_ref, world.seam_info["r_loc"].object_ref} <= refs


def test_weekly_token_and_proof_set_walks_reach_evidence_and_effect_proofs() -> None:
    world = _world()
    for root in (world.weekly_loc, world.proof_set_loc):
        closure = compute_retention_reachability_graph((root,), store=world.store, parquet_codec=world.codec)
        refs = set(closure.reachable_object_refs)
        assert {loc.object_ref for loc in (root, world.profile_loc, world.head_loc, *world.evidence, *world.effects)} <= refs


def test_joint_walk_reaches_every_walkable_s13_schema_and_is_deterministic() -> None:
    world = _world()
    roots = (world.proof_set_loc, world.weekly_loc, world.daily_loc)
    first = compute_retention_reachability_graph(roots, store=world.store, parquet_codec=world.codec)
    second = compute_retention_reachability_graph(tuple(reversed(roots)), store=world.store, parquet_codec=world.codec)
    assert first.reachability_graph_digest == second.reachability_graph_digest
    reached = {loc.artifact_type for loc in first.reachable_artifact_locators}
    assert {c.SCHEMA for c in (BusinessCalendar, AcceptanceProfile, DailyAcceptanceToken, WeeklyAcceptanceToken, OperationalReadProofSet)} <= reached


def test_walk_fails_closed_when_a_token_child_is_missing() -> None:
    world = _world()
    dangling = _acc._daily_core()
    dangling.update(world._common({"report_execution_locator": _acc._loc("smart_ads/report_execution/v1", "absent"), "reconciliation_locator": world.parity_loc.to_dict(), "predecessor_daily_token_locator": None}))
    dangling["business_date"] = "2026-12-02"
    loc = world._put(DailyAcceptanceToken, {**_acc._daily_core(), **dangling})
    with pytest.raises(ClosedValidationError, match="missing object"):
        compute_retention_reachability_graph((loc,), store=world.store, parquet_codec=world.codec)


@pytest.mark.parametrize(
    ("cls", "factory"),
    [
        pytest.param(_proof.ShadowModeActivationResult, _proof._activation_core, id="activation_result"),
        pytest.param(_proof.ShadowAcceptanceRecord, _proof._acceptance_core, id="acceptance_record"),
    ],
)
def test_walk_follows_children_of_activation_and_record_and_fails_closed(cls: type[Any], factory: Any) -> None:
    """Both envelopes are walked (not opaque): their absent typed children abort the walk."""
    world = _world()
    loc = world._put(cls, factory())
    with pytest.raises(ClosedValidationError, match="missing object"):
        compute_retention_reachability_graph((loc,), store=world.store, parquet_codec=world.codec)
