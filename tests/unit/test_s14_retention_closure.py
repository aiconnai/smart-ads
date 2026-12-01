"""Subproject 14 retention closure: closed keys, transitive reachability and fail-closed walks for the 9 S14 schemas."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application import retention_service
from smart_ads.application.retention_service import compute_retention_reachability_graph
from smart_ads.contracts import (
    ArtifactLocator,
    ClosedValidationError,
    ConsumerFeatureFlagContract,
    FeatureFlagAckRecord,
    FeatureFlagReadbackRecord,
    RollbackDrainRecord,
    RollbackPrestateRecord,
    RollbackQueryLog,
    RollbackTestProtocol,
    RollbackTestReceipt,
    RollbackToggleEvent,
    RollbackToggleResult,
    canonicalize_jcs,
    validate_rollback_target_subject,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
)
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA,
    CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    RUN_CONTEXT_SCHEMA,
    SHADOW_ACCEPTANCE_RECORD_SCHEMA,
)
from tests.contract._s14_instances import (
    S14_P1_TYPES,
    _expect,
    expect_line_budgets,
    expect_no_asserts,
    s14_cores,
    s14_instances,
)
from tests.unit.test_retention_graph_and_cas import _put_signed_envelope
from tests.unit.test_s13_retention_closure import _S13World

_S14_SCHEMAS = tuple(cls.SCHEMA for cls in S14_P1_TYPES)
_ACTION, _SLOT, _NONCE = "rollback_toggle", "rollback_test_effect_proof", "nonce-rollback-s14"
_PROBE_LOCATOR = "probe_clock_attestation_locator"
_BUILD_ORDER = (
    RollbackToggleEvent, FeatureFlagAckRecord, RollbackDrainRecord,
    FeatureFlagReadbackRecord, RollbackQueryLog, RollbackToggleResult,
)


# ------------------------------------------------------------------ parser registration / closed keys


def test_s14_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    parsers = retention_service._schema_parsers()
    _expect(len(_S14_SCHEMAS) == len(set(_S14_SCHEMAS)) == 9, "expected 9 distinct S14 schemas")
    for cls in S14_P1_TYPES:
        _expect(cls.SCHEMA in parsers, f"{cls.SCHEMA} has no typed parser")
        _expect(cls.SCHEMA not in retention_service._OTHER_ADR_STANDALONE_SCHEMAS, f"{cls.SCHEMA} is a standalone stand-in")
    # Absolute registry sizes are pinned once, by the PR5 retention bijection test; not duplicated here.


@pytest.mark.parametrize("cls", S14_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_accepts_valid_and_rejects_extra_key(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s14_instances()[cls.SCHEMA].to_dict()
    _expect(type(parser(doc, False)) is cls, "parser must return the typed class")
    with pytest.raises(ClosedValidationError):
        parser({**doc, "extra_field": 1}, False)


def test_retention_closure_module_hygiene() -> None:
    expect_no_asserts(Path(__file__))
    expect_line_budgets(Path(__file__))


@pytest.mark.parametrize("bad", [11, 9, True, 10.0, "10"])
def test_retention_receipt_parser_requires_exact_dispatch_rate(bad: Any) -> None:
    parser = retention_service._schema_parsers()[RollbackTestReceipt.SCHEMA]
    doc = s14_instances()[RollbackTestReceipt.SCHEMA].to_dict()
    _expect(doc["dispatch_rate_per_second"] == 10, "receipt fixture must carry the 10 rps dispatch rate")
    with pytest.raises(ClosedValidationError, match="dispatch_rate_per_second"):
        parser({**doc, "dispatch_rate_per_second": bad}, False)


@pytest.mark.parametrize("cls", S14_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_rejects_missing_key_and_unsigned_when_required(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s14_instances()[cls.SCHEMA].to_dict()
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    with pytest.raises(ClosedValidationError):
        parser({k: v for k, v in doc.items() if k != victim}, False)
    with pytest.raises(ClosedValidationError):
        parser(doc, True)


# ------------------------------------------------------------------ real S14 retention world


class _S14World:
    """Real S13 shadow-acceptance world extended with the full S14 rollback chain, every child stored."""

    def __init__(self) -> None:
        s13 = _S13World()
        self.s13, self.store, self.integrity = s13, s13.store, s13.integrity
        self.run, self.clock = s13.rw.run_loc, s13.rw.clock_loc
        flag = ConsumerFeatureFlagContract.from_dict(self.store.get_json_artifact(s13.flag_loc), require_signed=True)
        self.identity = {"consumer_repository": flag.consumer_repository, "consumer_commit_sha": flag.consumer_commit_sha}
        self.refs: dict[str, ArtifactLocator] = {
            RUN_CONTEXT_SCHEMA: self.run, CLOCK_ATTESTATION_SCHEMA: self.clock,
            SHADOW_ACCEPTANCE_RECORD_SCHEMA: s13.record_loc, CONSUMER_DEPLOYMENT_READBACK_SCHEMA: s13.readback_loc,
            CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA: s13.flag_loc, IBVI_ADS_DELEGATION_CONTRACT_SCHEMA: s13.deleg_contract_loc,
        }
        self.cores: dict[str, dict[str, Any]] = {}
        self._put_s14(RollbackPrestateRecord)
        self._put_s14(RollbackTestProtocol)
        self.subject = self._subject()
        self.chain: dict[str, ArtifactLocator] = {AuthorizationReceipt.SCHEMA: self._put_auth()}
        for cls in _BUILD_ORDER:
            self._put_s14(cls)
        self._put_effect_chain()
        self._put_s14(RollbackTestReceipt)

    def _core(self, cls: type[Any]) -> dict[str, Any]:
        """Core of ``cls`` with every typed child locator pointing at a real stored artifact."""
        core = {**s14_cores()[cls.SCHEMA], **{k: v for k, v in self.identity.items() if k in cls.CORE_KEYS}}
        for name, expected in cls._LOCATOR_FIELDS.items():
            core[name] = self.refs[str(expected)].to_dict()
        for name in cls._NESTED_FIELDS:
            core[name] = {**core[name], _PROBE_LOCATOR: self.clock.to_dict()}
        for name in tuple(core):
            counterpart = name.removesuffix("_digest") + "_locator"
            if name.endswith("_digest") and counterpart in core:
                core[name] = ArtifactLocator.from_dict(core[counterpart]).content_digest
        return core

    def _put_s14(self, cls: type[Any]) -> ArtifactLocator:
        core = self._core(cls)
        self.cores[cls.SCHEMA] = core
        loc = self.put(cls, core)
        self.refs[cls.SCHEMA] = loc
        return loc

    def put(self, cls: type[Any], core: dict[str, Any]) -> ArtifactLocator:
        obj = cls.from_dict({**core, "integrity": self.integrity})
        return self.store.put_json_artifact(cls.SCHEMA, obj.to_dict())

    def _subject(self) -> dict[str, Any]:
        """Closed ADR §12.3 ``rollback_target`` subject over real shadow/protocol/prestate/consumer children."""
        r, readback = self.refs, self.s13.readback_loc
        return {
            "subject_kind": "rollback_target", "migration_run_context_locator": self.run.to_dict(),
            "shadow_acceptance_locator": r[SHADOW_ACCEPTANCE_RECORD_SCHEMA].to_dict(),
            "rollback_test_protocol_locator": r[RollbackTestProtocol.SCHEMA].to_dict(),
            "rollback_prestate_locator": r[RollbackPrestateRecord.SCHEMA].to_dict(),
            "consumer_deployment_readback_locator": readback.to_dict(),
            "consumer_deployment_readback_digest": readback.content_digest,
            "consumer_feature_flag_contract_locator": r[CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA].to_dict(),
            "ibvi_ads_delegation_contract_locator": r[IBVI_ADS_DELEGATION_CONTRACT_SCHEMA].to_dict(),
            **self.identity, "routing_target": "/ibvi-ads",
        }

    def _put_signed(self, schema: str, body: dict[str, Any]) -> ArtifactLocator:
        base = {"migration_run_context_locator": self.run.to_dict(), "action": _ACTION, "dag_slot": _SLOT}
        return _put_signed_envelope(self.store, schema, {**base, **body}, self.s13.rw.key_reg_loc)[1]

    def _put_auth(self) -> ArtifactLocator:
        loc = self._put_signed(AuthorizationReceipt.SCHEMA, {
            "authorization_id": "auth:rollback-s14", "subject": self.subject, "parameters_digest": "sha256:" + "2" * 64,
            "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "single_use_nonce": _NONCE,
            "issued_at_utc": "2026-12-01T09:00:00Z", "valid_until_utc": "2026-12-01T12:00:00Z",
        })
        self.refs[AuthorizationReceipt.SCHEMA] = loc
        return loc

    def _put_effect_chain(self) -> None:
        """Four-record ``rollback_toggle`` chain whose action result is the stored toggle result."""
        auth, result = self.chain[AuthorizationReceipt.SCHEMA], self.refs[RollbackToggleResult.SCHEMA]
        link = {"authorization_locator": auth.to_dict(), "single_use_nonce": _NONCE, "subject": self.subject}
        resv = self._put_signed(AuthorizationReservationRecord.SCHEMA, {
            **link, "reservation_id": "resv:rollback-s14", "authorization_receipt_digest": auth.content_digest,
            "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-12-01T10:05:00Z",
        })
        execution = self._put_signed(ExecutionReceipt.SCHEMA, {
            **link, "execution_id": "exec:rollback-s14", "reservation_locator": resv.to_dict(),
            "execution_status": "succeeded", "action_result_locator": result.to_dict(), "executed_at_utc": "2026-12-01T10:06:00Z",
        })
        cons = self._put_signed(AuthorizationConsumptionRecord.SCHEMA, {
            "consumption_id": "cons:rollback-s14", "authorization_locator": auth.to_dict(),
            "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(),
            "execution_locator": execution.to_dict(), "single_use_nonce": _NONCE, "consumption_status": "consumed",
            "consumed_at_utc": "2026-12-01T10:07:00Z",
        })
        proof = self._put_signed(EffectProof.SCHEMA, {
            "effect_proof_id": "proof:rollback-s14", "authorization_locator": auth.to_dict(),
            "reservation_locator": resv.to_dict(), "execution_locator": execution.to_dict(),
            "consumption_locator": cons.to_dict(), "action_result_locator": result.to_dict(),
            "verified_at_utc": "2026-12-01T10:08:00Z",
        })
        self.refs[EffectProof.SCHEMA] = proof
        self.chain.update({"reservation": resv, "execution": execution, "consumption": cons, EffectProof.SCHEMA: proof})

    def declared_children(self, cls: type[Any]) -> tuple[ArtifactLocator, ...]:
        """Every typed child locator the stored ``cls`` document declares (top-level and nested probes)."""
        core = self.cores[cls.SCHEMA]
        kids = [ArtifactLocator.from_dict(core[n], expected_type=str(t)) for n, t in cls._LOCATOR_FIELDS.items()]
        kids += [ArtifactLocator.from_dict(core[n][_PROBE_LOCATOR], expected_type=CLOCK_ATTESTATION_SCHEMA) for n in cls._NESTED_FIELDS]
        return tuple(kids)

    def walk(self, *roots: ArtifactLocator) -> Any:
        return compute_retention_reachability_graph(roots, store=self.store, parquet_codec=self.s13.codec)


@pytest.fixture(scope="module")
def world() -> _S14World:
    """One expensive world per module; tests only append content-addressed artifacts to its store."""
    return _S14World()


def _assert_reaches(world: _S14World, root: ArtifactLocator, expected: Iterable[ArtifactLocator]) -> None:
    refs = set(world.walk(root).reachable_object_refs)
    missing = [loc.artifact_type for loc in (root, *expected) if loc.object_ref not in refs]
    _expect(not missing, f"not reached: {missing}")


# ------------------------------------------------------------------ closed keys through the graph walk


@pytest.mark.parametrize("cls", S14_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_real_envelope_tampered_with_extra_key(world: _S14World, cls: type[Any]) -> None:
    obj = cls.from_dict({**world.cores[cls.SCHEMA], "integrity": world.integrity})
    loc = world.store.put_json_artifact(cls.SCHEMA, {**obj.to_dict(), "extra_field": 1})
    with pytest.raises(ClosedValidationError, match="extra"):
        world.walk(loc)


@pytest.mark.parametrize("cls", S14_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_real_envelope_missing_a_core_key(world: _S14World, cls: type[Any]) -> None:
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    doc = {k: v for k, v in cls.from_dict({**world.cores[cls.SCHEMA], "integrity": world.integrity}).to_dict().items() if k != victim}
    with pytest.raises(ClosedValidationError, match="missing"):
        world.walk(world.store.put_json_artifact(cls.SCHEMA, doc))


# ------------------------------------------------------------------ transitive reachability (positive)


def test_world_stores_every_s14_schema_and_the_effect_chain(world: _S14World) -> None:
    for schema in _S14_SCHEMAS:
        _expect(schema in world.refs, f"world lacks {schema}")
        _expect(world.refs[schema].artifact_type == schema, f"{schema} locator is mistyped")
    _expect(len(world.chain) == 5, "effect chain must hold auth, reservation, execution, consumption and proof")


@pytest.mark.parametrize("cls", S14_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_reaches_every_declared_child_of_each_schema(world: _S14World, cls: type[Any]) -> None:
    children = world.declared_children(cls)
    _expect(len(children) >= 2, f"{cls.__name__} declares run context and clock children at minimum")
    _assert_reaches(world, world.refs[cls.SCHEMA], children)


def test_prestate_walk_reaches_consumer_stack_and_probe_clocks(world: _S14World) -> None:
    s13 = world.s13
    _assert_reaches(world, world.refs[RollbackPrestateRecord.SCHEMA], (
        s13.readback_loc, s13.flag_loc, s13.deleg_contract_loc, s13.deployment_result_loc, world.clock, world.run,
    ))


def test_protocol_walk_reaches_prestate_and_its_children(world: _S14World) -> None:
    prestate = world.refs[RollbackPrestateRecord.SCHEMA]
    _assert_reaches(world, world.refs[RollbackTestProtocol.SCHEMA], (prestate, *world.declared_children(RollbackPrestateRecord)))


def test_readback_chain_walks_back_through_drain_to_the_toggle_event(world: _S14World) -> None:
    toggle, drain = world.refs[RollbackToggleEvent.SCHEMA], world.refs[RollbackDrainRecord.SCHEMA]
    _assert_reaches(world, world.refs[FeatureFlagReadbackRecord.SCHEMA], (drain, toggle, world.chain[AuthorizationReceipt.SCHEMA]))


def test_toggle_result_walk_reaches_every_event_in_the_chain(world: _S14World) -> None:
    events = tuple(world.refs[c.SCHEMA] for c in (RollbackTestProtocol, RollbackToggleEvent, FeatureFlagAckRecord, RollbackDrainRecord, FeatureFlagReadbackRecord))
    _assert_reaches(world, world.refs[RollbackToggleResult.SCHEMA], (*events, world.chain[AuthorizationReceipt.SCHEMA], world.refs[RollbackPrestateRecord.SCHEMA]))


def test_effect_proof_walk_closes_over_the_toggle_result_and_subject_children(world: _S14World) -> None:
    subject = world.subject
    named = ("shadow_acceptance_locator", "rollback_test_protocol_locator", "rollback_prestate_locator", "consumer_deployment_readback_locator")
    subject_children = tuple(ArtifactLocator.from_dict(subject[n]) for n in named)
    chain = tuple(loc for key, loc in world.chain.items() if key != EffectProof.SCHEMA)
    _assert_reaches(world, world.chain[EffectProof.SCHEMA], (world.refs[RollbackToggleResult.SCHEMA], *chain, *subject_children))


def test_receipt_walk_reaches_every_declared_child_and_the_signed_effect_proof(world: _S14World) -> None:
    receipt = world.refs[RollbackTestReceipt.SCHEMA]
    chain = tuple(world.chain.values())
    s13 = world.s13
    _assert_reaches(world, receipt, (*world.declared_children(RollbackTestReceipt), *chain, s13.record_loc, s13.readback_loc, s13.activation_loc))


def test_rollback_target_subject_matches_the_stored_toggle_result(world: _S14World) -> None:
    toggle = RollbackToggleResult.from_dict(world.store.get_json_artifact(world.refs[RollbackToggleResult.SCHEMA]))
    validate_rollback_target_subject(world.subject, toggle, expected_run_loc=world.run)
    other_run = world.store.put_json_artifact(RUN_CONTEXT_SCHEMA, {"$schema": RUN_CONTEXT_SCHEMA, "run_id": "run:other-s14"})
    with pytest.raises(ClosedValidationError, match="does not match expected_run_loc"):
        validate_rollback_target_subject(world.subject, toggle, expected_run_loc=other_run)


def test_joint_walk_reaches_all_nine_s14_schemas_and_is_deterministic(world: _S14World) -> None:
    roots = (world.refs[RollbackTestReceipt.SCHEMA], world.refs[RollbackQueryLog.SCHEMA], world.refs[FeatureFlagAckRecord.SCHEMA])
    first, second = world.walk(*roots), world.walk(*reversed(roots))
    _expect(first.reachability_graph_digest == second.reachability_graph_digest, "graph digest must be order independent")
    reached = {loc.artifact_type for loc in first.reachable_artifact_locators}
    _expect(set(_S14_SCHEMAS) <= reached, f"S14 schemas not reached: {sorted(set(_S14_SCHEMAS) - reached)}")


# ------------------------------------------------------------------ fail closed on dangling and mistyped children


def _dangling(core: dict[str, Any], field: str, schema: str, nested_in: str | None) -> dict[str, Any]:
    """Replace ``field`` (top-level or inside probe ``nested_in``) with a never-stored locator of ``schema``."""
    absent = ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"absent": field, "nested_in": nested_in}))
    if nested_in is not None:
        return {**core, nested_in: {**core[nested_in], field: absent.to_dict()}}
    out = {**core, field: absent.to_dict()}
    digest_key = field.removesuffix("_locator") + "_digest"
    if digest_key in out:
        out[digest_key] = absent.content_digest
    return out


def _dangling_cases() -> tuple[Any, ...]:
    cases: list[Any] = []
    for cls in S14_P1_TYPES:
        cases.extend(pytest.param(cls, name, str(schema), None, id=f"{cls.__name__}.{name}") for name, schema in cls._LOCATOR_FIELDS.items())
        cases.extend(pytest.param(cls, _PROBE_LOCATOR, CLOCK_ATTESTATION_SCHEMA, probe, id=f"{cls.__name__}.{probe}") for probe in cls._NESTED_FIELDS)
    return tuple(cases)


@pytest.mark.parametrize(("cls", "field", "schema", "nested_in"), _dangling_cases())
def test_walk_fails_closed_when_an_envelope_child_is_dangling(world: _S14World, cls: type[Any], field: str, schema: str, nested_in: str | None) -> None:
    loc = world.put(cls, _dangling(world.cores[cls.SCHEMA], field, schema, nested_in))
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(loc)


def test_walk_fails_closed_when_a_child_document_carries_a_different_schema(world: _S14World) -> None:
    ack = world.refs[FeatureFlagAckRecord.SCHEMA]  # real ack bytes addressed under the toggle-event type
    confused = ArtifactLocator.from_digest(RollbackToggleEvent.SCHEMA, ack.content_digest)
    loc = world.put(RollbackDrainRecord, {**world.cores[RollbackDrainRecord.SCHEMA], "toggle_event_locator": confused.to_dict()})
    with pytest.raises(ClosedValidationError, match="'\\$schema'"):
        world.walk(loc)


def test_walk_fails_closed_when_a_receipt_effect_proof_is_dangling_after_a_valid_chain(world: _S14World) -> None:
    core = world.cores[RollbackTestReceipt.SCHEMA]
    _expect(core["rollback_test_effect_proof_locator"] == world.chain[EffectProof.SCHEMA].to_dict(), "receipt must pin the real effect proof")
    broken = _dangling(core, "rollback_test_effect_proof_locator", EffectProof.SCHEMA, None)
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(world.put(RollbackTestReceipt, broken))
