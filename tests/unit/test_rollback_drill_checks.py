"""Rollback drill check tests: real Wave 1 rollback contracts, registry-backed P1 loader, real clock authentication."""
from __future__ import annotations

import ast
from collections.abc import Callable
import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import rollback_drill_checks as m
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY, RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import CLOCK_ATTESTATION_SCHEMA as CLOCK_SCHEMA
from smart_ads.contracts.rollback_protocol import PrestateFlagProbe, PrestateHealthProbe, RollbackPrestateRecord, RollbackTestProtocol, jcs_id_set_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations

_MODULE_PATH = Path(m.__file__).resolve()
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T0 = int((datetime.datetime(2026, 11, 10, 12, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds()) * 1000
TIMES = {"proto": T0 - 60_000, "auth": T0 - 50_000, "res": T0 - 45_000, "probe": T0 - 41_000, "pre": T0 - 40_000,
         "pre_start": T0 - 30_000, "tog": T0, "ack": T0 + 100, "drn": T0 + 200, "rbk": T0 + 300, "post_start": T0 + 1_000,
         "capture": T0 + 60_000, "until": T0 + 600_000}
CLOCK_TAGS = ("prestate", "flagprobe", "healthprobe", "toggle", "ack", "drain", "readback", "log")
MODE, ROUTE, FLAG, SHA40 = "rollback_test", "/ibvi-ads", "smart_ads_rollback", "d" * 40
GW = tuple(f"g-{i:03d}" for i in range(200))
BP = ("b-000", "b-001")
LG = tuple(f"l-{i:03d}" for i in range(400))
PRECOMMITTED = tuple(sorted(GW + BP + LG))
DRAINED = ("b-000", "b-001", "g-199")
_VERIFIER = SimpleNamespace(verify_p1_envelope_signature=lambda **kw: None)
ROLES = {role: "key:ed25519:" + format(idx + 1, "064x") for idx, role in enumerate(m.ROLLBACK_ROLE_KEYS)}


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


def _key(loc: ArtifactLocator) -> bytes:
    return canonicalize_jcs(loc.to_dict())


RUN = _loc(RUN_CONTEXT_SCHEMA, "run")
AUTH = _loc(AuthorizationReceipt.SCHEMA, "auth")
REG = _loc("smart_ads/key_authorization_registry/v1", "reg")
PROTO_LOC = _loc("smart_ads/rollback_test_protocol/v1", "protocol")
PRE_LOC = _loc("smart_ads/rollback_prestate_record/v1", "prestate")
ACC_LOC = _loc("smart_ads/shadow_acceptance_record/v1", "acceptance")
ACT_LOC = _loc("smart_ads/shadow_mode_activation_result/v1", "activation")
RB_LOC = _loc("smart_ads/consumer_deployment_readback/v1", "readback")
FF_LOC = _loc("smart_ads/consumer_feature_flag_contract/v1", "flag")
DG_LOC = _loc("smart_ads/ibvi_ads_delegation_contract/v1", "delegation")
DCTX_LOC = _loc("smart_ads/ibvi_ads_delegation_context/v1", "dctx")


def _iso(ms: int) -> str:
    return (_EPOCH + datetime.timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _clock(ms: int, unc: int, tag: str) -> ClockAttestation:
    at, fmt = _EPOCH + datetime.timedelta(milliseconds=ms), "%Y-%m-%dT%H:%M:%SZ"
    issued, until = (at - datetime.timedelta(seconds=60)).strftime(fmt), (at + datetime.timedelta(seconds=120)).strftime(fmt)
    return ClockAttestation(f"clock:{tag}", _iso(ms), unc, issued, until, 600)


class _World:
    def __init__(self) -> None:
        self.registry: dict[bytes, Any] = {}
        self.locs: dict[str, ArtifactLocator] = {}
        self.ns: dict[str, SimpleNamespace] = {}
        self.subject: dict[str, Any] = {}

    def put(self, loc: ArtifactLocator, obj: Any) -> ArtifactLocator:
        self.registry[_key(loc)] = obj
        return loc

    def load(self, store: Any, loc: ArtifactLocator, cls: type, **kw: Any) -> Any:
        if _key(loc) not in self.registry:
            raise ClosedValidationError(f"{kw['label']}: unresolved artifact")
        return self.registry[_key(loc)]


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> _World:
    w = _World()
    monkeypatch.setattr(m, "_load_verified_p1_model", w.load)
    return w


def _cfg(**kw: Any) -> SimpleNamespace:
    c = SimpleNamespace(t=dict(TIMES), unc=dict.fromkeys(CLOCK_TAGS, 10), sign=False, over={}, entries=None, drained=DRAINED)
    c.t.update(kw.pop("t", {}))
    c.unc.update(kw.pop("unc", {}))
    for name, value in kw.items():
        setattr(c, name, value)
    return c


def _mk(cls: type, c: SimpleNamespace, name: str, role: str, **fields: Any) -> Any:
    integrity = P1Integrity(key_id=ROLES[role], key_registry_snapshot_locator=REG) if c.sign else None
    return cls(**{**fields, "integrity": integrity, **c.over.get(name, {})})


def _clk(w: _World, c: SimpleNamespace, tag: str, ms: int) -> ArtifactLocator:
    return w.put(_loc(CLOCK_SCHEMA, tag), _clock(ms, c.unc[tag], tag))


def _install_namespaces(w: _World) -> None:
    ident = {"migration_run_context_locator": RUN, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": SHA40}
    w.ns = {
        "acceptance": SimpleNamespace(migration_run_context_locator=RUN, shadow_mode_activation_result_locator=ACT_LOC),
        "activation": SimpleNamespace(**ident, consumer_deployment_readback_locator=RB_LOC, consumer_feature_flag_contract_locator=FF_LOC,
                                      ibvi_ads_delegation_context_locator=DCTX_LOC, shadow_mode_enabled=True, flag_key=FLAG, routing_target=ROUTE),
        "readback": SimpleNamespace(**ident, feature_flag_contract_locator=FF_LOC, ibvi_ads_delegation_contract_locator=DG_LOC, live_flag_key=FLAG),
        "flag": SimpleNamespace(**ident, ibvi_ads_delegation_contract_locator=DG_LOC, flag_key=FLAG),
        "delegation": SimpleNamespace(**ident, host_conductor_ref="conductor:h1", front_ref="front:f1", delegated_route=ROUTE),
        "dctx": SimpleNamespace(host_conductor_ref="conductor:h1", front_ref="front:f1", route=ROUTE),
    }
    for name, loc in (("acceptance", ACC_LOC), ("activation", ACT_LOC), ("readback", RB_LOC), ("flag", FF_LOC),
                      ("delegation", DG_LOC), ("dctx", DCTX_LOC)):
        w.put(loc, w.ns[name])
    w.subject = {
        "subject_kind": "rollback_target", "migration_run_context_locator": RUN, "shadow_acceptance_locator": ACC_LOC,
        "rollback_test_protocol_locator": PROTO_LOC, "rollback_prestate_locator": PRE_LOC, "consumer_deployment_readback_locator": RB_LOC,
        "consumer_deployment_readback_digest": RB_LOC.content_digest, "consumer_feature_flag_contract_locator": FF_LOC,
        "ibvi_ads_delegation_contract_locator": DG_LOC, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": SHA40,
        "routing_target": ROUTE,
    }


def _install_target(w: _World, c: SimpleNamespace) -> None:
    t = c.t
    flag_probe = PrestateFlagProbe(FLAG, True, ROUTE, _iso(t["probe"]), _clk(w, c, "flagprobe", t["probe"]))
    health_probe = PrestateHealthProbe("legacy_fallback", True, 200, 5, _iso(t["probe"]), _clk(w, c, "healthprobe", t["probe"]))
    w.put(PRE_LOC, _mk(
        RollbackPrestateRecord, c, "prestate", "rollback_verifier", migration_run_context_locator=RUN, rollback_mode=MODE,
        consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40, consumer_deployment_readback_locator=RB_LOC,
        consumer_deployment_readback_digest=RB_LOC.content_digest, consumer_feature_flag_contract_locator=FF_LOC,
        ibvi_ads_delegation_contract_locator=DG_LOC, routing_target=ROUTE, flag_readback_probe=flag_probe,
        fallback_health_probe=health_probe, recorded_at_utc=_iso(t["pre"]), clock_attestation_locator=_clk(w, c, "prestate", t["pre"])))
    w.put(PROTO_LOC, _mk(
        RollbackTestProtocol, c, "protocol", "policy_owner", migration_run_context_locator=RUN, protocol_id="proto-1",
        prestate_record_locator=PRE_LOC, flag_key=FLAG, routing_target=ROUTE, gateway_query_count=200, legacy_query_count=400,
        expected_active_dispatch_ms=60_000, expected_rate_per_second=10, max_transition_duration_ms=500, gateway_query_ids=GW,
        boundary_probe_ids=BP, legacy_query_ids=LG, precommitted_query_ids=PRECOMMITTED, issued_at_utc=_iso(t["proto"]),
        valid_until_utc=_iso(t["until"])))
    _install_namespaces(w)


def _install_events(w: _World, c: SimpleNamespace) -> None:
    t, common = c.t, {"migration_run_context_locator": RUN, "rollback_mode": MODE}
    tog = _mk(RollbackToggleEvent, c, "toggle", "toggle_executor", **common, authorization_locator=AUTH, flag_key=FLAG,
              target_flag_enabled=False, routing_target=ROUTE, boundary_query_ids=BP, toggled_at_utc=_iso(t["tog"]),
              toggle_epoch_ms=t["tog"], clock_attestation_locator=_clk(w, c, "toggle", t["tog"]))
    w.locs["toggle"] = w.put(tog.locator(), tog)
    ack = _mk(FeatureFlagAckRecord, c, "ack", "hermes_runtime", **common, toggle_event_locator=w.locs["toggle"], flag_key=FLAG,
              observed_flag_enabled=False, routing_target=ROUTE, observed_boundary_query_ids=BP, acked_at_utc=_iso(t["ack"]),
              ack_epoch_ms=t["ack"], clock_attestation_locator=_clk(w, c, "ack", t["ack"]))
    w.locs["ack"] = w.put(ack.locator(), ack)
    drn = _mk(RollbackDrainRecord, c, "drain", "routing_runtime", **common, toggle_event_locator=w.locs["toggle"],
              drained_query_ids=c.drained, all_inflight_drained=True, drained_at_utc=_iso(t["drn"]), drain_epoch_ms=t["drn"],
              clock_attestation_locator=_clk(w, c, "drain", t["drn"]))
    w.locs["drain"] = w.put(drn.locator(), drn)
    rbk = _mk(FeatureFlagReadbackRecord, c, "readback", "hermes_runtime", **common, drain_record_locator=w.locs["drain"],
              flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE, post_drain_confirmed=True,
              readback_at_utc=_iso(t["rbk"]), readback_epoch_ms=t["rbk"], clock_attestation_locator=_clk(w, c, "readback", t["rbk"]))
    w.locs["readback"] = w.put(rbk.locator(), rbk)


def _e(qid: str, dispatch: int, done: int, route: str, flag: bool) -> dict[str, Any]:
    return {"query_id": qid, "dispatch_epoch_ms": dispatch, "completion_epoch_ms": done, "route": route, "latency_ms": done - dispatch,
            "status": "ok", "observed_flag_enabled": flag, "boundary_member": qid in BP}


def _entry_dicts(t: dict[str, int]) -> list[dict[str, Any]]:
    out = [_e(q, t["pre_start"] + 100 * i, t["tog"] + 50 if i == 199 else t["pre_start"] + 100 * i + 20, "gateway", True)
           for i, q in enumerate(GW)]
    out += [_e(q, t["tog"] + 10 + 10 * j, t["tog"] + 150, "legacy", False) for j, q in enumerate(BP)]
    out += [_e(q, t["post_start"] + 100 * i, t["post_start"] + 100 * i + 20, "legacy", False) for i, q in enumerate(LG)]
    return out


def _install_log(w: _World, c: SimpleNamespace) -> None:
    raw = _entry_dicts(c.t)
    if c.entries is not None:
        c.entries(raw)
    entries = tuple(sorted((RollbackQueryEntry(**d) for d in raw), key=lambda e: (e.query_id.encode(), e.dispatch_epoch_ms)))
    log = _mk(RollbackQueryLog, c, "log", "rollback_verifier", migration_run_context_locator=RUN, rollback_mode=MODE,
              toggle_event_locator=w.locs["toggle"], entries=entries, log_captured_at_utc=_iso(c.t["capture"]),
              clock_attestation_locator=_clk(w, c, "log", c.t["capture"]),
              log_entries_digest=jcs_sha256([e.to_dict() for e in entries]))
    w.locs["log"] = w.put(log.locator(), log)


def _install(w: _World, **kw: Any) -> SimpleNamespace:
    c = _cfg(**kw)
    _install_target(w, c)
    _install_events(w, c)
    _install_log(w, c)
    return c


def _patch(qid: str, **fields: Any) -> Callable[[list[dict[str, Any]]], None]:
    def apply(raw: list[dict[str, Any]]) -> None:
        for d in raw:
            if d["query_id"] == qid:
                d.update(fields)
                d["latency_ms"] = d["completion_epoch_ms"] - d["dispatch_epoch_ms"]
    return apply


def _move(qid: str, dispatch: int) -> Callable[[list[dict[str, Any]]], None]:
    return _patch(qid, dispatch_epoch_ms=dispatch, completion_epoch_ms=dispatch + 20)


def _ctx(roles: dict[str, str] | None = None, **kw: Any) -> m.RollbackCheckContext:
    return m.make_rollback_check_context(store=InMemoryCellObjectStore(), signature_verifier=None, require_signed=False,
                                         expected_role_key_ids=roles, **kw)


def _run(w: _World, ctx: m.RollbackCheckContext | None = None, *, auth: ArtifactLocator = AUTH, **target_kw: Any) -> tuple[Any, Any, Any]:
    ctx = ctx or _ctx()
    target = m.verify_rollback_target_bindings(ctx, w.subject, **target_kw)
    chain = m.verify_rollback_event_chain(
        ctx, target, toggle_event_locator=w.locs["toggle"], feature_flag_ack_locator=w.locs["ack"],
        rollback_drain_locator=w.locs["drain"], feature_flag_readback_locator=w.locs["readback"], authorization_locator=auth,
        authorization_issued_at_utc=_iso(TIMES["auth"]), reservation_reserved_at_utc=_iso(TIMES["res"]))
    stats = m.verify_rollback_query_log_semantics(ctx, target, chain, query_log_locator=w.locs["log"])
    return target, chain, stats


def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info:
        fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")


def test_happy_path_derives_exact_stats_and_digests(world: _World) -> None:
    _install(world)
    target, chain, stats = _run(world)
    _expect(target.prestate_clock.uncertainty_ms == 10 and target.flag_probe_clock.timestamp_us == TIMES["probe"] * 1000)
    _expect((chain.toggle_ms, chain.drain_ms, chain.transition_duration_ms) == (T0, T0 + 200, 200))
    _expect((stats.margin_toggle_ms, stats.margin_drain_ms) == (20, 20))
    _expect((stats.gateway_success_count, stats.legacy_success_count, stats.transition_probe_count) == (200, 400, 2))
    _expect(stats.gateway_id_set_digest == jcs_id_set_digest(GW) and stats.legacy_id_set_digest == jcs_id_set_digest(LG))
    _expect(stats.transition_probe_id_set_digest == jcs_id_set_digest(BP))
    _expect(stats.injected_id_set_digest == stats.completed_id_set_digest == jcs_id_set_digest(PRECOMMITTED))
    _expect((stats.active_dispatch_duration_ms, stats.pre_start_ms, stats.post_start_ms) == (60_000, T0 - 30_000, T0 + 1_000))
    _expect((stats.missing_count, stats.duplicate_count, stats.disallowed_route_count, stats.error_count) == (0, 0, 0, 0))


def test_role_key_ids_exact_ten_distinct_roles() -> None:
    _expect(m.ROLLBACK_ROLE_KEYS == ("authorizer", "reservation_service", "toggle_executor", "consumption_ledger", "readiness_builder",
                                     "consumer_routing_verifier", "policy_owner", "hermes_runtime", "routing_runtime", "rollback_verifier"))
    checked = m.check_role_key_ids(ROLES, require_signed=True, allow_unpinned=False)
    _expect(dict(checked or {}) == ROLES)
    _raises("required when require_signed=True", lambda: m.check_role_key_ids(None, require_signed=True, allow_unpinned=False))
    _expect(m.check_role_key_ids(None, require_signed=True, allow_unpinned=True) is None)
    _expect(m.check_role_key_ids(None, require_signed=False, allow_unpinned=False) is None)
    partial = {k: v for k, v in ROLES.items() if k != "policy_owner"}
    _raises("must pin exactly the 10 roles", lambda: m.check_role_key_ids(partial, require_signed=False, allow_unpinned=True))
    _raises("must pin exactly the 10 roles", lambda: m.check_role_key_ids({**ROLES, "extra": ROLES["authorizer"]}, require_signed=False, allow_unpinned=False))
    shared = {**ROLES, "rollback_verifier": ROLES["hermes_runtime"]}
    _raises("pairwise distinct", lambda: m.check_role_key_ids(shared, require_signed=True, allow_unpinned=False))
    _raises("expected_role_key_ids['authorizer']", lambda: m.check_role_key_ids({**ROLES, "authorizer": "key:rsa:1"}, require_signed=False, allow_unpinned=False))
    _raises("expected mapping", lambda: m.check_role_key_ids([("authorizer", ROLES["authorizer"])], require_signed=False, allow_unpinned=False))
    _raises("allow_unpinned: expected bool", lambda: m.check_role_key_ids(None, require_signed=False, allow_unpinned=1))


def test_effect_key_map_translates_to_s13_slots() -> None:
    mapped = m.effect_key_map_from_roles(m.check_role_key_ids(ROLES, require_signed=True, allow_unpinned=False))
    _expect(dict(mapped or {}) == {"authorization": ROLES["authorizer"], "reservation": ROLES["reservation_service"],
                                   "execution": ROLES["toggle_executor"], "consumption": ROLES["consumption_ledger"],
                                   "effect_proof": ROLES["readiness_builder"]})
    _expect(m.effect_key_map_from_roles(None) is None)


def test_context_requires_role_map_for_signed_pinned_runs() -> None:
    store = InMemoryCellObjectStore()
    _raises("expected_role_key_ids: required", lambda: m.make_rollback_check_context(store=store, signature_verifier=_VERIFIER, require_signed=True))
    ctx = m.make_rollback_check_context(store=store, signature_verifier=_VERIFIER, require_signed=True, allow_unpinned=True)
    _expect(ctx.role_key_ids is None and ctx.require_signed is True)
    _raises("expected_clock_key_id", lambda: _ctx(expected_clock_key_id="key:ed25519:XYZ"))


def test_signer_role_pins(world: _World) -> None:
    _install(world, sign=True)
    _run(world, _ctx(ROLES))
    _raises("rollback_test_protocol.integrity.key_id", lambda: _run(world, _ctx({**ROLES, "policy_owner": "key:ed25519:" + "e" * 64})))
    wrong = P1Integrity(key_id=ROLES["hermes_runtime"], key_registry_snapshot_locator=REG)
    _install(world, sign=True, over={"drain": {"integrity": wrong}})
    _raises("rollback_drain.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _install(world, sign=True, over={"log": {"integrity": None}})
    _raises("rollback_query_log.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _install(world)
    _raises("rollback_test_protocol.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _raises("does not match expected_clock_key_id", lambda: _run(world, _ctx(expected_clock_key_id=ROLES["rollback_verifier"])))


@pytest.mark.parametrize(("tag", "fragment"), [
    ("flagprobe", "flag_readback_probe: timestamp outside authenticated clock interval"),
    ("healthprobe", "fallback_health_probe: timestamp outside authenticated clock interval"),
    ("prestate", "rollback_prestate: timestamp outside"),
    ("toggle", "toggle_event: timestamp outside"),
    ("drain", "rollback_drain: timestamp outside"),
    ("log", "rollback_query_log: timestamp outside"),
])
def test_record_and_probe_clocks_must_contain_timestamp(world: _World, tag: str, fragment: str) -> None:
    _install(world)
    world.put(_loc(CLOCK_SCHEMA, tag), _clock(T0 + 5_000_000, 10, tag))
    _raises(fragment, lambda: _run(world))


def test_probe_clock_uncertainty_and_resolution_rejections(world: _World) -> None:
    _install(world, unc={"healthprobe": 1500})
    _raises("exceeds configured_max_uncertainty_ms 1000", lambda: _run(world))
    _install(world)
    del world.registry[_key(_loc(CLOCK_SCHEMA, "flagprobe"))]
    _raises("flag_readback_probe.clock_attestation: unresolved", lambda: _run(world))
    _install(world)
    world.put(_loc(CLOCK_SCHEMA, "ack"), SimpleNamespace(uncertainty_ms=0))
    _raises("expected ClockAttestation", lambda: _run(world))


@pytest.mark.parametrize(("name", "field", "value", "fragment"), [
    ("readback", "live_flag_key", "other_flag", "rollback_target.flag_key"),
    ("flag", "flag_key", "other_flag", "rollback_target.flag_key"),
    ("activation", "routing_target", "/other", "rollback_target.routing_target"),
    ("delegation", "consumer_commit_sha", "e" * 40, "rollback_target.consumer_commit_sha"),
    ("readback", "consumer_repository", "x/y", "rollback_target.consumer_repository"),
    ("flag", "ibvi_ads_delegation_contract_locator", _loc("smart_ads/ibvi_ads_delegation_contract/v1", "x"), "ibvi_ads_delegation_contract_locator"),
    ("readback", "feature_flag_contract_locator", _loc("smart_ads/consumer_feature_flag_contract/v1", "x"), "consumer_feature_flag_contract_locator"),
    ("readback", "migration_run_context_locator", _loc(RUN_CONTEXT_SCHEMA, "x"), "rollback_target.migration_run_context_locator"),
    ("acceptance", "migration_run_context_locator", _loc(RUN_CONTEXT_SCHEMA, "x"), "shadow_acceptance does not match"),
    ("dctx", "front_ref", "front:other", "ibvi_ads_delegation_context.front_ref"),
    ("dctx", "route", "/other", "ibvi_ads_delegation_context.route"),
    ("activation", "shadow_mode_enabled", False, "shadow_mode_enabled"),
    ("acceptance", "final_decision_status", "rejected", "final_decision_status"),
])
def test_b1_mismatches_rejected(world: _World, name: str, field: str, value: Any, fragment: str) -> None:
    _install(world)
    setattr(world.ns[name], field, value)
    _raises(fragment, lambda: _run(world))


def test_b1_prestate_protocol_and_subject_bindings(world: _World) -> None:
    _install(world, over={"prestate": {"consumer_deployment_readback_digest": "sha256:" + "9" * 64}})
    _raises("consumer_deployment_readback_digest", lambda: _run(world))
    _install(world, over={"protocol": {"flag_key": "other_flag"}})
    _raises("rollback_target.flag_key: protocol does not match", lambda: _run(world))
    _install(world, over={"protocol": {"prestate_record_locator": _loc("smart_ads/rollback_prestate_record/v1", "x")}})
    _raises("rollback_target.rollback_prestate_locator", lambda: _run(world))
    _install(world, over={"prestate": {"rollback_mode": "incident_rollback"}})
    _raises("rollback_prestate.rollback_mode", lambda: _run(world))
    _install(world)
    _raises("subject_kind", lambda: m.verify_rollback_target_bindings(_ctx(), {**world.subject, "subject_kind": "x"}))
    _raises("rollback_target_subject", lambda: m.verify_rollback_target_bindings(_ctx(), {**world.subject, "extra": 1}))


def _toggle_result(w: _World, **over: Any) -> RollbackToggleResult:
    fields = dict(
        migration_run_context_locator=RUN, rollback_protocol_locator=PROTO_LOC, toggle_event_locator=w.locs["toggle"],
        feature_flag_ack_locator=w.locs["ack"], rollback_drain_locator=w.locs["drain"], feature_flag_readback_locator=w.locs["readback"],
        consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40, consumer_deployment_readback_locator=RB_LOC,
        consumer_feature_flag_contract_locator=FF_LOC, ibvi_ads_delegation_contract_locator=DG_LOC, flag_key=FLAG, routing_target=ROUTE,
        final_flag_enabled=False, completed_at_utc=_iso(T0 + 500), clock_attestation_locator=_loc(CLOCK_SCHEMA, "result"))
    return RollbackToggleResult(**{**fields, **over})


def test_b1_optional_toggle_result_bindings(world: _World) -> None:
    _install(world)
    _run(world, toggle_result=_toggle_result(world))
    _raises("flag_key: toggle_result does not match", lambda: _run(world, toggle_result=_toggle_result(world, flag_key="other_flag")))
    other = _loc("smart_ads/rollback_test_protocol/v1", "x")
    _raises("rollback_test_protocol_locator: toggle_result", lambda: _run(world, toggle_result=_toggle_result(world, rollback_protocol_locator=other)))
    _raises("expected RollbackToggleResult", lambda: _run(world, toggle_result=SimpleNamespace()))
    _raises("expected RollbackTestReceipt", lambda: _run(world, receipt=_toggle_result(world)))
    _install(world, sign=True)
    _raises("rollback_toggle_result.integrity.key_id", lambda: _run(world, _ctx(ROLES), toggle_result=_toggle_result(world)))


@pytest.mark.parametrize(("over", "fragment"), [
    ({"ack": {"rollback_mode": "incident_rollback"}}, "feature_flag_ack.rollback_mode"),
    ({"readback": {"rollback_mode": "incident_rollback"}}, "feature_flag_readback.rollback_mode"),
    ({"ack": {"toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", "x")}}, "feature_flag_ack.toggle_event_locator"),
    ({"drain": {"toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", "x")}}, "rollback_drain.toggle_event_locator"),
    ({"readback": {"drain_record_locator": _loc("smart_ads/rollback_drain_record/v1", "x")}}, "feature_flag_readback.drain_record_locator"),
    ({"toggle": {"boundary_query_ids": ("b-000",)}}, "boundary_query_ids: toggle_event.boundary_query_ids"),
    ({"ack": {"observed_boundary_query_ids": ("b-001",)}}, "observed_boundary_query_ids does not match"),
    ({"readback": {"flag_key": "other_flag"}}, "rollback_event_chain.flag_key"),
    ({"ack": {"migration_run_context_locator": _loc(RUN_CONTEXT_SCHEMA, "x")}}, "feature_flag_ack.migration_run_context_locator"),
    ({"log": {"toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", "x")}}, "rollback_query_log.toggle_event_locator"),
    ({"log": {"rollback_mode": "incident_rollback"}}, "rollback_query_log.rollback_mode"),
])
def test_event_chain_links_and_modes(world: _World, over: dict[str, Any], fragment: str) -> None:
    _install(world, over=over)
    _raises(fragment, lambda: _run(world))


@pytest.mark.parametrize(("times", "fragment"), [
    ({"ack": T0 - 1}, "toggle_epoch_ms > ack_epoch_ms"),
    ({"drn": T0 + 50}, "ack_epoch_ms > drain_epoch_ms"),
    ({"rbk": T0 + 150}, "drain_epoch_ms > readback_epoch_ms"),
    ({"pre": T0 + 1, "probe": T0}, "prestate.recorded_at_utc > toggle_epoch_ms"),
    ({"until": T0 + 250}, "readback_epoch_ms > protocol.valid_until_utc"),
    ({"proto": T0 - 49_000}, "protocol.issued_at_utc > authorization.issued_at_utc"),
    ({"pre": T0 - 46_000, "probe": T0 - 47_000}, "reservation.reserved_at_utc > prestate.recorded_at_utc"),
])
def test_event_chain_strict_chronology(world: _World, times: dict[str, int], fragment: str) -> None:
    _install(world, t=times)
    _raises(fragment, lambda: _run(world))


def test_worst_case_transition_includes_clock_uncertainty(world: _World) -> None:
    times = {"drn": T0 + 400, "rbk": T0 + 450}
    _install(world, t=times)
    _expect(_run(world)[1].transition_duration_ms == 400)
    _install(world, t=times, unc={"drain": 60})
    _raises("worst-case transition duration 520 ms", lambda: _run(world))
    _install(world, t=times, unc={"ack": 51})
    _raises("worst-case transition duration 502 ms", lambda: _run(world))
    _install(world, t={"drn": T0 + 501, "rbk": T0 + 550})
    _raises("worst-case transition duration", lambda: _run(world))


@pytest.mark.parametrize(("qid", "dispatch", "log_unc", "fragment"), [
    ("l-000", T0 - 15, 10, "guard band"),
    ("l-000", T0 - 20, 10, "guard band"),
    ("l-000", T0 - 100, 10, "pre_toggle: dispatched query ids differ"),
    ("l-000", T0 - 100, 200, "guard band"),
    ("b-000", T0 + 215, 10, "guard band"),
    ("l-000", T0 + 220, 10, "guard band"),
    ("l-000", T0 + 300, 200, "guard band"),
    ("l-000", T0 + 300, 10, "inter-dispatch gap 800"),
])
def test_cross_clock_guard_bands(world: _World, qid: str, dispatch: int, log_unc: int, fragment: str) -> None:
    _install(world, entries=_move(qid, dispatch), unc={"log": log_unc})
    _raises(fragment, lambda: _run(world))


def test_non_probe_in_transition_and_missing_probe_rejected(world: _World) -> None:
    _install(world, entries=_move("l-000", T0 + 50))
    _raises("transition_probe: dispatched query ids differ", lambda: _run(world))
    _install(world, entries=_move("b-001", T0 + 2_000))
    _raises("transition_probe: dispatched query ids differ", lambda: _run(world))


def test_duplicate_query_id_rejected(world: _World) -> None:
    def add_dup(raw: list[dict[str, Any]]) -> None:
        raw.append(_e("l-399", TIMES["post_start"] + 40_000, TIMES["post_start"] + 40_020, "legacy", False))
    _install(world, entries=add_dup)
    _raises("1 duplicate query_id", lambda: _run(world))


@pytest.mark.parametrize(("mutate", "fragment"), [
    (_move("g-001", T0 - 30_000 + 40), "inter-dispatch gap 40"),
    (_move("g-001", T0 - 30_000 + 160), "inter-dispatch gap 160"),
    (_move("l-000", T0 + 1_000 - 200), "inter-dispatch gap 300"),
    (_move("l-001", T0 + 1_000 + 49), "inter-dispatch gap 49"),
    (_move("l-399", T0 + 1_000 + 39_940), "last dispatch must equal first dispatch + 39900"),
    (_move("g-199", T0 - 30_000 + 19_850), "last dispatch must equal first dispatch + 19900"),
])
def test_cadence_gaps_and_span(world: _World, mutate: Callable[[list[dict[str, Any]]], None], fragment: str) -> None:
    _install(world, entries=mutate)
    _raises(fragment, lambda: _run(world))


def test_phase_anchors(world: _World) -> None:
    _install(world, t={"pre": T0 - 25_000})
    _raises("prestate.recorded_at_utc must not be after pre_start_ms", lambda: _run(world))
    _install(world, t={"rbk": T0 + 1_500})
    _raises("post_start_ms must be >= max(readback_ms", lambda: _run(world))
    _install(world, t={"pre_start": T0 - 20_010})
    _raises("active window must end by toggle_ms - M_tog", lambda: _run(world))
    _install(world, t={"capture": T0 + 40_000})
    _raises("log_captured_at_utc: precedes the last post-drain dispatch", lambda: _run(world))
    _install(world, t={"capture": T0 + 700_000})
    _raises("log_captured_at_utc: after protocol.valid_until_utc", lambda: _run(world))


def test_exact_drain_set(world: _World) -> None:
    _install(world, drained=BP)
    _raises("drained_query_ids differ", lambda: _run(world))
    _install(world, drained=("b-000", "b-001", "g-198", "g-199"))
    _raises("drained_query_ids differ", lambda: _run(world))
    _install(world, entries=_patch("b-001", completion_epoch_ms=T0 + 250))
    _raises("['b-001']: completion_epoch_ms after drain_epoch_ms", lambda: _run(world))
    _install(world, entries=_patch("g-199", completion_epoch_ms=T0 + 260))
    _raises("['g-199']: completion_epoch_ms after drain_epoch_ms", lambda: _run(world))


@pytest.mark.parametrize(("qid", "fields", "fragment"), [
    ("g-005", {"route": "legacy"}, "pre_toggle['g-005'].route"),
    ("g-005", {"observed_flag_enabled": False}, "pre_toggle['g-005'].observed_flag_enabled"),
    ("l-005", {"status": "error"}, "post_drain['l-005'].status"),
    ("l-005", {"observed_flag_enabled": True}, "post_drain['l-005'].observed_flag_enabled"),
    ("l-006", {"route": "gateway"}, "post_drain['l-006'].route"),
    ("b-000", {"status": "timeout"}, "transition_probe['b-000'].status"),
    ("b-000", {"boundary_member": False}, "['b-000'].boundary_member"),
    ("g-010", {"boundary_member": True}, "['g-010'].boundary_member"),
])
def test_per_entry_route_flag_status_and_boundary_member(world: _World, qid: str, fields: dict[str, Any], fragment: str) -> None:
    _install(world, entries=_patch(qid, **fields))
    _raises(fragment, lambda: _run(world))


def test_wrong_argument_types_rejected(world: _World) -> None:
    _install(world)
    target, chain, _ = _run(world)
    ctx = _ctx()
    _raises("toggle_event.authorization_locator", lambda: _run(world, auth=_loc(AuthorizationReceipt.SCHEMA, "other")))
    _raises("expected VerifiedRollbackTarget", lambda: m.verify_rollback_event_chain(
        ctx, SimpleNamespace(), toggle_event_locator=world.locs["toggle"], feature_flag_ack_locator=world.locs["ack"],
        rollback_drain_locator=world.locs["drain"], feature_flag_readback_locator=world.locs["readback"],
        authorization_locator=AUTH, authorization_issued_at_utc=_iso(TIMES["auth"]), reservation_reserved_at_utc=_iso(TIMES["res"])))
    _raises("expected VerifiedRollbackTarget and VerifiedEventChain",
            lambda: m.verify_rollback_query_log_semantics(ctx, target, SimpleNamespace(), query_log_locator=world.locs["log"]))
    _raises("rollback_query_log", lambda: m.verify_rollback_query_log_semantics(ctx, target, chain, query_log_locator=world.locs["toggle"]))


def test_module_structural_budgets_and_pure_layer() -> None:
    for path in (_MODULE_PATH, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1  # type: ignore[operator]
                _expect(span <= 49, f"{path.name}:{node.name} spans {span} lines")
    module_source = _MODULE_PATH.read_text(encoding="utf-8")
    _expect(not any(isinstance(n, ast.Assert) for n in ast.walk(ast.parse(module_source))), "ast.Assert in module")
    _expect(scan_pure_layer_ast_violations(module_source, filename=str(_MODULE_PATH)) == [], "pure-layer violations")
    _expect({"ROLLBACK_ROLE_KEYS", "check_role_key_ids", "effect_key_map_from_roles", "authenticate_bound_clock",
             "VerifiedRollbackTarget", "verify_rollback_target_bindings", "VerifiedEventChain", "verify_rollback_event_chain",
             "DerivedQueryLogStats", "verify_rollback_query_log_semantics"} <= set(m.__all__))
