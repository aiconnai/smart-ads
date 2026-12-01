"""Rollback drill check tests: real Wave 1 rollback + S13/PR5 predecessor contracts, registry-backed P1 loader, real clocks."""
from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import replace
import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import rollback_drill_checks as m
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY, RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import AuthorizationReceipt, EffectProof, sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord
from smart_ads.contracts.rollback_events import RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import CLOCK_ATTESTATION_SCHEMA as CLOCK_SCHEMA
from smart_ads.contracts.rollback_protocol import PrestateFlagProbe, PrestateHealthProbe, RollbackPrestateRecord
from smart_ads.contracts.rollback_protocol import RollbackTestProtocol, jcs_id_set_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA as CERT_SCHEMA
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord, ShadowModeActivationResult
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.governance import _s13_cli_fixtures as s13
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5

_MODULE_PATH = Path(m.__file__).resolve()
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T0 = int((datetime.datetime(2026, 11, 10, 12, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds()) * 1000
TIMES = {"proto": T0 - 60_000, "acc": T0 - 55_000, "auth": T0 - 50_000, "res": T0 - 45_000, "probe": T0 - 41_000,
         "pre": T0 - 40_000, "pre_start": T0 - 30_000, "tog": T0, "ack": T0 + 100, "drn": T0 + 200, "rbk": T0 + 300,
         "post_start": T0 + 1_000, "capture": T0 + 60_000, "until": T0 + 600_000}
CLOCK_TAGS = ("prestate", "flagprobe", "healthprobe", "toggle", "ack", "drain", "readback", "log")
RUN, MODE, ROUTE, FLAG, SHA40, SHA = pr5._RUN_LOC, "rollback_test", "/ibvi-ads", "ibvi_ads.smart_ads_read_v1", "3" * 40, s13.SHA
GW = tuple(f"g-{i:03d}" for i in range(200))
BP = ("b-000", "b-001")
LG = tuple(f"l-{i:03d}" for i in range(400))
PRECOMMITTED = tuple(sorted(GW + BP + LG))
DRAINED = ("b-000", "b-001", "g-199")
ROLES = {role: "key:ed25519:" + format(idx + 1, "064x") for idx, role in enumerate(m.ROLLBACK_ROLE_KEYS)}


class _NoopVerifier:
    def verify_p1_envelope_signature(self, **_: Any) -> None:
        return None


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


def _key(loc: ArtifactLocator) -> bytes:
    return canonicalize_jcs(loc.to_dict())


AUTH = _loc(AuthorizationReceipt.SCHEMA, "auth")
REG = _loc("smart_ads/key_authorization_registry/v1", "reg")
PROTO_LOC = _loc("smart_ads/rollback_test_protocol/v1", "protocol")
PRE_LOC = _loc("smart_ads/rollback_prestate_record/v1", "prestate")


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
        self.subject: dict[str, Any] = {}

    def put(self, loc: ArtifactLocator, obj: Any) -> ArtifactLocator:
        self.registry[_key(loc)] = obj
        return loc

    def add(self, name: str, obj: Any) -> Any:
        self.locs[name] = self.put(obj.locator(), obj)
        return obj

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


def _over(c: SimpleNamespace, name: str, obj: Any, **fields: Any) -> Any:
    return replace(obj, **{**fields, **c.over.get(name, {})})


def _clk(w: _World, c: SimpleNamespace, tag: str, ms: int) -> ArtifactLocator:
    return w.put(_loc(CLOCK_SCHEMA, tag), _clock(ms, c.unc[tag], tag))


def _install_predecessors(w: _World, c: SimpleNamespace) -> None:
    """Real PR5 consumer stack, S13 `ShadowModeActivationResult` and `ShadowAcceptanceRecord`, content-addressed."""
    dctx, dg, ff, rb = pr5._build_consumer_stack()
    dctx, dg = w.add("dctx", _over(c, "dctx", dctx)), w.add("delegation", _over(c, "delegation", dg))
    ff = w.add("flag", _over(c, "flag", ff, ibvi_ads_delegation_contract_locator=w.locs["delegation"]))
    w.add("readback", _over(c, "readback", rb, capture_replay_digest="", feature_flag_contract_locator=w.locs["flag"],
                            feature_flag_contract_digest=w.locs["flag"].content_digest,
                            ibvi_ads_delegation_contract_locator=w.locs["delegation"],
                            ibvi_ads_delegation_contract_digest=w.locs["delegation"].content_digest))
    head = _loc(LIVE_CERTIFICATION_HEAD_SCHEMA, "head")
    locs = {"readback": w.locs["readback"], "flag": w.locs["flag"], "ctx": w.locs["dctx"],
            "release": _loc(LegacySeamRelease.SCHEMA, "rel"), "parity": _loc(SeamParityRecord.SCHEMA, "par")}
    prereqs = SimpleNamespace(live_certification_certificate_locator=_loc(CERT_SCHEMA, "cert"),
                              live_certification_head_locator=head)
    act = w.add("activation", _over(c, "activation", s13._activation(locs, prereqs)))
    daily = sort_artifact_locators([_loc(DailyAcceptanceToken.SCHEMA, f"d{i}") for i in range(5)], field_name="daily")
    weekly = sort_artifact_locators([_loc(WeeklyAcceptanceToken.SCHEMA, f"w{i}") for i in range(4)], field_name="weekly")
    w.add("acceptance", _over(c, "acceptance", ShadowAcceptanceRecord(
        "acceptance-s14", RUN, _loc(AcceptanceProfile.SCHEMA, "profile"), _loc(BusinessCalendar.SCHEMA, "cal"),
        _loc(EffectProof.SCHEMA, "shadow-proof"), act.locator(), head, 1, SHA, daily, weekly,
        _loc(OperationalReadProofSet.SCHEMA, "ps"), SHA, SHA, _iso(c.t["acc"]), pr5._UNSIGNED)))


def _install_target(w: _World, c: SimpleNamespace) -> None:
    t, rb, ff, dg = c.t, w.locs["readback"], w.locs["flag"], w.locs["delegation"]
    flag_probe = PrestateFlagProbe(FLAG, True, ROUTE, _iso(t["probe"]), _clk(w, c, "flagprobe", t["probe"]))
    health_probe = PrestateHealthProbe("legacy_fallback", True, 200, 5, _iso(t["probe"]), _clk(w, c, "healthprobe", t["probe"]))
    w.put(PRE_LOC, _mk(
        RollbackPrestateRecord, c, "prestate", "rollback_verifier", migration_run_context_locator=RUN, rollback_mode=MODE,
        consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40, consumer_deployment_readback_locator=rb,
        consumer_deployment_readback_digest=rb.content_digest, consumer_feature_flag_contract_locator=ff,
        ibvi_ads_delegation_contract_locator=dg, routing_target=ROUTE, flag_readback_probe=flag_probe,
        fallback_health_probe=health_probe, recorded_at_utc=_iso(t["pre"]),
        clock_attestation_locator=_clk(w, c, "prestate", t["pre"])))
    w.put(PROTO_LOC, _mk(
        RollbackTestProtocol, c, "protocol", "policy_owner", migration_run_context_locator=RUN, protocol_id="proto-1",
        prestate_record_locator=PRE_LOC, flag_key=FLAG, routing_target=ROUTE, gateway_query_count=200, legacy_query_count=400,
        expected_active_dispatch_ms=60_000, expected_rate_per_second=10, max_transition_duration_ms=500, gateway_query_ids=GW,
        boundary_probe_ids=BP, legacy_query_ids=LG, precommitted_query_ids=PRECOMMITTED, issued_at_utc=_iso(t["proto"]),
        valid_until_utc=_iso(t["until"])))
    w.subject = {
        "subject_kind": "rollback_target", "migration_run_context_locator": RUN,
        "shadow_acceptance_locator": w.locs["acceptance"], "rollback_test_protocol_locator": PROTO_LOC,
        "rollback_prestate_locator": PRE_LOC, "consumer_deployment_readback_locator": rb,
        "consumer_deployment_readback_digest": rb.content_digest, "consumer_feature_flag_contract_locator": ff,
        "ibvi_ads_delegation_contract_locator": dg, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": SHA40,
        "routing_target": ROUTE,
    }


def _install_events(w: _World, c: SimpleNamespace) -> None:
    t, common = c.t, {"migration_run_context_locator": RUN, "rollback_mode": MODE}
    tog = _mk(RollbackToggleEvent, c, "toggle", "toggle_executor", **common, authorization_locator=AUTH, flag_key=FLAG,
              target_flag_enabled=False, routing_target=ROUTE, boundary_query_ids=BP, toggled_at_utc=_iso(t["tog"]),
              toggle_epoch_ms=t["tog"], clock_attestation_locator=_clk(w, c, "toggle", t["tog"]))
    w.add("toggle", tog)
    w.add("ack", _mk(FeatureFlagAckRecord, c, "ack", "hermes_runtime", **common, toggle_event_locator=w.locs["toggle"],
                     flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE, observed_boundary_query_ids=BP,
                     acked_at_utc=_iso(t["ack"]), ack_epoch_ms=t["ack"], clock_attestation_locator=_clk(w, c, "ack", t["ack"])))
    w.add("drain", _mk(RollbackDrainRecord, c, "drain", "routing_runtime", **common, toggle_event_locator=w.locs["toggle"],
                       drained_query_ids=c.drained, all_inflight_drained=True, drained_at_utc=_iso(t["drn"]),
                       drain_epoch_ms=t["drn"], clock_attestation_locator=_clk(w, c, "drain", t["drn"])))
    w.add("readback_event", _mk(
        FeatureFlagReadbackRecord, c, "readback_event", "hermes_runtime", **common, drain_record_locator=w.locs["drain"],
        flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE, post_drain_confirmed=True,
        readback_at_utc=_iso(t["rbk"]), readback_epoch_ms=t["rbk"], clock_attestation_locator=_clk(w, c, "readback", t["rbk"])))


def _e(qid: str, dispatch: int, done: int, route: str, flag: bool) -> dict[str, Any]:
    return {"query_id": qid, "dispatch_epoch_ms": dispatch, "completion_epoch_ms": done, "route": route,
            "latency_ms": done - dispatch, "status": "ok", "observed_flag_enabled": flag, "boundary_member": qid in BP}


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
    w.add("log", _mk(RollbackQueryLog, c, "log", "rollback_verifier", migration_run_context_locator=RUN, rollback_mode=MODE,
                     toggle_event_locator=w.locs["toggle"], entries=entries, log_captured_at_utc=_iso(c.t["capture"]),
                     clock_attestation_locator=_clk(w, c, "log", c.t["capture"]),
                     log_entries_digest=jcs_sha256([e.to_dict() for e in entries])))


def _install(w: _World, **kw: Any) -> SimpleNamespace:
    c = _cfg(**kw)
    for step in (_install_predecessors, _install_target, _install_events, _install_log):
        step(w, c)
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


def _run(w: _World, ctx: m.RollbackCheckContext | None = None, *, auth: ArtifactLocator = AUTH,
         **target_kw: Any) -> tuple[Any, ...]:
    ctx = ctx or _ctx()
    target = m.verify_rollback_target_bindings(ctx, w.subject, **target_kw)
    chain = m.verify_rollback_event_chain(
        ctx, target, toggle_event_locator=w.locs["toggle"], feature_flag_ack_locator=w.locs["ack"],
        rollback_drain_locator=w.locs["drain"], feature_flag_readback_locator=w.locs["readback_event"],
        authorization_locator=auth,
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
    _expect(type(target.shadow_acceptance) is ShadowAcceptanceRecord and type(target.activation) is ShadowModeActivationResult)
    _expect((chain.toggle_ms, chain.drain_ms, chain.transition_duration_ms) == (T0, T0 + 200, 200))
    _expect((stats.margin_toggle_ms, stats.margin_drain_ms) == (20, 20))
    _expect((stats.gateway_success_count, stats.legacy_success_count, stats.transition_probe_count) == (200, 400, 2))
    _expect(stats.gateway_id_set_digest == jcs_id_set_digest(GW) and stats.legacy_id_set_digest == jcs_id_set_digest(LG))
    _expect(stats.transition_probe_id_set_digest == jcs_id_set_digest(BP))
    _expect(stats.injected_id_set_digest == stats.completed_id_set_digest == jcs_id_set_digest(PRECOMMITTED))
    _expect((stats.active_dispatch_duration_ms, stats.pre_start_ms, stats.post_start_ms) == (60_000, T0 - 30_000, T0 + 1_000))
    _expect(stats.dispatch_rate_per_second == 10 and m.US_PER_MS == 1_000)
    _expect((stats.missing_count, stats.duplicate_count, stats.disallowed_route_count, stats.error_count) == (0, 0, 0, 0))


def test_public_helpers_context_and_slot_map() -> None:
    m.require_equal(1, 1, field_name="x")
    _raises("x: expected 1, got True", lambda: m.require_equal(True, 1, field_name="x"))
    m.same_locator(AUTH, _loc(AuthorizationReceipt.SCHEMA, "auth"), field_name="y")
    _raises("y: does not match the verified chain", lambda: m.same_locator(AUTH, REG, field_name="y"))
    mapped = m.effect_key_map_from_roles(m.check_role_key_ids(ROLES, require_signed=True, allow_unpinned=False))
    _expect(dict(mapped or {}) == {"authorization": ROLES["authorizer"], "reservation": ROLES["reservation_service"],
                                   "execution": ROLES["toggle_executor"], "consumption": ROLES["consumption_ledger"],
                                   "effect_proof": ROLES["readiness_builder"]} and m.effect_key_map_from_roles(None) is None)
    store, verifier = InMemoryCellObjectStore(), _NoopVerifier()
    _raises("expected_role_key_ids: required",
            lambda: m.make_rollback_check_context(store=store, signature_verifier=verifier, require_signed=True))
    ctx = m.make_rollback_check_context(store=store, signature_verifier=verifier, require_signed=True, allow_unpinned=True)
    _expect(ctx.role_key_ids is None and ctx.require_signed is True)
    _raises("expected_clock_key_id", lambda: _ctx(expected_clock_key_id="key:ed25519:XYZ"))


@pytest.mark.parametrize(("value", "signed", "unpinned", "fragment"), [
    (None, True, False, "required when require_signed=True"),
    ({**ROLES, "authorizer": "key:rsa:1"}, False, False, "['authorizer']"),
    ({k: v for k, v in ROLES.items() if k != "policy_owner"}, False, True, "must pin exactly the 10 roles"),
    ({**ROLES, "extra": ROLES["authorizer"]}, False, False, "must pin exactly the 10 roles"),
    ({**ROLES, "rollback_verifier": ROLES["hermes_runtime"]}, True, False, "pairwise distinct"),
    ([("authorizer", ROLES["authorizer"])], False, False, "expected mapping"), (None, False, 1, "allow_unpinned: expected bool"),
])
def test_role_key_ids_exact_ten_distinct_roles(value: Any, signed: bool, unpinned: Any, fragment: str) -> None:
    _expect(m.ROLLBACK_ROLE_KEYS == ("authorizer", "reservation_service", "toggle_executor", "consumption_ledger",
                                     "readiness_builder", "consumer_routing_verifier", "policy_owner", "hermes_runtime",
                                     "routing_runtime", "rollback_verifier"))
    check = m.check_role_key_ids
    _expect(dict(check(ROLES, require_signed=True, allow_unpinned=False) or {}) == ROLES)
    _expect(check(None, require_signed=True, allow_unpinned=True) is None)
    _expect(check(None, require_signed=False, allow_unpinned=False) is None)
    _raises(fragment, lambda: check(value, require_signed=signed, allow_unpinned=unpinned))


def test_signer_role_pins(world: _World) -> None:
    _install(world, sign=True)
    _run(world, _ctx(ROLES))
    other = {**ROLES, "policy_owner": "key:ed25519:" + "e" * 64}
    _raises("rollback_test_protocol.integrity.key_id", lambda: _run(world, _ctx(other)))
    wrong = P1Integrity(key_id=ROLES["hermes_runtime"], key_registry_snapshot_locator=REG)
    _install(world, sign=True, over={"drain": {"integrity": wrong}})
    _raises("rollback_drain.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _install(world, sign=True, over={"log": {"integrity": None}})
    _raises("rollback_query_log.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _install(world)
    _raises("rollback_test_protocol.integrity.key_id", lambda: _run(world, _ctx(ROLES)))
    _raises("does not match expected_clock_key_id",
            lambda: _run(world, _ctx(expected_clock_key_id=ROLES["rollback_verifier"])))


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
    world.put(_loc(CLOCK_SCHEMA, "ack"), world.registry[_key(world.locs["readback"])])
    _raises("expected ClockAttestation", lambda: _run(world))


_TOG, _DRN = "smart_ads/rollback_toggle_event/v1", "smart_ads/rollback_drain_record/v1"
_PRE, _DG = "smart_ads/rollback_prestate_record/v1", "smart_ads/ibvi_ads_delegation_contract/v1"
_WIDE = {"drn": T0 + 400, "rbk": T0 + 450}


def _dup(raw: list[dict[str, Any]]) -> None:
    raw.append(_e("l-399", TIMES["post_start"] + 40_000, TIMES["post_start"] + 40_020, "legacy", False))


def _o(name: str, **fields: Any) -> dict[str, Any]:
    return {"over": {name: fields}}


REJECTIONS: list[tuple[dict[str, Any], str]] = [
    # B1 bindings over real PR5/S13 predecessor contracts, prestate/protocol and shadow-acceptance causality
    (_o("readback", live_flag_key="ibvi_ads.other_flag_v1"), "rollback_target.flag_key"),
    (_o("flag", flag_key="ibvi_ads.other_flag_v1"), "rollback_target.flag_key"),
    (_o("delegation", consumer_commit_sha="e" * 40), "rollback_target.consumer_commit_sha"),
    (_o("flag", ibvi_ads_delegation_contract_locator=_loc(_DG, "x")), "ibvi_ads_delegation_contract_locator: flag_contract"),
    (_o("readback", migration_run_context_locator=_loc(RUN_CONTEXT_SCHEMA, "x")), "migration_run_context_locator: readback"),
    (_o("acceptance", migration_run_context_locator=_loc(RUN_CONTEXT_SCHEMA, "x")), "shadow_acceptance does not match"),
    (_o("dctx", front_ref="front:other"), "ibvi_ads_delegation_context.front_ref"),
    (_o("dctx", host_conductor_ref="conductor:other"), "ibvi_ads_delegation_context.host_conductor_ref"),
    (_o("prestate", consumer_deployment_readback_digest="sha256:" + "9" * 64), "consumer_deployment_readback_digest"),
    (_o("protocol", flag_key="other_flag"), "rollback_target.flag_key: protocol does not match"),
    (_o("protocol", prestate_record_locator=_loc(_PRE, "x")), "rollback_target.rollback_prestate_locator"),
    (_o("prestate", rollback_mode="incident_rollback"), "rollback_prestate.rollback_mode"),
    ({"t": {"acc": TIMES["pre"] + 1}}, "shadow_acceptance.accepted_at_utc: must not be after rollback_prestate.recorded_at_utc"),
    ({"t": {"acc": TIMES["pre"]}}, "chronology violated (shadow_acceptance.accepted_at_utc > authorization.issued_at_utc)"),
    # B4/M3 event chain links, modes, chronology and worst-case transition
    (_o("ack", rollback_mode="incident_rollback"), "feature_flag_ack.rollback_mode"),
    (_o("readback_event", rollback_mode="incident_rollback"), "feature_flag_readback.rollback_mode"),
    (_o("ack", toggle_event_locator=_loc(_TOG, "x")), "feature_flag_ack.toggle_event_locator"),
    (_o("drain", toggle_event_locator=_loc(_TOG, "x")), "rollback_drain.toggle_event_locator"),
    (_o("readback_event", drain_record_locator=_loc(_DRN, "x")), "feature_flag_readback.drain_record_locator"),
    (_o("toggle", boundary_query_ids=("b-000",)), "boundary_query_ids: toggle_event.boundary_query_ids"),
    (_o("ack", observed_boundary_query_ids=("b-001",)), "observed_boundary_query_ids does not match"),
    (_o("readback_event", flag_key="other_flag"), "rollback_event_chain.flag_key"),
    (_o("ack", migration_run_context_locator=_loc(RUN_CONTEXT_SCHEMA, "x")), "feature_flag_ack.migration_run_context_locator"),
    (_o("log", toggle_event_locator=_loc(_TOG, "x")), "rollback_query_log.toggle_event_locator"),
    (_o("log", rollback_mode="incident_rollback"), "rollback_query_log.rollback_mode"),
    ({"t": {"ack": T0 - 1}}, "toggle_epoch_ms > ack_epoch_ms"), ({"t": {"drn": T0 + 50}}, "ack_epoch_ms > drain_epoch_ms"),
    ({"t": {"rbk": T0 + 150}}, "drain_epoch_ms > readback_epoch_ms"),
    ({"t": {"pre": T0 + 1, "probe": T0}}, "prestate.recorded_at_utc > toggle_epoch_ms"),
    ({"t": {"until": T0 + 250}}, "readback_epoch_ms > protocol.valid_until_utc"),
    ({"t": {"proto": T0 - 49_000}}, "protocol.issued_at_utc > authorization.issued_at_utc"),
    ({"t": {"pre": T0 - 46_000, "probe": T0 - 47_000}}, "reservation.reserved_at_utc > prestate.recorded_at_utc"),
    ({"t": _WIDE, "unc": {"drain": 60}}, "worst-case transition duration 520 ms"),
    ({"t": _WIDE, "unc": {"ack": 51}}, "worst-case transition duration 502 ms"),
    ({"t": {"drn": T0 + 501, "rbk": T0 + 550}}, "worst-case transition duration"),
    # B5/M2 guard bands, transition probes, cadence and phase anchors
    ({"entries": _move("l-000", T0 - 15)}, "guard band"), ({"entries": _move("l-000", T0 - 20)}, "guard band"),
    ({"entries": _move("l-000", T0 - 100)}, "pre_toggle: dispatched query ids differ"),
    ({"entries": _move("l-000", T0 - 100), "unc": {"log": 200}}, "guard band"),
    ({"entries": _move("b-000", T0 + 215)}, "guard band"), ({"entries": _move("l-000", T0 + 220)}, "guard band"),
    ({"entries": _move("l-000", T0 + 300), "unc": {"log": 200}}, "guard band"),
    ({"entries": _move("l-000", T0 + 300)}, "inter-dispatch gap 800"),
    ({"entries": _move("l-000", T0 + 50)}, "transition_probe: dispatched query ids differ"),
    ({"entries": _move("b-001", T0 + 2_000)}, "transition_probe: dispatched query ids differ"),
    ({"entries": _patch("b-000", observed_flag_enabled=True)}, "transition_probe['b-000']: contradictory route/observed_flag"),
    ({"entries": _patch("b-001", route="gateway")}, "transition_probe['b-001']: contradictory route/observed_flag_enabled"),
    ({"entries": _dup}, "1 duplicate query_id"),
    ({"entries": _move("g-001", T0 - 30_000 + 40)}, "inter-dispatch gap 40"),
    ({"entries": _move("g-001", T0 - 30_000 + 160)}, "inter-dispatch gap 160"),
    ({"entries": _move("l-000", T0 + 1_000 - 200)}, "inter-dispatch gap 300"),
    ({"entries": _move("l-001", T0 + 1_000 + 49)}, "inter-dispatch gap 49"),
    ({"entries": _move("l-399", T0 + 1_000 + 39_940)}, "last dispatch must equal first dispatch + 39900"),
    ({"entries": _move("g-199", T0 - 30_000 + 19_850)}, "last dispatch must equal first dispatch + 19900"),
    ({"t": {"pre": T0 - 25_000}}, "prestate.recorded_at_utc must not be after pre_start_ms"),
    ({"t": {"rbk": T0 + 1_500}}, "post_start_ms must be >= max(readback_ms"),
    ({"t": {"pre_start": T0 - 20_010}}, "active window must end by toggle_ms - M_tog"),
    ({"t": {"capture": T0 + 40_000}}, "log_captured_at_utc: precedes the last post-drain dispatch"),
    ({"t": {"capture": T0 + 700_000}}, "log_captured_at_utc: after protocol.valid_until_utc"),
    # M3/M4 exact drain set and the ambiguous [toggle_ms - M_tog, toggle_ms) completion band (M_tog = 20 ms)
    ({"drained": BP}, "drained_query_ids differ"),
    ({"drained": ("b-000", "b-001", "g-198", "g-199")}, "drained_query_ids differ"),
    ({"entries": _patch("b-001", completion_epoch_ms=T0 + 250)}, "['b-001']: completion_epoch_ms after drain_epoch_ms"),
    ({"entries": _patch("g-199", completion_epoch_ms=T0 + 260)}, "['g-199']: completion_epoch_ms after drain_epoch_ms"),
    ({"entries": _patch("g-198", completion_epoch_ms=T0 - 20)}, "drain['g-198']: completion_epoch_ms inside the ambiguous"),
    ({"entries": _patch("g-198", completion_epoch_ms=T0 - 1)}, "drain['g-198']: completion_epoch_ms inside the ambiguous"),
    # per-entry route / flag / status / boundary membership
    ({"entries": _patch("g-005", route="legacy")}, "pre_toggle['g-005'].route"),
    ({"entries": _patch("g-005", observed_flag_enabled=False)}, "pre_toggle['g-005'].observed_flag_enabled"),
    ({"entries": _patch("l-005", status="error")}, "post_drain['l-005'].status"),
    ({"entries": _patch("l-005", observed_flag_enabled=True)}, "post_drain['l-005'].observed_flag_enabled"),
    ({"entries": _patch("l-006", route="gateway")}, "post_drain['l-006'].route"),
    ({"entries": _patch("b-000", status="timeout")}, "transition_probe['b-000'].status"),
    ({"entries": _patch("b-000", boundary_member=False)}, "['b-000'].boundary_member"),
    ({"entries": _patch("g-010", boundary_member=True)}, "['g-010'].boundary_member"),
]


@pytest.mark.parametrize(("install", "fragment"), REJECTIONS)
def test_mutated_drill_rejected(world: _World, install: dict[str, Any], fragment: str) -> None:
    _install(world, **install)
    _raises(fragment, lambda: _run(world))


@pytest.mark.parametrize("install", [
    {"t": {"acc": TIMES["auth"]}}, {"t": _WIDE}, {"entries": _patch("b-000", route="gateway", observed_flag_enabled=True)},
    {"entries": _patch("g-198", completion_epoch_ms=T0 - 21)},
])
def test_boundary_values_accepted(world: _World, install: dict[str, Any]) -> None:
    _install(world, **install)
    _expect(_run(world)[2].dispatch_rate_per_second == 10)


def test_activation_identity_and_subject_shape(world: _World) -> None:
    stale = _loc(ShadowModeActivationResult.SCHEMA, "stale")
    _install(world, over={"acceptance": {"shadow_mode_activation_result_locator": stale}})
    world.put(stale, world.registry[_key(world.locs["activation"])])
    _raises("shadow_acceptance.shadow_mode_activation_result_locator: does not match", lambda: _run(world))
    _install(world)
    _expect(_run(world, toggle_result=None)[1].transition_duration_ms == 200)
    _raises("subject_kind", lambda: m.verify_rollback_target_bindings(_ctx(), {**world.subject, "subject_kind": "x"}))
    _raises("rollback_target_subject", lambda: m.verify_rollback_target_bindings(_ctx(), {**world.subject, "extra": 1}))


def _toggle_result(w: _World, **over: Any) -> RollbackToggleResult:
    lc = w.locs
    fields = dict(
        migration_run_context_locator=RUN, rollback_protocol_locator=PROTO_LOC, toggle_event_locator=lc["toggle"],
        feature_flag_ack_locator=lc["ack"], rollback_drain_locator=lc["drain"],
        feature_flag_readback_locator=lc["readback_event"], consumer_repository=CONSUMER_REPOSITORY,
        consumer_commit_sha=SHA40, consumer_deployment_readback_locator=lc["readback"],
        consumer_feature_flag_contract_locator=lc["flag"], ibvi_ads_delegation_contract_locator=lc["delegation"], flag_key=FLAG,
        routing_target=ROUTE, final_flag_enabled=False, completed_at_utc=_iso(T0 + 500),
        clock_attestation_locator=_loc(CLOCK_SCHEMA, "result"))
    return RollbackToggleResult(**{**fields, **over})


def test_b1_optional_toggle_result_bindings(world: _World) -> None:
    _install(world)
    _run(world, toggle_result=_toggle_result(world))
    _raises("flag_key: toggle_result does not match",
            lambda: _run(world, toggle_result=_toggle_result(world, flag_key="other_flag")))
    other = _loc("smart_ads/rollback_test_protocol/v1", "x")
    _raises("rollback_test_protocol_locator: toggle_result",
            lambda: _run(world, toggle_result=_toggle_result(world, rollback_protocol_locator=other)))
    _raises("expected RollbackToggleResult", lambda: _run(world, toggle_result=object()))
    _raises("expected RollbackTestReceipt", lambda: _run(world, receipt=_toggle_result(world)))
    _install(world, sign=True)
    _raises("rollback_toggle_result.integrity.key_id", lambda: _run(world, _ctx(ROLES), toggle_result=_toggle_result(world)))


def test_wrong_argument_types_rejected(world: _World) -> None:
    _install(world)
    target, chain, _ = _run(world)
    ctx, lc = _ctx(), world.locs
    _raises("toggle_event.authorization_locator", lambda: _run(world, auth=_loc(AuthorizationReceipt.SCHEMA, "other")))
    _raises("expected VerifiedRollbackTarget", lambda: m.verify_rollback_event_chain(
        ctx, object(), toggle_event_locator=lc["toggle"], feature_flag_ack_locator=lc["ack"],  # type: ignore[arg-type]
        rollback_drain_locator=lc["drain"], feature_flag_readback_locator=lc["readback_event"],
        authorization_locator=AUTH, authorization_issued_at_utc=_iso(TIMES["auth"]),
        reservation_reserved_at_utc=_iso(TIMES["res"])))
    semantics = m.verify_rollback_query_log_semantics
    _raises("expected VerifiedRollbackTarget and VerifiedEventChain",
            lambda: semantics(ctx, target, object(), query_log_locator=lc["log"]))  # type: ignore[arg-type]
    _raises("rollback_query_log", lambda: semantics(ctx, target, chain, query_log_locator=lc["toggle"]))


def test_module_structural_budgets_and_pure_layer() -> None:
    for path in (_MODULE_PATH, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1  # type: ignore[operator]
                _expect(span <= 49, f"{path.name}:{node.name} spans {span} lines")
            _expect(not isinstance(node, ast.Assert), f"{path.name}: plain assert")
    module_source = _MODULE_PATH.read_text(encoding="utf-8")
    _expect(all(len(line) <= 130 for line in module_source.splitlines()), "module line exceeds 130 chars")
    _expect(scan_pure_layer_ast_violations(module_source, filename=str(_MODULE_PATH)) == [], "pure-layer violations")
    _expect({"ROLLBACK_ROLE_KEYS", "US_PER_MS", "check_role_key_ids", "effect_key_map_from_roles", "authenticate_bound_clock",
             "require_equal", "same_locator", "VerifiedRollbackTarget", "verify_rollback_target_bindings", "VerifiedEventChain",
             "verify_rollback_event_chain", "DerivedQueryLogStats", "verify_rollback_query_log_semantics"} <= set(m.__all__))
