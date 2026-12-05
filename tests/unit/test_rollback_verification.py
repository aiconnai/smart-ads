"""Rollback drill verifier tests over a real Ed25519-signed in-memory cell store (no mocked loaders)."""
from __future__ import annotations

import ast
import base64
from collections.abc import Callable, Mapping
import copy
from dataclasses import dataclass, field, replace
import datetime
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app_pkg
from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import rollback_verification as rv
from smart_ads.application.predecessor_validators import _domain_for_schema
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.effects import EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord
from smart_ads.contracts.rollback_events import RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog, RollbackTestReceipt, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import PrestateFlagProbe, PrestateHealthProbe, RollbackPrestateRecord
from smart_ads.contracts.rollback_protocol import RollbackTestProtocol, jcs_id_set_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA as CERT_SCHEMA
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.governance import _s13_cli_fixtures as s13
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5
from tools.governance import p1 as gov_p1

_MODULE_PATH = Path(rv.__file__).resolve()
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T0 = int((datetime.datetime(2026, 12, 1, 12, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds()) * 1000
TIMES = {"proto": T0 - 60_000, "auth": T0 - 50_000, "res": T0 - 45_000, "probe": T0 - 41_000, "pre": T0 - 40_000,
         "pre_start": T0 - 30_000, "tog": T0, "ack": T0 + 100, "drn": T0 + 200, "exec": T0 + 250, "rbk": T0 + 300,
         "cons": T0 + 400, "done": T0 + 500, "verified": T0 + 600, "post_start": T0 + 1_000, "capture": T0 + 60_000,
         "receipt": T0 + 61_000, "until": T0 + 600_000, "auth_until": T0 + 600_000}
RUN, MODE, ROUTE, FLAG = pr5._RUN_LOC, "rollback_test", "/ibvi-ads", "ibvi_ads.smart_ads_read_v1"
SHA40, SHA = "3" * 40, "sha256:" + "a" * 64
GW, BP, LG = tuple(f"g-{i:03d}" for i in range(200)), ("b-000", "b-001"), tuple(f"l-{i:03d}" for i in range(400))
PRECOMMITTED = tuple(sorted(GW + BP + LG))
REG_SCHEMA, NONCE = "smart_ads/key_authorization_registry/v1", "nonce-rollback-0001"
SIGNERS = (*ROLLBACK_ROLE_KEYS, "clock")


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info:
        fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")


def _iso(ms: int) -> str:
    return (_EPOCH + datetime.timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _dummy(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


@dataclass(frozen=True)
class _Key:
    pem: Path
    raw32: bytes
    key_id: str


class _Ed25519Verifier:
    """Real Ed25519 P1 verifier: registry-snapshot membership + openssl-backed domain-separated verification."""

    def __init__(self, keys: Mapping[str, _Key]) -> None:
        self._raw = {k.key_id: k.raw32 for k in keys.values()}
        self.verified: list[str] = []

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None:
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.key_id not in store.get_json_artifact(integ.key_registry_snapshot_locator).get("keys", ()):
            raise ClosedValidationError("verifier: key not in registry snapshot")
        try:
            gov_p1.verify_envelope(copy.deepcopy(dict(envelope)), domain_prefix, self._raw[integ.key_id])
        except (KeyError, ValueError) as exc:
            raise ClosedValidationError(f"verifier: {exc!r}") from None
        self.verified.append(str(envelope["$schema"]))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, _Key]:
    directory, out = tmp_path_factory.mktemp("rollback_keys"), {}
    for name in SIGNERS:
        pem = directory / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
        raw32 = gov_p1.raw_public_key_from_pem(pem)
        out[name] = _Key(pem, raw32, gov_p1.key_id_for(raw32))
    return out


@dataclass
class _World:
    store: InMemoryCellObjectStore
    keys: dict[str, _Key]
    c: SimpleNamespace
    reg: ArtifactLocator | None = None
    locs: dict[str, ArtifactLocator] = field(default_factory=dict)
    clock: Any = None
    prev: Any = None

    @property
    def roles(self) -> dict[str, str]:
        return {role: self.keys[role].key_id for role in ROLLBACK_ROLE_KEYS}


def _put(w: _World, doc: Mapping[str, Any], name: str, role: str) -> ArtifactLocator:
    """Apply per-record JSON overrides, sign with the role key (or override signer) and store."""
    schema = str(doc["$schema"])
    body = {k: v for k, v in {**doc, **w.c.over.get(name, {})}.items() if k != "integrity"}
    key = w.keys[w.c.signer.get(name, role)]
    integrity = P1Integrity(key.key_id, w.reg).to_dict()
    signed = gov_p1.sign_envelope({**body, "integrity": integrity}, _domain_for_schema(schema), key.pem)
    if w.c.badsig == name:
        signed["integrity"]["signature_base64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
    w.locs[name] = w.store.put_json_artifact(schema, signed)
    return w.locs[name]


def _clk(w: _World, tag: str, ms: int, unc: int | None = None) -> ArtifactLocator:
    at, fmt = _EPOCH + datetime.timedelta(milliseconds=ms), "%Y-%m-%dT%H:%M:%SZ"
    issued, until = (at - datetime.timedelta(seconds=60)).strftime(fmt), (at + datetime.timedelta(seconds=120)).strftime(fmt)
    clock = ClockAttestation(f"clock:{tag}", _iso(ms), w.c.unc.get(tag, 10) if unc is None else unc, issued, until, 600)
    return _put(w, clock.to_dict(), f"clock:{tag}", "clock")


def _outer(w: _World, ms: int, unc: int, tag: str) -> ClockAttestation:
    loc = _clk(w, tag, ms, unc)
    return ClockAttestation.from_dict(w.store.get_json_artifact(loc), require_signed=True)


def _seed_consumer(w: _World) -> None:
    dctx, dg, ff, rb = pr5._build_consumer_stack()
    ctx_loc = _put(w, dctx.to_dict(), "dctx", "clock")
    dg_loc = _put(w, dg.to_dict(), "delegation", "clock")
    ff_loc = _put(w, replace(ff, ibvi_ads_delegation_contract_locator=dg_loc).to_dict(), "flag", "clock")
    rb_loc = _put(w, replace(
        rb, capture_replay_digest="", captured_at_utc="2026-11-02T08:00:00.123456Z", feature_flag_contract_locator=ff_loc,
        feature_flag_contract_digest=ff_loc.content_digest, ibvi_ads_delegation_contract_locator=dg_loc,
        ibvi_ads_delegation_contract_digest=dg_loc.content_digest).to_dict(), "readback", "clock")
    locs = {"readback": rb_loc, "flag": ff_loc, "ctx": ctx_loc, "release": _dummy(LegacySeamRelease.SCHEMA, "rel"),
            "parity": _dummy(SeamParityRecord.SCHEMA, "par")}
    head = _dummy(LIVE_CERTIFICATION_HEAD_SCHEMA, "head")
    prereqs = SimpleNamespace(live_certification_certificate_locator=_dummy(CERT_SCHEMA, "cert"),
                              live_certification_head_locator=head)
    act_loc = _put(w, s13._activation(locs, prereqs).to_dict(), "activation", "clock")
    daily = sort_artifact_locators([_dummy(DailyAcceptanceToken.SCHEMA, f"d{i}") for i in range(5)], field_name="daily")
    weekly = sort_artifact_locators([_dummy(WeeklyAcceptanceToken.SCHEMA, f"w{i}") for i in range(4)], field_name="weekly")
    record = ShadowAcceptanceRecord(
        "acceptance-s14", RUN, _dummy(AcceptanceProfile.SCHEMA, "profile"), _dummy(BusinessCalendar.SCHEMA, "cal"),
        _dummy(EffectProof.SCHEMA, "shadow-proof"), act_loc, head, 1, SHA, daily, weekly,
        _dummy(OperationalReadProofSet.SCHEMA, "ps"), SHA, SHA, "2026-11-30T00:00:00.000000Z", pr5._UNSIGNED)
    _put(w, record.to_dict(), "acceptance", "clock")


def _seed_target(w: _World) -> None:
    t, rb, ff, dg = w.c.t, w.locs["readback"], w.locs["flag"], w.locs["delegation"]
    flag_probe = PrestateFlagProbe(FLAG, True, ROUTE, _iso(t["probe"]), _clk(w, "flagprobe", t["probe"]))
    health_probe = PrestateHealthProbe("legacy_fallback", True, 200, 5, _iso(t["probe"]), _clk(w, "healthprobe", t["probe"]))
    _put(w, RollbackPrestateRecord(
        migration_run_context_locator=RUN, rollback_mode=MODE, consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40,
        consumer_deployment_readback_locator=rb, consumer_deployment_readback_digest=rb.content_digest,
        consumer_feature_flag_contract_locator=ff, ibvi_ads_delegation_contract_locator=dg, routing_target=ROUTE,
        flag_readback_probe=flag_probe, fallback_health_probe=health_probe, recorded_at_utc=_iso(t["pre"]),
        clock_attestation_locator=_clk(w, "prestate", t["pre"])).to_dict(), "prestate", "rollback_verifier")
    _put(w, RollbackTestProtocol(
        migration_run_context_locator=RUN, protocol_id=w.c.tag, prestate_record_locator=w.locs["prestate"], flag_key=FLAG,
        routing_target=ROUTE, gateway_query_count=200, legacy_query_count=400, expected_active_dispatch_ms=60_000,
        expected_rate_per_second=10, max_transition_duration_ms=500, gateway_query_ids=GW, boundary_probe_ids=BP,
        legacy_query_ids=LG, precommitted_query_ids=PRECOMMITTED, issued_at_utc=_iso(t["proto"]),
        valid_until_utc=_iso(t["until"])).to_dict(), "protocol", "policy_owner")


def _subject(w: _World) -> dict[str, Any]:
    rb = w.locs["readback"]
    lc = {k: w.locs[k].to_dict() for k in ("acceptance", "protocol", "prestate", "flag")}
    return {"subject_kind": "rollback_target", "migration_run_context_locator": RUN.to_dict(),
            "shadow_acceptance_locator": lc["acceptance"], "rollback_test_protocol_locator": lc["protocol"],
            "rollback_prestate_locator": lc["prestate"], "consumer_deployment_readback_locator": rb.to_dict(),
            "consumer_deployment_readback_digest": rb.content_digest, "consumer_feature_flag_contract_locator": lc["flag"],
            "ibvi_ads_delegation_contract_locator": w.locs["delegation"].to_dict(), "consumer_repository": CONSUMER_REPOSITORY,
            "consumer_commit_sha": SHA40, "routing_target": ROUTE}


def _effect_doc(schema: str, **fields: Any) -> dict[str, Any]:
    return {"$schema": schema, "migration_run_context_locator": RUN.to_dict(), "action": "rollback_toggle",
            "dag_slot": "rollback_test_effect_proof", **fields}


def _seed_auth(w: _World) -> None:
    t, tag = w.c.t, w.c.tag
    preds = sort_artifact_locators([w.locs[n] for n in ("acceptance", "protocol", "prestate")], field_name="preds")
    auth = _put(w, _effect_doc(
        AuthorizationReceipt.SCHEMA, authorization_id=f"auth:{tag}", subject=_subject(w), parameters_digest=SHA,
        predecessor_locators=[loc.to_dict() for loc in preds], approving_principal_ref="principal:ops-01",
        issued_at_utc=_iso(t["auth"]), valid_until_utc=_iso(t["auth_until"]), single_use_nonce=NONCE), "auth", "authorizer")
    _put(w, _effect_doc(
        AuthorizationReservationRecord.SCHEMA, reservation_id=f"rv:{tag}", authorization_locator=auth.to_dict(),
        authorization_receipt_digest=auth.content_digest, single_use_nonce=NONCE, subject=_subject(w),
        reservation_status="consumed", in_doubt_reason=None, reserved_at_utc=_iso(t["res"])),
        "reservation", "reservation_service")


def _seed_events(w: _World) -> None:
    t, common = w.c.t, {"migration_run_context_locator": RUN, "rollback_mode": MODE}
    tog = _put(w, RollbackToggleEvent(
        **common, authorization_locator=w.locs["auth"], flag_key=FLAG, target_flag_enabled=False, routing_target=ROUTE,
        boundary_query_ids=BP, toggled_at_utc=_iso(t["tog"]), toggle_epoch_ms=t["tog"],
        clock_attestation_locator=_clk(w, "toggle", t["tog"])).to_dict(), "toggle", "toggle_executor")
    _put(w, FeatureFlagAckRecord(
        **common, toggle_event_locator=tog, flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE,
        observed_boundary_query_ids=BP, acked_at_utc=_iso(t["ack"]), ack_epoch_ms=t["ack"],
        clock_attestation_locator=_clk(w, "ack", t["ack"])).to_dict(), "ack", "hermes_runtime")
    drn = _put(w, RollbackDrainRecord(
        **common, toggle_event_locator=tog, drained_query_ids=("b-000", "b-001", "g-199"), all_inflight_drained=True,
        drained_at_utc=_iso(t["drn"]), drain_epoch_ms=t["drn"], clock_attestation_locator=_clk(w, "drain", t["drn"])).to_dict(),
        "drain", "routing_runtime")
    _put(w, FeatureFlagReadbackRecord(
        **common, drain_record_locator=drn, flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE,
        post_drain_confirmed=True, readback_at_utc=_iso(t["rbk"]), readback_epoch_ms=t["rbk"],
        clock_attestation_locator=_clk(w, "readback", t["rbk"])).to_dict(), "readback_event", "hermes_runtime")


def _seed_result(w: _World) -> None:
    t, tag, lc = w.c.t, w.c.tag, w.locs
    res = _put(w, RollbackToggleResult(
        migration_run_context_locator=RUN, rollback_protocol_locator=lc["protocol"], toggle_event_locator=lc["toggle"],
        feature_flag_ack_locator=lc["ack"], rollback_drain_locator=lc["drain"],
        feature_flag_readback_locator=lc["readback_event"], consumer_repository=CONSUMER_REPOSITORY,
        consumer_commit_sha=SHA40, consumer_deployment_readback_locator=lc["readback"],
        consumer_feature_flag_contract_locator=lc["flag"], ibvi_ads_delegation_contract_locator=lc["delegation"], flag_key=FLAG,
        routing_target=ROUTE, final_flag_enabled=False, completed_at_utc=_iso(t["done"]),
        clock_attestation_locator=_clk(w, "result", t["done"])).to_dict(), "result", "consumer_routing_verifier")
    link = {"authorization_locator": lc["auth"].to_dict(), "single_use_nonce": NONCE,
            "reservation_locator": lc["reservation"].to_dict()}
    ex = _put(w, _effect_doc(
        ExecutionReceipt.SCHEMA, execution_id=f"ex:{tag}", **link, subject=_subject(w), execution_status="succeeded",
        action_result_locator=res.to_dict(), executed_at_utc=_iso(t["exec"])), "execution", "toggle_executor")
    cn = _put(w, _effect_doc(
        AuthorizationConsumptionRecord.SCHEMA, consumption_id=f"cn:{tag}", **link,
        authorization_receipt_digest=lc["auth"].content_digest, execution_locator=ex.to_dict(), consumption_status="consumed",
        consumed_at_utc=_iso(t["cons"])), "consumption", "consumption_ledger")
    _put(w, _effect_doc(
        EffectProof.SCHEMA, effect_proof_id=f"pf:{tag}", authorization_locator=lc["auth"].to_dict(),
        reservation_locator=lc["reservation"].to_dict(), execution_locator=ex.to_dict(), consumption_locator=cn.to_dict(),
        action_result_locator=res.to_dict(), verified_at_utc=_iso(t["verified"])), "proof", "readiness_builder")


def _e(qid: str, dispatch: int, done: int, route: str, flag: bool) -> dict[str, Any]:
    return {"query_id": qid, "dispatch_epoch_ms": dispatch, "completion_epoch_ms": done, "route": route,
            "latency_ms": done - dispatch, "status": "ok", "observed_flag_enabled": flag, "boundary_member": qid in BP}


def _seed_log(w: _World) -> None:
    t = w.c.t
    raw = [_e(q, t["pre_start"] + 100 * i, t["tog"] + 50 if i == 199 else t["pre_start"] + 100 * i + 20, "gateway", True)
           for i, q in enumerate(GW)]
    raw += [_e(q, t["tog"] + 10 + 10 * j, t["tog"] + 150, "legacy", False) for j, q in enumerate(BP)]
    raw += [_e(q, t["post_start"] + 100 * i, t["post_start"] + 100 * i + 20, "legacy", False) for i, q in enumerate(LG)]
    for mutate in w.c.entries:
        mutate(raw)
    entries = tuple(sorted((RollbackQueryEntry(**d) for d in raw), key=lambda e: (e.query_id.encode(), e.dispatch_epoch_ms)))
    _put(w, RollbackQueryLog(
        migration_run_context_locator=RUN, rollback_mode=MODE, toggle_event_locator=w.locs["toggle"], entries=entries,
        log_captured_at_utc=_iso(t["capture"]), clock_attestation_locator=_clk(w, "log", t["capture"]),
        log_entries_digest=jcs_sha256([e.to_dict() for e in entries])).to_dict(), "log", "rollback_verifier")


def _seed_receipt(w: _World) -> None:
    t, lc = w.c.t, w.locs
    _put(w, RollbackTestReceipt(
        migration_run_context_locator=RUN, shadow_acceptance_locator=lc["acceptance"],
        rollback_test_protocol_locator=lc["protocol"], rollback_prestate_locator=lc["prestate"],
        rollback_toggle_event_locator=lc["toggle"], feature_flag_ack_locator=lc["ack"], rollback_drain_locator=lc["drain"],
        feature_flag_readback_locator=lc["readback_event"], rollback_query_log_locator=lc["log"],
        rollback_toggle_result_locator=lc["result"], rollback_test_effect_proof_locator=lc["proof"],
        gateway_id_set_digest=jcs_id_set_digest(GW), transition_probe_id_set_digest=jcs_id_set_digest(BP),
        legacy_id_set_digest=jcs_id_set_digest(LG), injected_id_set_digest=jcs_id_set_digest(PRECOMMITTED),
        completed_id_set_digest=jcs_id_set_digest(PRECOMMITTED), gateway_success_count=200, legacy_success_count=400,
        transition_probe_count=2, active_dispatch_duration_ms=60_000, transition_duration_ms=200, final_flag_enabled=False,
        missing_count=0, duplicate_count=0, disallowed_route_count=0, error_count=0, completed_at_utc=_iso(t["receipt"]),
        clock_attestation_locator=_clk(w, "receipt", t["receipt"])).to_dict(), "receipt", "rollback_verifier")


def _build(keys: dict[str, _Key], store: InMemoryCellObjectStore | None = None, **kw: Any) -> _World:
    c = SimpleNamespace(t={**TIMES, **kw.pop("t", {})}, unc=kw.pop("unc", {}), over=kw.pop("over", {}),
                        signer=kw.pop("signer", {}), entries=kw.pop("entries", ()), badsig=kw.pop("badsig", None),
                        tag=kw.pop("tag", "proto-1"))
    w = _World(store or InMemoryCellObjectStore(), keys, c)
    w.reg = w.store.put_json_artifact(REG_SCHEMA, {"$schema": REG_SCHEMA, "keys": sorted(k.key_id for k in keys.values())})
    for seed in (_seed_consumer, _seed_target, _seed_auth, _seed_events, _seed_result, _seed_log, _seed_receipt):
        seed(w)
    w.clock, w.prev = _outer(w, T0 + 70_000, 250, "outer"), _outer(w, T0 + 65_000, 250, "previous")
    return w


@pytest.fixture(scope="module")
def base(keys: dict[str, _Key]) -> _World:
    return _build(keys)


def _kw(w: _World, over: Mapping[str, Any]) -> dict[str, Any]:
    return {"store": w.store, "clock": w.clock, "expected_role_key_ids": w.roles, "signature_verifier": _Ed25519Verifier(w.keys),
            "expected_clock_key_id": w.keys["clock"].key_id, **over}


def _toggle(w: _World, **over: Any) -> rv.VerifiedRollbackToggleResult:
    locs = {"toggle_result_locator": w.locs["result"], "effect_proof_locator": w.locs["proof"]}
    return rv.verify_rollback_toggle_result(**{**locs, **_kw(w, over)})


def _qlog(w: _World, **over: Any) -> rv.VerifiedRollbackQueryLog:
    lc = w.locs
    events = {"query_log_locator": lc["log"], "toggle_event_locator": lc["toggle"], "feature_flag_ack_locator": lc["ack"],
              "rollback_drain_locator": lc["drain"], "feature_flag_readback_locator": lc["readback_event"],
              "effect_proof_locator": lc["proof"]}
    return rv.verify_rollback_query_log(**{**events, **_kw(w, over)})


def _receipt(w: _World, **over: Any) -> rv.VerifiedRollbackTestReceipt:
    return rv.verify_rollback_test_receipt(**{"receipt_locator": w.locs["receipt"], **_kw(w, over)})


def _all(w: _World, fragment: str, **over: Any) -> None:
    for fn in (_toggle, _qlog, _receipt):
        _raises(fragment, lambda fn=fn: fn(w, **over))  # type: ignore[misc]


def test_real_signed_end_to_end_store(base: _World) -> None:
    verifier = _Ed25519Verifier(base.keys)
    toggle = _toggle(base, signature_verifier=verifier)
    _expect(toggle.toggle_result_locator == base.locs["result"] and toggle.effect_proof_locator == base.locs["proof"])
    _expect(toggle.authorization_locator == base.locs["auth"] and toggle.role_key_ids_verified is True)
    _expect(toggle.verified_target.protocol_locator == base.locs["protocol"])
    _expect((toggle.clock_lower_us, toggle.clock_upper_us) == ((T0 + 69_750) * 1000, (T0 + 70_250) * 1000))
    for schema in (EffectProof.SCHEMA, RollbackToggleResult.SCHEMA, AuthorizationReceipt.SCHEMA, ShadowAcceptanceRecord.SCHEMA,
                   "smart_ads/clock_attestation/v1", "smart_ads/consumer_deployment_readback/v1"):
        _expect(schema in verifier.verified, f"{schema} never signature-verified")
    log = _qlog(base, previous_clock=base.prev, effect_proof_locator=base.locs["proof"], rollback_toggle_result_locator=base.locs["result"], rollback_protocol_locator=base.locs["protocol"])
    _expect(log.query_log_locator == base.locs["log"] and log.stats.gateway_success_count == 200 and _qlog(base).stats.injected_id_set_digest == jcs_id_set_digest(PRECOMMITTED))
    unsigned = _qlog(base, effect_proof_locator=None, require_signed=False, clock=None)
    _expect(unsigned.stats.injected_id_set_digest == jcs_id_set_digest(PRECOMMITTED) and unsigned.clock_upper_us is None)
    rec = _receipt(base, previous_clock=base.prev)
    _expect(rec.receipt_locator == base.locs["receipt"] and rec.toggle_result_verified.toggle_result_locator == base.locs["result"] and rec.query_log_verified.stats.legacy_id_set_digest == jcs_id_set_digest(LG) and rec.role_key_ids_verified)
    _expect(rec.receipt.transition_duration_ms == rec.query_log_verified.stats.transition_duration_ms == 200 and rec.receipt.dispatch_rate_per_second == rec.query_log_verified.stats.dispatch_rate_per_second == 10)


def test_clock_and_pin_requirements(base: _World) -> None:
    _all(base, "clock: ClockAttestation required when require_signed=True", clock=None)
    _all(base, "expected_role_key_ids: required", expected_role_key_ids=None)
    _expect(_receipt(base, expected_role_key_ids=None, allow_unpinned=True).role_key_ids_verified is False)
    _expect(_toggle(base, clock=None, require_signed=False).clock_upper_us is None)
    _raises("previous_clock: requires clock", lambda: _qlog(base, clock=None, previous_clock=base.prev, require_signed=False))
    _all(base, "regresses relative to previous_clock", clock=base.prev, previous_clock=base.clock)
    _all(base, "clock.integrity.key_id: does not match expected_clock_key_id", expected_clock_key_id=base.roles["authorizer"])
    _raises("expected_clock_key_id", lambda: _receipt(base, expected_clock_key_id="key:rsa:1"))
    _raises("effect_proof_locator: required when require_signed=True", lambda: _qlog(base, effect_proof_locator=None))


def test_non_distinct_role_keys_rejected(base: _World) -> None:
    _all(base, "pairwise distinct", expected_role_key_ids={**base.roles, "rollback_verifier": base.roles["hermes_runtime"]})
    partial = {k: v for k, v in base.roles.items() if k != "policy_owner"}
    _all(base, "must pin exactly the 10 roles", expected_role_key_ids=partial)


def test_outer_clock_upper_bounds(keys: dict[str, _Key], base: _World) -> None:
    early = _outer(base, T0 + 30_000, 250, "early")
    _raises("rollback_test_receipt.completed_at_utc: later than clock upper bound", lambda: _receipt(base, clock=early))
    _raises("rollback_query_log.log_captured_at_utc: later than clock upper bound", lambda: _qlog(base, clock=early))
    _raises("later than max_verified_at_utc_us", lambda: _toggle(base, clock=_outer(base, T0 + 300, 100, "pre-proof")))
    mid = _outer(base, T0 + 350, 100, "mid")
    _raises("rollback_toggle_result.completed_at_utc: later than clock upper bound", lambda: _qlog(
        base, clock=mid, effect_proof_locator=None, require_signed=False, rollback_toggle_result_locator=base.locs["result"]))


def test_effect_proof_substitution_and_cross_run_contamination(keys: dict[str, _Key]) -> None:
    other = _build(keys, tag="proto-2")
    o_proof, o_result = other.locs["proof"], other.locs["result"]
    swapped = _build(keys, store=other.store, over={"receipt": {"rollback_test_effect_proof_locator": o_proof.to_dict()}})
    _raises("does not match expected_result_locator", lambda: _toggle(swapped, effect_proof_locator=o_proof))
    _raises("does not match expected_result_locator", lambda: _receipt(swapped))
    _raises("does not match expected_result_locator",
            lambda: _qlog(swapped, effect_proof_locator=o_proof, rollback_toggle_result_locator=swapped.locs["result"]))
    _raises("authorization_locator: does not match the verified chain", lambda: _qlog(swapped, effect_proof_locator=o_proof))
    foreign = {"rollback_toggle_result_locator": o_result.to_dict(), "rollback_test_effect_proof_locator": o_proof.to_dict()}
    mixed = _build(keys, store=other.store, over={"receipt": foreign})
    _raises("rollback_target.rollback_test_protocol_locator: receipt does not match subject", lambda: _receipt(mixed))
    log_mix = _build(keys, store=other.store, over={"receipt": {"rollback_query_log_locator": other.locs["log"].to_dict()}})
    _raises("rollback_query_log.toggle_event_locator", lambda: _receipt(log_mix))
    _raises("rollback_protocol_locator: does not match", lambda: _qlog(log_mix, rollback_protocol_locator=other.locs["protocol"]))
    _raises("toggle_event_locator: does not match the verified chain",
            lambda: _qlog(log_mix, rollback_toggle_result_locator=other.locs["result"]))


@pytest.mark.parametrize(("field_name", "value", "fragment"), [
    ("gateway_id_set_digest", jcs_id_set_digest(LG), "rollback_test_receipt.gateway_id_set_digest"),
    ("completed_id_set_digest", jcs_id_set_digest(GW), "rollback_test_receipt.completed_id_set_digest"),
    ("injected_id_set_digest", "sha256:" + "0" * 64, "rollback_test_receipt.injected_id_set_digest"),
    ("transition_probe_id_set_digest", jcs_id_set_digest(("b-000",)), "rollback_test_receipt.transition_probe_id_set_digest"),
    ("transition_probe_count", 3, "rollback_test_receipt.transition_probe_count"),
    ("transition_duration_ms", 300, "rollback_test_receipt.transition_duration_ms"),
    ("dispatch_rate_per_second", 11, "rollback_test_receipt.dispatch_rate_per_second"),
])
def test_tampered_id_digests_and_counts(keys: dict[str, _Key], field_name: str, value: Any, fragment: str) -> None:
    w = _build(keys, over={"receipt": {field_name: value}})
    _raises(fragment, lambda: _receipt(w))
    _toggle(w)


@pytest.mark.parametrize(("qid", "dispatch"), [("l-000", T0 - 15), ("l-000", T0 + 220), ("b-000", T0 + 215)])
def test_ambiguous_guard_band_timestamps(keys: dict[str, _Key], qid: str, dispatch: int) -> None:
    def move(raw: list[dict[str, Any]]) -> None:
        for d in raw:
            if d["query_id"] == qid:
                d.update(dispatch_epoch_ms=dispatch, completion_epoch_ms=dispatch + 20, latency_ms=20)
    w = _build(keys, entries=(move,))
    _raises("guard band", lambda: _receipt(w))
    _raises("guard band", lambda: _qlog(w))


def test_missing_predecessors_rejected(keys: dict[str, _Key]) -> None:
    w = _build(keys)
    partial = sort_artifact_locators([w.locs["acceptance"], w.locs["protocol"]], field_name="p")
    w = _build(keys, over={"auth": {"predecessor_locators": [loc.to_dict() for loc in partial]}})
    _all(w, "predecessor_locators: missing")


@pytest.mark.parametrize(("name", "schema", "subject_key"), [
    ("acceptance", ShadowAcceptanceRecord.SCHEMA, "shadow_acceptance_locator"),
    ("protocol", RollbackTestProtocol.SCHEMA, "rollback_test_protocol_locator"),
    ("prestate", RollbackPrestateRecord.SCHEMA, "rollback_prestate_locator"),
])
def test_substituted_predecessor_locator_rejected(keys: dict[str, _Key], base: _World, name: str, schema: str,
                                                  subject_key: str) -> None:
    stale = [_dummy(schema, "stale") if n == name else base.locs[n] for n in ("acceptance", "protocol", "prestate")]
    preds = sort_artifact_locators(stale, field_name="preds")
    w = _build(keys, over={"auth": {"predecessor_locators": [loc.to_dict() for loc in preds]}})
    _all(w, f"rollback_toggle_authorization.predecessor_locators: missing exact subject {subject_key}")


@pytest.mark.parametrize(("times", "verifier", "fragment"), [
    ({"done": T0 + 280, "exec": T0 + 260}, "toggle", "completed_at_utc: outside [readback_at_utc"),
    ({"exec": T0 + 350}, "toggle", "executed_at_utc: outside [toggle_epoch_ms, feature_flag_readback.readback_at_utc]"),
    ({"exec": T0 - 1}, "toggle", "executed_at_utc: outside [toggle_epoch_ms"),
    ({"auth_until": T0 - 100, "exec": T0 - 200}, "toggle", "toggle_epoch_ms: later than rollback_toggle_authorization"),
    ({"verified": T0 + 450}, "toggle", "effect_proof.verified_at_utc: precedes rollback_toggle_result.completed_at_utc"),
    ({"done": T0 + 610_000, "verified": T0 + 610_000}, "toggle", "completed_at_utc: outside"),
    ({"receipt": T0 + 59_500}, "receipt", "completed_at_utc: precedes rollback_query_log.log_captured_at_utc"),
    ({"receipt": T0 + 700_000}, "receipt", "completed_at_utc: later than protocol.valid_until_utc"),
    ({"res": T0 - 55_000}, "toggle", "non_pr4_effect_proof: causal chronology"),
])
def test_causal_time_ordering(keys: dict[str, _Key], times: dict[str, int], verifier: str, fragment: str) -> None:
    w = _build(keys, t=times)
    clock = _outer(w, max(times.values()) + 5_000, 250, "late") if max(times.values()) > T0 + 70_000 else w.clock
    _raises(fragment, lambda: (_toggle if verifier == "toggle" else _receipt)(w, clock=clock))
    if verifier == "toggle":
        _raises(fragment, lambda: _qlog(w, clock=clock, rollback_toggle_result_locator=w.locs["result"]))


@pytest.mark.parametrize(("kw", "verifier", "fragment"), [
    ({"signer": {"result": "rollback_verifier"}}, "toggle", "rollback_toggle_result.integrity.key_id"),
    ({"signer": {"receipt": "policy_owner"}}, "receipt", "rollback_test_receipt.integrity.key_id"),
    ({"signer": {"auth": "reservation_service"}}, "qlog", "rollback_toggle_authorization.integrity.key_id"),
    ({"signer": {"auth": "reservation_service"}}, "toggle", "authorization.integrity.key_id"),
    ({"signer": {"proof": "authorizer"}}, "receipt", "effect_proof.integrity.key_id"),
    ({"signer": {"log": "hermes_runtime"}}, "qlog", "rollback_query_log.integrity.key_id"),
    ({"badsig": "receipt"}, "receipt", "verifier"),
    ({"badsig": "result"}, "toggle", "verifier"),
])
def test_signer_role_pins_and_signatures(keys: dict[str, _Key], kw: dict[str, Any], verifier: str, fragment: str) -> None:
    w = _build(keys, **kw)
    _raises(fragment, lambda: {"toggle": _toggle, "qlog": _qlog, "receipt": _receipt}[verifier](w))


@pytest.mark.parametrize(("name", "make"), [
    ("feature_flag_ack_locator", lambda w: _dummy(FeatureFlagAckRecord.SCHEMA, "x")),
    ("rollback_drain_locator", lambda w: _dummy(RollbackDrainRecord.SCHEMA, "x")),
    ("feature_flag_readback_locator", lambda w: _dummy(FeatureFlagReadbackRecord.SCHEMA, "x")),
    ("rollback_toggle_event_locator", lambda w: _dummy(RollbackToggleEvent.SCHEMA, "x")),
    ("shadow_acceptance_locator", lambda w: _dummy(ShadowAcceptanceRecord.SCHEMA, "x")),
    ("rollback_prestate_locator", lambda w: _dummy(RollbackPrestateRecord.SCHEMA, "x")),
])
def test_receipt_locator_cross_checks(keys: dict[str, _Key], name: str, make: Callable[[Any], ArtifactLocator]) -> None:
    w = _build(keys, over={"receipt": {name: make(None).to_dict()}})
    _raises(name, lambda: _receipt(w))


def test_wrong_argument_types_rejected(base: _World) -> None:
    _raises(f"expected {RollbackToggleResult.SCHEMA!r}", lambda: _toggle(base, toggle_result_locator=base.locs["receipt"]))
    _raises(f"expected {EffectProof.SCHEMA!r}", lambda: _toggle(base, effect_proof_locator=base.locs["result"]))
    _raises(f"expected {RollbackTestReceipt.SCHEMA!r}", lambda: _receipt(base, receipt_locator=base.locs["log"]))
    _raises(f"expected {FeatureFlagAckRecord.SCHEMA!r}", lambda: _qlog(base, feature_flag_ack_locator=base.locs["drain"]))
    _raises("rollback_query_log", lambda: _qlog(base, query_log_locator=base.locs["toggle"]))
    _raises("store: expected CellObjectStorePort", lambda: _receipt(base, store=object()))


def test_r24_nested_drill_historical_clock_rotation(base: _World, tmp_path: Path) -> None:
    pem = tmp_path / "clk_k1.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
    raw32 = gov_p1.raw_public_key_from_pem(pem); k1 = _Key(pem, raw32, gov_p1.key_id_for(raw32))
    r2 = base.store.put_json_artifact(REG_SCHEMA, {**base.store.get_json_artifact(base.reg), "keys": [*base.store.get_json_artifact(base.reg)["keys"], k1.key_id]})
    out_k1 = _outer(replace(base, reg=r2, keys={**base.keys, "clock": k1}), T0 + 70_000, 250, "r24-k1")
    v_cls = type("_HistClkV", (_Ed25519Verifier,), {"is_authenticated_historical_role_key": lambda self, integ, r: r == "clock" and integ is not None and integ.key_id == base.keys["clock"].key_id})
    _expect(_receipt(base, signature_verifier=v_cls({**base.keys, "clk1": k1}), clock=out_k1, expected_clock_key_id=k1.key_id).receipt_locator == base.locs["receipt"])
    _raises("expected_clock_key_id", lambda: _receipt(base, signature_verifier=_Ed25519Verifier({**base.keys, "clk1": k1}), clock=out_k1, expected_clock_key_id=k1.key_id))
    _expect(rv.verify_rollback_test_receipt.__name__ == "verify_rollback_test_receipt")

def test_module_structural_budgets_pure_layer_and_exports() -> None:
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
    names = {"VerifiedRollbackToggleResult", "verify_rollback_toggle_result", "VerifiedRollbackQueryLog",
             "verify_rollback_query_log", "VerifiedRollbackTestReceipt", "verify_rollback_test_receipt"}
    _expect(names == set(rv.__all__) and names <= set(app_pkg.__all__), "exports")
    _expect(list(app_pkg.__all__) == sorted(app_pkg.__all__), "application __all__ not sorted")
    _expect(all(getattr(app_pkg, n) is getattr(rv, n) for n in names), "re-export identity")
