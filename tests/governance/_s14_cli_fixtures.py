"""Signed Subprojeto 14 rollback-drill world for the wheel-backed rollback CLI tests.

Every envelope is a real Ed25519 P1 document stored in a `FilesystemCellObjectStore` and authorised through a real signed
`key_authorization_registry/v1` snapshot holding the 10 pairwise-distinct ADR §12.7 role keys plus one clock/context key.
The S13 `ShadowAcceptanceRecord` + consumer stack are real signed records; the S13 chain pieces it references stay dummy
locators because the S14 verifiers never resolve them.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
import datetime
import os
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
    sort_artifact_locators,
)
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog, RollbackTestReceipt, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import (
    PrestateFlagProbe, PrestateHealthProbe, RollbackPrestateRecord, RollbackTestProtocol, jcs_id_set_digest,
)
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, OperationalReadProofSet, ShadowAcceptanceRecord
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance import _s13_cli_fixtures as s13
from tests.governance._pr45_fixtures import all_pr45_actions, build_key_registry_entry, make_ed25519_keypair, sign_and_store_envelope
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5
from tools.governance import p1
from tools.governance.jcs import canonicalize
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T0 = int((datetime.datetime(2026, 12, 1, 12, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds()) * 1000
TIMES = {"proto": T0 - 60_000, "auth": T0 - 50_000, "res": T0 - 45_000, "probe": T0 - 41_000, "pre": T0 - 40_000,
         "pre_start": T0 - 30_000, "tog": T0, "ack": T0 + 100, "drn": T0 + 200, "exec": T0 + 250, "rbk": T0 + 300,
         "cons": T0 + 400, "done": T0 + 500, "verified": T0 + 600, "post_start": T0 + 1_000, "capture": T0 + 60_000,
         "receipt": T0 + 61_000, "until": T0 + 600_000}
RUN, MODE, ROUTE, FLAG, SHA40, SHA = pr5._RUN_LOC, "rollback_test", "/ibvi-ads", "ibvi_ads.smart_ads_read_v1", "3" * 40, "sha256:" + "a" * 64
GW, BP, LG = tuple(f"g-{i:03d}" for i in range(200)), ("b-000", "b-001"), tuple(f"l-{i:03d}" for i in range(400))
PRECOMMITTED = tuple(sorted(GW + BP + LG))
REG_SCHEMA, NONCE = "smart_ads/key_authorization_registry/v1", "nonce-rollback-0001"
SIGNER_NAMES = (*ROLLBACK_ROLE_KEYS, "clock")
CLI_COMMANDS = ("verify-rollback-toggle-result", "verify-rollback-query-log", "verify-rollback-test-receipt")


def iso(ms: int) -> str:
    return (_EPOCH + datetime.timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def dummy(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


@dataclass(frozen=True)
class Key:
    pem: Path
    raw32: bytes
    key_id: str


def make_keys(tmp: Path) -> dict[str, Key]:
    """Eleven pairwise-distinct Ed25519 keypairs: the 10 ADR §12.7 roles and the clock/context signer."""
    out = {}
    for name in SIGNER_NAMES:
        pem, raw32, key_id = make_ed25519_keypair(tmp, name)
        out[name] = Key(pem, raw32, key_id)
    return out


def put_registry(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], tmp: Path, *, key_until: Mapping[str, str] | None = None,
) -> ArtifactLocator:
    """Store the anchor-signed `key_authorization_registry/v1` authorising every key for every PR45 P1 schema."""
    anchor_pem, _, anchor_id = make_ed25519_keypair(tmp, "anchor")
    until = key_until or {}
    entries = [build_key_registry_entry(key_id=k.key_id, raw32=k.raw32, actions=all_pr45_actions(), role=name,
                                        valid_until_utc=until.get(name, "2028-01-01T00:00:00Z"))
               for name, k in keys.items()]
    unsigned = {"$schema": REG_SCHEMA, "trust_anchor_id": "anchor:s14", "epoch": 1, "issued_at_utc": "2026-09-01T00:00:00Z",
                "entries": entries, "integrity": {"key_id": anchor_id, "key_registry_snapshot_locator": None}}
    signed = p1.sign_envelope(unsigned, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], anchor_pem)
    return store.put_json_artifact(REG_SCHEMA, signed)


@dataclass
class _Ctx:
    store: FilesystemCellObjectStore
    keys: Mapping[str, Key]
    reg: ArtifactLocator
    cfg: SimpleNamespace
    locs: dict[str, ArtifactLocator] = field(default_factory=dict)

    def put(self, doc: Mapping[str, Any], name: str, role: str) -> ArtifactLocator:
        """Apply per-record JSON overrides, sign with the role key (or an override signer) and store."""
        body = {**doc, **self.cfg.over.get(name, {})}
        key = self.keys[self.cfg.signer.get(name, role)]
        _, loc = sign_and_store_envelope(self.store, body, key.pem, registry_locator=self.reg, key_id=key.key_id)
        self.locs[name] = loc
        return loc

    def clock(self, tag: str, ms: int, unc: int | None = None) -> ArtifactLocator:
        return self.put(make_clock(tag, ms, self.cfg.unc.get(tag, 10) if unc is None else unc).to_dict(), f"clock:{tag}", "clock")


def make_clock(tag: str, ms: int, unc: int) -> ClockAttestation:
    at, fmt = _EPOCH + datetime.timedelta(milliseconds=ms), "%Y-%m-%dT%H:%M:%SZ"
    issued, until = (at - datetime.timedelta(seconds=60)).strftime(fmt), (at + datetime.timedelta(seconds=120)).strftime(fmt)
    return ClockAttestation(f"clock:{tag}", iso(ms), unc, issued, until, 600)


def _seed_consumer(c: _Ctx) -> None:
    dctx, dg, ff, rb = pr5._build_consumer_stack()
    ctx_loc = c.put(dctx.to_dict(), "dctx", "clock")
    dg_loc = c.put(dg.to_dict(), "delegation", "clock")
    ff_loc = c.put(replace(ff, ibvi_ads_delegation_contract_locator=dg_loc).to_dict(), "flag", "clock")
    rb_loc = c.put(replace(
        rb, capture_replay_digest="", captured_at_utc="2026-11-02T08:00:00.123456Z", feature_flag_contract_locator=ff_loc,
        feature_flag_contract_digest=ff_loc.content_digest, ibvi_ads_delegation_contract_locator=dg_loc,
        ibvi_ads_delegation_contract_digest=dg_loc.content_digest).to_dict(), "readback", "clock")
    locs = {"readback": rb_loc, "flag": ff_loc, "ctx": ctx_loc, "release": dummy(LegacySeamRelease.SCHEMA, "rel"),
            "parity": dummy(SeamParityRecord.SCHEMA, "par")}
    head = dummy(LIVE_CERTIFICATION_HEAD_SCHEMA, "head")
    prereqs = SimpleNamespace(live_certification_certificate_locator=dummy(LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, "cert"),
                              live_certification_head_locator=head)
    act_loc = c.put(s13._activation(locs, prereqs).to_dict(), "activation", "clock")
    daily = sort_artifact_locators([dummy(DailyAcceptanceToken.SCHEMA, f"d{i}") for i in range(5)], field_name="daily")
    weekly = sort_artifact_locators([dummy(WeeklyAcceptanceToken.SCHEMA, f"w{i}") for i in range(4)], field_name="weekly")
    record = ShadowAcceptanceRecord(
        "acceptance-s14", RUN, dummy(AcceptanceProfile.SCHEMA, "profile"), dummy(BusinessCalendar.SCHEMA, "cal"),
        dummy(EffectProof.SCHEMA, "shadow-proof"), act_loc, head, 1, SHA, daily, weekly,
        dummy(OperationalReadProofSet.SCHEMA, "ps"), SHA, SHA, iso(c.cfg.t["proto"] - 86_400_000), pr5._UNSIGNED)
    c.put(record.to_dict(), "acceptance", "clock")


def _seed_target(c: _Ctx) -> None:
    t, lc = c.cfg.t, c.locs
    flag_probe = PrestateFlagProbe(FLAG, True, ROUTE, iso(t["probe"]), c.clock("flagprobe", t["probe"]))
    health_probe = PrestateHealthProbe("legacy_fallback", True, 200, 5, iso(t["probe"]), c.clock("healthprobe", t["probe"]))
    c.put(RollbackPrestateRecord(
        migration_run_context_locator=RUN, rollback_mode=MODE, consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40,
        consumer_deployment_readback_locator=lc["readback"], consumer_deployment_readback_digest=lc["readback"].content_digest,
        consumer_feature_flag_contract_locator=lc["flag"], ibvi_ads_delegation_contract_locator=lc["delegation"], routing_target=ROUTE,
        flag_readback_probe=flag_probe, fallback_health_probe=health_probe, recorded_at_utc=iso(t["pre"]),
        clock_attestation_locator=c.clock("prestate", t["pre"])).to_dict(), "prestate", "rollback_verifier")
    c.put(RollbackTestProtocol(
        migration_run_context_locator=RUN, protocol_id=c.cfg.tag, prestate_record_locator=lc["prestate"], flag_key=FLAG,
        routing_target=ROUTE, gateway_query_count=200, legacy_query_count=400, expected_active_dispatch_ms=60_000,
        expected_rate_per_second=10, max_transition_duration_ms=500, gateway_query_ids=GW, boundary_probe_ids=BP,
        legacy_query_ids=LG, precommitted_query_ids=PRECOMMITTED, issued_at_utc=iso(t["proto"]),
        valid_until_utc=iso(t["until"])).to_dict(), "protocol", "policy_owner")


def _subject(c: _Ctx) -> dict[str, Any]:
    lc = c.locs
    return {"subject_kind": "rollback_target", "migration_run_context_locator": RUN.to_dict(),
            "shadow_acceptance_locator": lc["acceptance"].to_dict(), "rollback_test_protocol_locator": lc["protocol"].to_dict(),
            "rollback_prestate_locator": lc["prestate"].to_dict(), "consumer_deployment_readback_locator": lc["readback"].to_dict(),
            "consumer_deployment_readback_digest": lc["readback"].content_digest,
            "consumer_feature_flag_contract_locator": lc["flag"].to_dict(),
            "ibvi_ads_delegation_contract_locator": lc["delegation"].to_dict(), "consumer_repository": CONSUMER_REPOSITORY,
            "consumer_commit_sha": SHA40, "routing_target": ROUTE}


def _effect_doc(schema: str, **fields: Any) -> dict[str, Any]:
    return {"$schema": schema, "migration_run_context_locator": RUN.to_dict(), "action": "rollback_toggle",
            "dag_slot": "rollback_test_effect_proof", **fields}


def _seed_auth(c: _Ctx) -> None:
    t, tag = c.cfg.t, c.cfg.tag
    preds = sort_artifact_locators([c.locs[n] for n in ("acceptance", "protocol", "prestate")], field_name="preds")
    auth = c.put(_effect_doc(
        AuthorizationReceipt.SCHEMA, authorization_id=f"auth:{tag}", subject=_subject(c), parameters_digest=SHA,
        predecessor_locators=[loc.to_dict() for loc in preds], approving_principal_ref="principal:ops-01",
        issued_at_utc=iso(t["auth"]), valid_until_utc=iso(t["until"]), single_use_nonce=NONCE), "auth", "authorizer")
    c.put(_effect_doc(
        AuthorizationReservationRecord.SCHEMA, reservation_id=f"rv:{tag}", authorization_locator=auth.to_dict(),
        authorization_receipt_digest=auth.content_digest, single_use_nonce=NONCE, subject=_subject(c), reservation_status="consumed",
        in_doubt_reason=None, reserved_at_utc=iso(t["res"])), "reservation", "reservation_service")


def _seed_events(c: _Ctx) -> None:
    t, common = c.cfg.t, {"migration_run_context_locator": RUN, "rollback_mode": MODE}
    tog = c.put(RollbackToggleEvent(
        **common, authorization_locator=c.locs["auth"], flag_key=FLAG, target_flag_enabled=False, routing_target=ROUTE,
        boundary_query_ids=BP, toggled_at_utc=iso(t["tog"]), toggle_epoch_ms=t["tog"],
        clock_attestation_locator=c.clock("toggle", t["tog"])).to_dict(), "toggle", "toggle_executor")
    c.put(FeatureFlagAckRecord(
        **common, toggle_event_locator=tog, flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE,
        observed_boundary_query_ids=BP, acked_at_utc=iso(t["ack"]), ack_epoch_ms=t["ack"],
        clock_attestation_locator=c.clock("ack", t["ack"])).to_dict(), "ack", "hermes_runtime")
    drn = c.put(RollbackDrainRecord(
        **common, toggle_event_locator=tog, drained_query_ids=("b-000", "b-001", "g-199"), all_inflight_drained=True,
        drained_at_utc=iso(t["drn"]), drain_epoch_ms=t["drn"], clock_attestation_locator=c.clock("drain", t["drn"])).to_dict(),
        "drain", "routing_runtime")
    c.put(FeatureFlagReadbackRecord(
        **common, drain_record_locator=drn, flag_key=FLAG, observed_flag_enabled=False, routing_target=ROUTE,
        post_drain_confirmed=True, readback_at_utc=iso(t["rbk"]), readback_epoch_ms=t["rbk"],
        clock_attestation_locator=c.clock("readback", t["rbk"])).to_dict(), "readback_event", "hermes_runtime")


def _seed_result_and_proof(c: _Ctx) -> None:
    t, tag, lc = c.cfg.t, c.cfg.tag, c.locs
    res = c.put(RollbackToggleResult(
        migration_run_context_locator=RUN, rollback_protocol_locator=lc["protocol"], toggle_event_locator=lc["toggle"],
        feature_flag_ack_locator=lc["ack"], rollback_drain_locator=lc["drain"], feature_flag_readback_locator=lc["readback_event"],
        consumer_repository=CONSUMER_REPOSITORY, consumer_commit_sha=SHA40, consumer_deployment_readback_locator=lc["readback"],
        consumer_feature_flag_contract_locator=lc["flag"], ibvi_ads_delegation_contract_locator=lc["delegation"], flag_key=FLAG,
        routing_target=ROUTE, final_flag_enabled=False, completed_at_utc=iso(t["done"]),
        clock_attestation_locator=c.clock("result", t["done"])).to_dict(), "result", "consumer_routing_verifier")
    link = {"authorization_locator": lc["auth"].to_dict(), "single_use_nonce": NONCE}
    ex = c.put(_effect_doc(
        ExecutionReceipt.SCHEMA, execution_id=f"ex:{tag}", **link, reservation_locator=lc["reservation"].to_dict(), subject=_subject(c),
        execution_status="succeeded", action_result_locator=res.to_dict(), executed_at_utc=iso(t["exec"])), "execution", "toggle_executor")
    cn = c.put(_effect_doc(
        AuthorizationConsumptionRecord.SCHEMA, consumption_id=f"cn:{tag}", **link, authorization_receipt_digest=lc["auth"].content_digest,
        reservation_locator=lc["reservation"].to_dict(), execution_locator=ex.to_dict(), consumption_status="consumed",
        consumed_at_utc=iso(t["cons"])), "consumption", "consumption_ledger")
    c.put(_effect_doc(
        EffectProof.SCHEMA, effect_proof_id=f"pf:{tag}", authorization_locator=lc["auth"].to_dict(),
        reservation_locator=lc["reservation"].to_dict(), execution_locator=ex.to_dict(), consumption_locator=cn.to_dict(),
        action_result_locator=res.to_dict(), verified_at_utc=iso(t["verified"])), "proof", "readiness_builder")


def _entry(qid: str, dispatch: int, done: int, route: str, flag: bool) -> dict[str, Any]:
    return {"query_id": qid, "dispatch_epoch_ms": dispatch, "completion_epoch_ms": done, "route": route, "latency_ms": done - dispatch,
            "status": "ok", "observed_flag_enabled": flag, "boundary_member": qid in BP}


def _seed_log_and_receipt(c: _Ctx) -> None:
    t, lc = c.cfg.t, c.locs
    # Pre-toggle completions end strictly before `toggle_ms - M_tog` (no guard-band ambiguity); only the last gateway
    # query is genuinely in flight (completes after the toggle) and therefore belongs to the drain set.
    raw = [_entry(q, t["pre_start"] + 100 * i, t["tog"] + 50 if i == 199 else t["pre_start"] + 100 * i + 20, "gateway", True)
           for i, q in enumerate(GW)]
    raw += [_entry(q, t["tog"] + 10 + 10 * j, t["tog"] + 150, "legacy", False) for j, q in enumerate(BP)]
    raw += [_entry(q, t["post_start"] + 100 * i, t["post_start"] + 100 * i + 20, "legacy", False) for i, q in enumerate(LG)]
    for mutate in c.cfg.entries:
        mutate(raw)
    entries = tuple(sorted((RollbackQueryEntry(**d) for d in raw), key=lambda e: (e.query_id.encode(), e.dispatch_epoch_ms)))
    c.put(RollbackQueryLog(
        migration_run_context_locator=RUN, rollback_mode=MODE, toggle_event_locator=lc["toggle"], entries=entries,
        log_captured_at_utc=iso(t["capture"]), clock_attestation_locator=c.clock("log", t["capture"]),
        log_entries_digest=jcs_sha256([e.to_dict() for e in entries])).to_dict(), "log", "rollback_verifier")
    c.put(RollbackTestReceipt(
        migration_run_context_locator=RUN, shadow_acceptance_locator=lc["acceptance"], rollback_test_protocol_locator=lc["protocol"],
        rollback_prestate_locator=lc["prestate"], rollback_toggle_event_locator=lc["toggle"], feature_flag_ack_locator=lc["ack"],
        rollback_drain_locator=lc["drain"], feature_flag_readback_locator=lc["readback_event"], rollback_query_log_locator=lc["log"],
        rollback_toggle_result_locator=lc["result"], rollback_test_effect_proof_locator=lc["proof"],
        gateway_id_set_digest=jcs_id_set_digest(GW), transition_probe_id_set_digest=jcs_id_set_digest(BP),
        legacy_id_set_digest=jcs_id_set_digest(LG), injected_id_set_digest=jcs_id_set_digest(PRECOMMITTED),
        completed_id_set_digest=jcs_id_set_digest(PRECOMMITTED), gateway_success_count=200, legacy_success_count=400,
        transition_probe_count=2, active_dispatch_duration_ms=60_000, dispatch_rate_per_second=10, transition_duration_ms=200,
        final_flag_enabled=False,
        missing_count=0, duplicate_count=0, disallowed_route_count=0, error_count=0, completed_at_utc=iso(t["receipt"]),
        clock_attestation_locator=c.clock("receipt", t["receipt"])).to_dict(), "receipt", "rollback_verifier")


@dataclass(frozen=True)
class S14World:
    """Immutable handle on a seeded signed store; `params_for` yields the worker params of each CLI command."""
    root: Path
    keys: Mapping[str, Key]
    registry_loc: ArtifactLocator
    locs: Mapping[str, ArtifactLocator]
    clock: dict[str, Any]
    previous_clock: dict[str, Any]

    @property
    def registry_digest(self) -> str:
        return self.registry_loc.content_digest

    @property
    def role_ids(self) -> dict[str, str]:
        return {role: self.keys[role].key_id for role in ROLLBACK_ROLE_KEYS}

    @property
    def clock_key_id(self) -> str:
        return self.keys["clock"].key_id

    def sign_clock(self, signer: str, ms: int = T0 + 70_000, unc: int = 250, tag: str = "forged") -> dict[str, Any]:
        """A fresh, validly signed `ClockAttestation` by an arbitrary registered key (not stored)."""
        key = self.keys[signer]
        body = {**make_clock(tag, ms, unc).to_dict(), "integrity": P1Integrity(key.key_id, self.registry_loc).to_dict()}
        return p1.sign_envelope(body, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/clock_attestation/v1"], key.pem)

    def params_for(self, cmd: str) -> dict[str, Any]:
        lc = {name: loc.to_dict() for name, loc in self.locs.items()}
        base = {"clock": self.clock, "expected_role_key_ids": self.role_ids, "expected_clock_key_id": self.clock_key_id}
        table: dict[str, dict[str, Any]] = {
            "verify-rollback-toggle-result": {"toggle_result_locator": lc["result"], "effect_proof_locator": lc["proof"]},
            "verify-rollback-query-log": {
                "query_log_locator": lc["log"], "toggle_event_locator": lc["toggle"], "feature_flag_ack_locator": lc["ack"],
                "rollback_drain_locator": lc["drain"], "feature_flag_readback_locator": lc["readback_event"],
                "effect_proof_locator": lc["proof"], "rollback_toggle_result_locator": lc["result"],
                "rollback_protocol_locator": lc["protocol"], "previous_clock": self.previous_clock,
            },
            "verify-rollback-test-receipt": {"receipt_locator": lc["receipt"], "previous_clock": self.previous_clock},
        }
        return {**base, **table[cmd]}


def seed_s14_world(
    tmp: Path, keys: Mapping[str, Key], *, over: Mapping[str, Mapping[str, Any]] | None = None,
    signer: Mapping[str, str] | None = None, entries: Sequence[Callable[[list[dict[str, Any]]], None]] = (),
    t: Mapping[str, int] | None = None, tag: str = "proto-1", key_until: Mapping[str, str] | None = None,
) -> S14World:
    """Seed a complete causally ordered signed rollback world in `tmp/store`; keyword hooks inject targeted tampering."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    reg = put_registry(store, keys, tmp / "anchor_keys", key_until=key_until)
    cfg = SimpleNamespace(t={**TIMES, **(t or {})}, over=dict(over or {}), signer=dict(signer or {}), entries=tuple(entries),
                          unc={}, tag=tag)
    ctx = _Ctx(store, keys, reg, cfg)
    for seed in (_seed_consumer, _seed_target, _seed_auth, _seed_events, _seed_result_and_proof, _seed_log_and_receipt):
        seed(ctx)
    outer = ctx.clock("outer", T0 + 70_000, 250)
    prev = ctx.clock("previous", T0 + 65_000, 250)
    return S14World(root, keys, reg, dict(ctx.locs), store.get_json_artifact(outer), store.get_json_artifact(prev))


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def dummy_env(tmp_path: Path) -> tuple[Path, Path]:
    """A placeholder wheel file and an empty store directory for tests that never reach the worker."""
    wheel = tmp_path / "dummy.whl"
    wheel.write_bytes(b"not-a-real-wheel")
    store = tmp_path / "store"
    store.mkdir()
    return wheel, store


def loc_dict(schema: str, tag: str) -> dict[str, Any]:
    return dummy(f"smart_ads/{schema}/v1", tag).to_dict()


def bad_sig_clock(clock: dict[str, Any]) -> dict[str, Any]:
    """The same signed clock with its first signature character flipped."""
    integ = dict(clock["integrity"])
    sig = str(integ["signature_base64"])
    integ["signature_base64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    return {**clock, "integrity": integ}


def store_names(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (root / "sha256").iterdir()}


def copy_store(world: S14World, dest: Path) -> Path:
    shutil.copytree(world.root, dest)
    return dest


def tamper_object(root: Path, locator: ArtifactLocator) -> None:
    """Flip one byte of the stored object backing `locator` (the store is content-addressed, so this breaks its digest)."""
    target = root / "sha256" / locator.content_digest.split(":", 1)[1]
    raw = bytearray(target.read_bytes())
    raw[-2] ^= 0x01
    os.chmod(target, 0o644)
    target.write_bytes(bytes(raw))
