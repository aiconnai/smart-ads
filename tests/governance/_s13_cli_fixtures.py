"""Signed Subprojeto 13 shadow-mode world for the wheel-backed shadow CLI tests (real Ed25519 envelopes).

Every envelope is signed through `p1.py`; the timeline satisfies the causality invariants of the shadow
activation, daily/weekly acceptance chain, proof-set and acceptance-record verifiers (SP local dates, UTC-03:00).
"""
from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, replace
import datetime
from pathlib import Path
import shutil
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.analytics.certification import AttestedCertificationInput
from smart_ads.analytics.formulas import CertificationInput, DerivedCertificationStatus
from smart_ads.analytics.reporting import REPORT_EXECUTION_SCHEMA, CanonicalReportInput, ReportExecution, render_canonical_report_result
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
    sort_artifact_locators,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, jcs_sha256, loads_strict_json
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity, OperationalReadEvidence
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken, operational_read_effect_proof_set_digest
from smart_ads.contracts.shadow_calendar import ACCEPTANCE_METRIC_SET, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord, ShadowModeActivationResult
from smart_ads.domain.catalog import ActivePartitionHead, DatasetSnapshot, GenerationManifest, ParquetObjectLocator
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance._pr45_fixtures import make_ed25519_signer, signer_for_schema
from tests.governance._pr45_pr4_fixtures import _build_prereqs_and_registry, _store_op_read, store_model, store_p1_env
from tests.governance._pr45_pr5_seam_fixtures import put_git_prov, sign_model
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5

RUN = pr5._RUN_LOC
TENANT, BINDING, OPERATOR = "tenant:ibvi", "binding:meta-primary", "principal:ops-01"
SHA = "sha256:" + "a" * 64
ACTIVATED, EXPIRES = "2026-11-02T10:00:00.000000Z", "2026-11-30T12:00:00.000000Z"
ASSEMBLED, ACCEPTED = "2026-11-29T23:00:00.000000Z", "2026-11-30T00:00:00.000000Z"
CERT_VALID_UNTIL = "2027-01-31T00:00:00Z"
_FIRST_MONDAY = datetime.date(2026, 11, 2)
_PK = "year=2026/month=11"
_CREATED = "2026-11-01T00:00:00Z"
_ROLE_MODELS = {
    "authorization": AuthorizationReceipt, "reservation": AuthorizationReservationRecord, "execution": ExecutionReceipt,
    "consumption": AuthorizationConsumptionRecord, "effect_proof": EffectProof,
}
_HEAD_SCHEMA = "smart_ads/live_certification_head/v1"


def dummy_locator(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


@dataclass(frozen=True)
class _Env:
    store: FilesystemCellObjectStore
    signer: dict[str, Any]

    def put(self, obj: Any) -> ArtifactLocator:
        return sign_model(self.store, self.signer, obj)[1]


@dataclass(frozen=True)
class S13World:
    """Immutable handle on the seeded signed store; `params_for` yields the worker params of each CLI command."""
    root: Path
    signer: dict[str, Any]
    other_pub: str
    activation_loc: ArtifactLocator
    proof_loc: ArtifactLocator
    clock: dict[str, Any]
    resolved: dict[str, Any]
    head_loc: ArtifactLocator
    head_bytes: bytes
    cert_loc: ArtifactLocator
    release_loc: ArtifactLocator
    excluded_parity_loc: ArtifactLocator
    daily: tuple[ArtifactLocator, ...]
    weekly: tuple[ArtifactLocator, ...]
    profile_loc: ArtifactLocator
    proof_set_loc: ArtifactLocator
    record_loc: ArtifactLocator

    @property
    def key_id(self) -> str:
        return str(self.signer["key_id"])

    @property
    def pubkey(self) -> str:
        return str(self.signer["pubkey_b64"])

    @property
    def operator_key_ids(self) -> dict[str, str]:
        return {OPERATOR: str(signer_for_schema(self.signer, DailyAcceptanceToken.SCHEMA)["key_id"])}

    @property
    def effect_key_ids(self) -> dict[str, str]:
        return {role: str(signer_for_schema(self.signer, model.SCHEMA)["key_id"]) for role, model in _ROLE_MODELS.items()}

    def params_for(self, cmd: str) -> dict[str, Any]:
        window = {"shadow_window_start_utc": ACTIVATED, "shadow_window_end_utc": EXPIRES}
        chain = {"resolved_live_certification": self.resolved, "expected_operator_key_ids": self.operator_key_ids, **window}
        profile = {"acceptance_profile_locator": self.profile_loc.to_dict()}
        daily = [loc.to_dict() for loc in self.daily]
        weekly = [loc.to_dict() for loc in self.weekly]
        release = {"excluded_parity_locator": self.excluded_parity_loc.to_dict(), "expected_legacy_seam_release_locator": self.release_loc.to_dict()}
        table: dict[str, dict[str, Any]] = {
            "verify-shadow-activation": {
                "activation_locator": self.activation_loc.to_dict(), "effect_proof_locator": self.proof_loc.to_dict(),
                "clock": self.clock, "resolved_live_certification": self.resolved, "expected_key_ids": self.effect_key_ids,
            },
            "verify-daily-acceptance-chain": {
                **chain, **profile, **release, "token_locators": daily, "expected_certificate_locator": self.cert_loc.to_dict(),
            },
            "verify-weekly-acceptance-chain": {
                **chain, **profile, "token_locators": weekly, "expected_certificate_locator": self.cert_loc.to_dict(),
            },
            "verify-operational-read-proof-set": {
                **chain, **release, "proof_set_locator": self.proof_set_loc.to_dict(), "clock": self.clock,
                "daily_token_locators": daily, "weekly_token_locators": weekly,
            },
            "verify-shadow-acceptance": {
                "record_locator": self.record_loc.to_dict(), "clock": self.clock, "resolved_live_certification": self.resolved,
                "current_live_certification_head_bytes": base64.b64encode(self.head_bytes).decode("ascii"),
                "current_live_certification_head_locator": self.head_loc.to_dict(),
                "expected_operator_key_ids": self.operator_key_ids, "expected_effect_key_ids": self.effect_key_ids,
            },
        }
        return dict(table[cmd])


def _parity_at(parity: Any, release_loc: ArtifactLocator, evaluated: str) -> Any:
    return replace(parity, legacy_seam_release_locator=release_loc, legacy_seam_release_digest=release_loc.content_digest, evaluated_at_utc=evaluated)


def _seed_consumer(env: _Env, release: Any, parity: Any) -> dict[str, ArtifactLocator]:
    ctx, contract, flag, readback = pr5._build_consumer_stack()
    ctx_loc = env.put(replace(ctx, issued_at_utc="2026-11-01T00:00:00Z", valid_until_utc="2026-12-31T00:00:00Z"))
    dc_loc = env.put(contract)
    ff_loc = env.put(replace(flag, ibvi_ads_delegation_contract_locator=dc_loc))
    rb_loc = env.put(replace(
        readback, capture_replay_digest="", captured_at_utc="2026-11-02T08:00:00.123456Z", feature_flag_contract_locator=ff_loc,
        feature_flag_contract_digest=ff_loc.content_digest, ibvi_ads_delegation_contract_locator=dc_loc,
        ibvi_ads_delegation_contract_digest=dc_loc.content_digest,
    ))
    rel_loc = env.put(release)
    par_loc = env.put(_parity_at(parity, rel_loc, "2026-11-02T08:30:00.000000Z"))
    return {"ctx": ctx_loc, "flag": ff_loc, "readback": rb_loc, "release": rel_loc, "parity": par_loc}


def _activation(locs: dict[str, ArtifactLocator], prereqs: Any) -> ShadowModeActivationResult:
    return ShadowModeActivationResult(
        "act-s13", RUN, TENANT, BINDING, locs["readback"], locs["flag"], locs["flag"].content_digest, locs["ctx"],
        locs["ctx"].content_digest, prereqs.live_certification_certificate_locator, prereqs.live_certification_head_locator,
        1, SHA, locs["release"], locs["parity"], CONSUMER_REPOSITORY, "3" * 40, "/ibvi-ads", "ibvi_ads.smart_ads_read_v1",
        False, True, ACTIVATED, EXPIRES, pr5._UNSIGNED,
    )


def _shadow_subject(a: ShadowModeActivationResult) -> dict[str, Any]:
    subject: dict[str, Any] = {"subject_kind": "shadow_target"}
    for name in ("consumer_repository", "consumer_commit_sha", "tenant_ref", "binding_ref"):
        subject[name] = getattr(a, name)
    for name in ("migration_run_context_locator", "seam_parity_record_locator", "live_certification_certificate_locator",
                 "legacy_seam_release_locator", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_context_locator"):
        subject[name] = getattr(a, name).to_dict()
    return subject


def _predecessors(a: ShadowModeActivationResult) -> list[dict[str, Any]]:
    required = (
        dummy_locator("smart_ads/certification_7b_record/v1", "7b"), a.live_certification_head_locator, a.legacy_seam_release_locator,
        a.seam_parity_record_locator, a.consumer_deployment_readback_locator, a.ibvi_ads_delegation_context_locator,
    )
    return [loc.to_dict() for loc in sort_artifact_locators(required, allow_empty=False, field_name="predecessor_locators")]


def _seed_effect_chain(env: _Env, a: ShadowModeActivationResult, act_loc: ArtifactLocator) -> ArtifactLocator:
    run, nonce, subject = RUN.to_dict(), "nonce-shadow-001", _shadow_subject(a)
    base = {"migration_run_context_locator": run, "action": "shadow_mode_enable", "dag_slot": "shadow_mode_effect_proof"}

    def put(schema: str, body: dict[str, Any]) -> ArtifactLocator:
        return store_p1_env(env.store, env.signer, schema, {"$schema": schema, **base, **body}, signed=True)[1]

    auth = put(AuthorizationReceipt.SCHEMA, {
        "authorization_id": "auth:shadow", "subject": subject, "parameters_digest": "sha256:" + "1" * 64,
        "predecessor_locators": _predecessors(a), "approving_principal_ref": OPERATOR,
        "issued_at_utc": "2026-11-02T09:00:00Z", "valid_until_utc": EXPIRES, "single_use_nonce": nonce,
    })
    link = {"authorization_locator": auth.to_dict()}
    rv = put(AuthorizationReservationRecord.SCHEMA, {
        "reservation_id": "rv:shadow", **link, "authorization_receipt_digest": auth.content_digest, "single_use_nonce": nonce,
        "subject": subject, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-11-02T09:01:00Z",
    })
    ex = put(ExecutionReceipt.SCHEMA, {
        "execution_id": "ex:shadow", **link, "reservation_locator": rv.to_dict(), "single_use_nonce": nonce, "subject": subject,
        "execution_status": "succeeded", "action_result_locator": act_loc.to_dict(), "executed_at_utc": "2026-11-02T09:02:00Z",
    })
    cn = put(AuthorizationConsumptionRecord.SCHEMA, {
        "consumption_id": "cn:shadow", **link, "authorization_receipt_digest": auth.content_digest, "reservation_locator": rv.to_dict(),
        "execution_locator": ex.to_dict(), "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": "2026-11-02T09:02:30Z",
    })
    return put(EffectProof.SCHEMA, {
        "effect_proof_id": "pf:shadow", **link, "reservation_locator": rv.to_dict(), "execution_locator": ex.to_dict(),
        "consumption_locator": cn.to_dict(), "action_result_locator": act_loc.to_dict(), "verified_at_utc": "2026-11-02T09:03:00Z",
    })


def _resolved_state(a: ShadowModeActivationResult, prereqs: Any) -> dict[str, Any]:
    return {
        "head_locator": a.live_certification_head_locator.to_dict(),
        "transition_locator": prereqs.live_certification_transition_locator.to_dict(),
        "certificate_locator": a.live_certification_certificate_locator.to_dict(), "tenant_ref": TENANT, "binding_ref": BINDING,
        "resource_scope_ref": "scope:campaigns-active", "driver_id": "pipeboard", "driver_contract_digest": SHA,
        "canonical_query_digest": SHA, "schema_bundle_digest": SHA, "resource_mapping_contract_digest": SHA,
        "certificate_issued_at_utc": "2026-11-01T00:00:00Z", "certificate_valid_until_utc": CERT_VALID_UNTIL,
        "certified_fingerprint_digest": SHA, "renewal_selection_role": "operational_renewal", "renewal_fingerprint_digest": SHA,
    }


def _seed_clock(env: _Env) -> dict[str, Any]:
    clock = ClockAttestation("clock:sh-01", "2026-11-30T01:00:00.000000Z", 250, "2026-11-30T00:59:50Z", "2026-11-30T01:00:30Z", 30)
    return store_model(env.store, env.signer, clock, signed=True)[0].to_dict()




@dataclass(frozen=True)
class _ReportKit:
    prov_loc: ArtifactLocator
    alg: AlgorithmProvenanceIdentity


def _report_kit(env: _Env) -> _ReportKit:
    prov, prov_loc = put_git_prov(env.store, env.signer, "aiconnai/smart-ads", "b" * 40, "src/smart_ads/analytics/reporting.py", b"# render")
    alg = AlgorithmProvenanceIdentity(
        "algorithm:report-renderer-v1", "1.0.0", prov_loc, prov.repository, prov.commit_sha, prov.path, prov.git_blob_oid,
        prov.file_content_sha256, "cpython-3.12", REPORT_EXECUTION_SCHEMA,
    )
    return _ReportKit(prov_loc, alg)


def _seed_lineage(env: _Env, tag: str, ev_loc: ArtifactLocator) -> tuple[ArtifactLocator, str]:
    """One seq-1 `GenerationManifest` carrying ``ev_loc`` under a real `DatasetSnapshot` head."""
    gm_loc = env.put(GenerationManifest(
        RUN, f"gen:{tag}", _PK, None, _CREATED, 0, SHA, dummy_locator("smart_ads/private_registry_snapshot/v1", "reg"),
        dummy_locator("smart_ads/curation_execution/v1", tag), dummy_locator("smart_ads/dataset_catalog/v1", "cat"),
        (ev_loc,), (ParquetObjectLocator(_PK, SHA, 8),),
    ))
    snap, snap_loc = sign_model(env.store, env.signer, DatasetSnapshot(
        f"snapshot:{tag}", 1, dummy_locator("smart_ads/dataset_catalog/v1", "cat"),
        dummy_locator("smart_ads/dataset_catalog_cut_receipt/v1", "cut"), _CREATED, (ActivePartitionHead(_PK, 1, gm_loc),),
    ))
    return snap_loc, snap.snapshot_digest


def _seed_report(
    env: _Env, kit: _ReportKit, tag: str, read: tuple[ArtifactLocator, ArtifactLocator], executed: str, window_end: str,
) -> ArtifactLocator:
    ev_loc, proof_loc = read
    snap_loc, snap_digest = _seed_lineage(env, tag, ev_loc)
    attested = (AttestedCertificationInput(CertificationInput(DerivedCertificationStatus.VERIFIED, "phase1_7b_base"), True),)
    rep_in = CanonicalReportInput(
        snap_digest, SHA, f"{window_end}T12:00:00.000000Z", window_end, "result:metrics",
        dummy_locator("smart_ads/expected_resource_inventory/v1", "inv"), dummy_locator("smart_ads/curation_execution/v1", tag),
        (), attested, (), DerivedCertificationStatus.VERIFIED, False,
    )
    return env.put(ReportExecution(
        f"report:{tag}", RUN, snap_loc, dummy_locator("smart_ads/analysis_replay_input_bundle/v1", tag),
        dummy_locator("smart_ads/analysis_execution/v1", tag), dummy_locator("smart_ads/analysis_policy/v1", "pol"), (),
        (dummy_locator("smart_ads/certification_record/v1", tag),), (ev_loc,), (proof_loc,), kit.prov_loc, kit.alg, rep_in,
        render_canonical_report_result(rep_in, ()), executed, integrity=pr5._UNSIGNED,
    ))


def _seed_read(env: _Env, base: tuple[Any, ...], tag: str, metric_date: str) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Real signed `OperationalReadEvidence` chain (admission, result, 5-record effect proof); returns (evidence, proof)."""
    prereqs, reg_loc, driver_loc, clock_loc = base
    ev_loc, _ = _store_op_read(
        env.store, env.signer, RUN, prereqs, reg_loc, driver_loc, clock_loc, metric_date=metric_date, tag=tag,
        clicks_val="10", collected_at="2026-11-11T03:02:00.000000Z", signed=True,
    )
    raw = loads_strict_json(env.store.get_bytes(ev_loc.object_ref))
    return ev_loc, OperationalReadEvidence.from_dict(raw, require_signed=True).effect_proof_locator


def _seed_profile(env: _Env, prereqs: Any) -> tuple[ArtifactLocator, ArtifactLocator]:
    days = [_FIRST_MONDAY + datetime.timedelta(days=i) for i in range(28)]
    calendar = BusinessCalendar(
        "cal-s13", "America/Sao_Paulo", "2026-11-02", "2026-11-29", tuple(d.isoformat() for d in days if d.weekday() < 5),
        tuple(d.isoformat() for d in days if d.weekday() >= 5), True,
    )
    cal_loc = env.put(calendar)
    profile = AcceptanceProfile(
        "profile-s13", RUN, cal_loc, cal_loc.content_digest, "America/Sao_Paulo", ACCEPTANCE_METRIC_SET, SHA, (OPERATOR,),
        prereqs.live_certification_head_locator, 1, SHA, "2026-11-01T00:00:00.000000Z", "2026-12-31T00:00:00.000000Z",
    )
    return env.put(profile), cal_loc


def _token_common(tag: str, ctx: tuple[ArtifactLocator, ArtifactLocator, Any], decided: str) -> dict[str, Any]:
    profile_loc, cal_loc, prereqs = ctx
    return {
        "token_id": f"token-{tag}", "migration_run_context_locator": RUN, "acceptance_profile_locator": profile_loc,
        "business_calendar_locator": cal_loc, "live_certification_head_locator": prereqs.live_certification_head_locator,
        "live_certification_head_epoch": 1, "certified_fingerprint_digest": SHA, "operator_principal_ref": OPERATOR,
        "decided_at_utc": decided, "integrity": pr5._UNSIGNED,
    }


def _read_fields(read: tuple[ArtifactLocator, ArtifactLocator]) -> dict[str, Any]:
    return {
        "operational_read_evidence_locators": (read[0],), "operational_read_effect_proof_locators": (read[1],),
        "operational_read_effect_proof_set_digest": operational_read_effect_proof_set_digest((read[1],)),
    }


def _seed_daily(
    env: _Env, base: tuple[Any, ...], kit: _ReportKit, ctx: tuple[Any, ...], release_loc: ArtifactLocator,
) -> list[ArtifactLocator]:
    locs: list[ArtifactLocator] = []
    for idx in range(5):
        day = (_FIRST_MONDAY + datetime.timedelta(days=idx)).isoformat()
        tag = f"d{idx}"
        read = _seed_read(env, base, tag, day)
        report = _seed_report(env, kit, tag, read, f"{day}T22:00:00Z", day)
        parity = env.put(_parity_at(pr5._build_seam_stack()[2], release_loc, f"{day}T21:00:00.000000Z"))
        token = DailyAcceptanceToken(
            **_token_common(tag, ctx, f"{day}T23:30:00.000000Z"), **_read_fields(read), business_date=day,
            report_execution_locator=report, reconciliation_locator=parity, operator_decision="accepted",
            predecessor_daily_token_locator=locs[-1] if locs else None,
        )
        locs.append(env.put(token))
    return locs


def _seed_weekly(env: _Env, base: tuple[Any, ...], kit: _ReportKit, ctx: tuple[Any, ...]) -> list[ArtifactLocator]:
    locs: list[ArtifactLocator] = []
    for idx in range(4):
        start = _FIRST_MONDAY + datetime.timedelta(days=7 * idx)
        end = (start + datetime.timedelta(days=6)).isoformat()
        tag = f"w{idx}"
        read = _seed_read(env, base, tag, end)
        report = _seed_report(env, kit, tag, read, f"{end}T20:00:00Z", end)
        token = WeeklyAcceptanceToken(
            **_token_common(tag, ctx, f"{end}T22:00:00.000000Z"), **_read_fields(read), week_start_date=start.isoformat(),
            week_end_date=end, draft_report_evidence_locator=report, operational_decision="accepted",
            predecessor_weekly_token_locator=locs[-1] if locs else None,
        )
        locs.append(env.put(token))
    return locs


def _unions(
    store: FilesystemCellObjectStore, tokens: list[ArtifactLocator],
) -> tuple[tuple[ArtifactLocator, ...], tuple[ArtifactLocator, ...]]:
    evidence: dict[bytes, ArtifactLocator] = {}
    proofs: dict[bytes, ArtifactLocator] = {}
    for loc in tokens:
        raw = loads_strict_json(store.get_bytes(loc.object_ref))
        for key, bucket in (("operational_read_evidence_locators", evidence), ("operational_read_effect_proof_locators", proofs)):
            for item in raw[key]:
                parsed = ArtifactLocator.from_dict(item)
                bucket[canonicalize_jcs(parsed.to_dict())] = parsed
    return (
        sort_artifact_locators(evidence.values(), allow_empty=False, field_name="evidence"),
        sort_artifact_locators(proofs.values(), allow_empty=False, field_name="proofs"),
    )


def _seed_proof_set_and_record(
    env: _Env, ctx: tuple[Any, ...], act_loc: ArtifactLocator, proof_loc: ArtifactLocator,
    daily: list[ArtifactLocator], weekly: list[ArtifactLocator],
) -> tuple[ArtifactLocator, ArtifactLocator]:
    profile_loc, cal_loc, prereqs = ctx
    evidence, proofs = _unions(env.store, [*daily, *weekly])
    ev_digest = jcs_sha256([loc.to_dict() for loc in evidence])
    pf_digest = jcs_sha256([loc.to_dict() for loc in proofs])
    head = prereqs.live_certification_head_locator
    ps_loc = env.put(OperationalReadProofSet(
        "proofset-s13", RUN, profile_loc, head, 1, SHA, evidence, ev_digest, proofs, pf_digest, ASSEMBLED, pr5._UNSIGNED,
    ))
    record = ShadowAcceptanceRecord(
        "acceptance-s13", RUN, profile_loc, cal_loc, proof_loc, act_loc, head, 1, SHA, tuple(daily), tuple(weekly), ps_loc,
        ev_digest, pf_digest, ACCEPTED, pr5._UNSIGNED,
    )
    return ps_loc, env.put(record)


def seed_s13_world(
    tmp: Path, *, make_signer: Callable[..., dict[str, Any]] = make_ed25519_signer
) -> S13World:
    """Seed a signed `FilesystemCellObjectStore` holding a complete, causally ordered shadow-mode acceptance world."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    signer = make_signer(tmp / "keys", store, issued_at_utc="2026-09-01T00:00:00Z")
    other = make_ed25519_signer(tmp / "other_keys", FilesystemCellObjectStore(tmp / "other_store"), name="other")
    env = _Env(store, signer)
    _, release, parity = pr5._build_seam_stack()
    base = _build_prereqs_and_registry(store, signer, RUN, signed=True)
    prereqs = base[0]
    locs = _seed_consumer(env, release, parity)
    activation = _activation(locs, prereqs)
    act_loc = env.put(activation)
    proof_loc = _seed_effect_chain(env, activation, act_loc)
    profile_loc, cal_loc = _seed_profile(env, prereqs)
    ctx = (profile_loc, cal_loc, prereqs)
    kit = _report_kit(env)
    daily = _seed_daily(env, base, kit, ctx, locs["release"])
    weekly = _seed_weekly(env, base, kit, ctx)
    ps_loc, record_loc = _seed_proof_set_and_record(env, ctx, act_loc, proof_loc, daily, weekly)
    head = prereqs.live_certification_head_locator
    return S13World(
        root, signer, str(other["pubkey_b64"]), act_loc, proof_loc, _seed_clock(env), _resolved_state(activation, prereqs), head,
        store.get_bytes(head.object_ref), prereqs.live_certification_certificate_locator, locs["release"], locs["parity"],
        tuple(daily), tuple(weekly), profile_loc, ps_loc, record_loc,
    )


def forge_duplicate_report_daily_tokens(world: S13World, root_copy: Path) -> list[dict[str, Any]]:
    """In a store copy, re-sign daily tokens 3 and 4 so token 3 reuses token 2's report; returns the 5 token locators."""
    store = FilesystemCellObjectStore(root_copy)
    env = _Env(store, world.signer)
    raws = [loads_strict_json(store.get_bytes(loc.object_ref)) for loc in world.daily]
    models = [DailyAcceptanceToken.from_dict(raw, require_signed=True) for raw in raws]
    forged3 = replace(models[3], report_execution_locator=models[2].report_execution_locator, integrity=pr5._UNSIGNED)
    loc3 = env.put(forged3)
    loc4 = env.put(replace(models[4], predecessor_daily_token_locator=loc3, integrity=pr5._UNSIGNED))
    return [loc.to_dict() for loc in (*world.daily[:3], loc3, loc4)]


def copy_store(world: S13World, dest: Path) -> Path:
    shutil.copytree(world.root, dest)
    return dest
