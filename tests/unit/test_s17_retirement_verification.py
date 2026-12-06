"""Unit tests for strict S17 retirement effect, 168-hour bucket, and verification record verifiers."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import astuple
import inspect
from typing import Any

import pytest

from smart_ads.application.legacy_surface_verification import verify_legacy_deployment_readback
from smart_ads.application.retirement_verification import (
    RETIREMENT_BUCKET_COUNT,
    VerifiedRetirementEffect,
    VerifiedRetirementHourBucket,
    VerifiedRetirementVerification,
    verify_retirement_effect,
    verify_retirement_hour_bucket,
    verify_retirement_verification_record,
)
from smart_ads.contracts.effects import sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.legacy_deployment import EffectiveOperation
from tests.contract._s14_instances import _expect
from tests.unit._s16_readiness_fixtures import _strip, make_completion_retention_head
from tests.unit._s17_world_fixtures import S17World, _expect_eq, _iso_us, _pair, _raises_closed, build_s17_world

# Boundary -> (`_rewire_ret_effect` argument, member prefix) that points the effect at a replacement readback.
_BOUNDARIES: Mapping[str, tuple[str, str]] = {
    "target": ("subj_patch", "pre_effect_legacy_deployment_readback"),
    "reservation": ("res_patch", "reservation_boundary_readback"),
    "pre_effect": ("res_patch", "pre_effect_boundary_readback"),
}


@pytest.fixture(scope="module")
def s17_ret_world(tmp_path_factory: pytest.TempPathFactory) -> S17World:
    return build_s17_world(tmp_path_factory.mktemp("s17_ret"), include_buckets=True, include_completion=False)


def _rewire_ret_effect(
    w: S17World, *, preds: tuple[ArtifactLocator, ...] | None = None,
    auth_patch: Mapping[str, Any] | None = None, resv_patch: Mapping[str, Any] | None = None,
    exec_patch: Mapping[str, Any] | None = None, res_patch: Mapping[str, Any] | None = None,
    subj_patch: Mapping[str, Any] | None = None,
) -> ArtifactLocator:
    old_auth = _strip(w.store.get_json_artifact(w.ret_auth_loc))
    old_resv = _strip(w.store.get_json_artifact(w.ret_resv_loc))
    old_exec = _strip(w.store.get_json_artifact(w.ret_exec_loc))
    old_cons = _strip(w.store.get_json_artifact(w.ret_cons_loc))
    old_proof = _strip(w.store.get_json_artifact(w.ret_proof_loc))
    old_res = _strip(w.store.get_json_artifact(w.ret_res_loc))
    subj = {**old_auth["subject"], **(dict(subj_patch) if subj_patch else {})}
    res_loc = w.sign_put({**old_res, **(dict(res_patch) if res_patch else {})}, "retirement_executor") if res_patch else w.ret_res_loc
    pred_list = old_auth["predecessor_locators"] if preds is None else [p.to_dict() for p in sort_artifact_locators(preds, allow_empty=True, field_name="p")]
    auth_loc = w.sign_put({**old_auth, "subject": subj, "predecessor_locators": pred_list, **(dict(auth_patch) if auth_patch else {})}, "retirement_authorizer")
    resv_loc = w.sign_put({**old_resv, "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "subject": subj, **(dict(resv_patch) if resv_patch else {})}, "reservation_service")
    exec_loc = w.sign_put({**old_exec, "authorization_locator": auth_loc.to_dict(), "reservation_locator": resv_loc.to_dict(), "subject": subj, "action_result_locator": res_loc.to_dict(), **(dict(exec_patch) if exec_patch else {})}, "retirement_executor")
    cons_loc = w.sign_put({**old_cons, "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "reservation_locator": resv_loc.to_dict(), "execution_locator": exec_loc.to_dict()}, "consumption_ledger")
    return w.sign_put({**old_proof, "authorization_locator": auth_loc.to_dict(), "reservation_locator": resv_loc.to_dict(), "execution_locator": exec_loc.to_dict(), "consumption_locator": cons_loc.to_dict(), "action_result_locator": res_loc.to_dict()}, "readiness_builder")


def _rewire_boundary(w: S17World, boundary: str, rb_loc: ArtifactLocator) -> ArtifactLocator:
    argument, prefix = _BOUNDARIES[boundary]
    return _rewire_ret_effect(w, **{argument: _pair(prefix, rb_loc)})


def test_retirement_signatures_no_opt_out() -> None:
    for fn in (verify_retirement_effect, verify_retirement_hour_bucket, verify_retirement_verification_record):
        params = set(inspect.signature(fn).parameters)
        _expect("require_signed" not in params, f"{fn.__name__} must not expose require_signed")
        _expect("allow_unpinned" not in params, f"{fn.__name__} must not expose allow_unpinned")


def test_retirement_positive_effect_bucket_and_record(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    prof = w.make_profile()
    eff = verify_retirement_effect(w.ret_proof_loc, profile=prof)
    _expect(isinstance(eff, VerifiedRetirementEffect), "expected VerifiedRetirementEffect")
    _expect_eq(eff.result_locator, w.ret_res_loc)
    boundary_locs = tuple(rb.readback_locator for rb in (eff.target_readback, eff.reservation_readback, eff.pre_effect_readback))
    _expect_eq(boundary_locs, (w.target_rb_loc, w.resv_rb_loc, w.pre_rb_loc))
    _expect_eq(len(set(boundary_locs)), 3, "boundary readbacks must be three distinct artifacts")
    instants = astuple(w.at)
    _expect(all(a < b for a, b in zip(instants, instants[1:])), f"seeded instants must strictly increase: {instants}")

    bkt =verify_retirement_hour_bucket(w.bucket_locs[0], profile=prof, retirement_effect_proof_locator=w.ret_proof_loc)
    _expect(isinstance(bkt, VerifiedRetirementHourBucket), "expected VerifiedRetirementHourBucket")
    _expect(bkt.slo_ok is True, "bucket slo_ok must be True")

    ver = verify_retirement_verification_record(w.ret_ver_loc, profile=prof)
    _expect(isinstance(ver, VerifiedRetirementVerification), "expected VerifiedRetirementVerification")
    _expect_eq(ver.bucket_count_verified, RETIREMENT_BUCKET_COUNT)


def test_r4_1_predecessor_and_head_attacks(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    prof = w.make_profile()

    ep_no_head = _rewire_ret_effect(w, preds=(w.up.comp_loc,))
    _raises_closed("R4-1", lambda: verify_retirement_effect(ep_no_head, profile=prof))

    ep_no_comp = _rewire_ret_effect(w, preds=(w.up.ret_head_loc,))
    _raises_closed("R4-1", lambda: verify_retirement_effect(ep_no_comp, profile=prof))

    bad_head = w.sign_put(w.store.get_json_artifact(w.up.ret_head_loc), "clock")
    ep_bad_head = _rewire_ret_effect(w, preds=(w.up.comp_loc, bad_head))
    _raises_closed("retention_root_set_service", lambda: verify_retirement_effect(ep_bad_head, profile=w.make_profile(stabilization_retention_root_set_head_locator=bad_head)))

    late_iso = _iso_us(w.t_boundary_us + 30_000_000)
    late_head, _ = make_completion_retention_head(
        w.store, w.sign_put, w.keys, w.reg_loc, cell_ref="cell:late-r4", run_loc=w.up.run_loc,
        comp_loc=w.up.comp_loc, issued_at_utc=late_iso, tag="late-r4",
    )
    ep_late = _rewire_ret_effect(w, preds=(w.up.comp_loc, late_head))
    _raises_closed(
        "precedes stabilization_retention_root_set_head.issued_at_utc",
        lambda: verify_retirement_effect(ep_late, profile=w.make_profile(stabilization_retention_root_set_head_locator=late_head)),
    )


def _nth_call_enum(
    sources: tuple[ArtifactLocator, ...], base_ops: tuple[EffectiveOperation, ...],
    alt_ops: tuple[EffectiveOperation, ...], *, on_call: int,
) -> Any:
    calls = {"n": 0}

    def _enumerate(*, snapshot_locator: ArtifactLocator, enumeration_contract_locator: ArtifactLocator, deployment_source_locators: tuple[ArtifactLocator, ...]) -> tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]:
        _ = snapshot_locator, enumeration_contract_locator, deployment_source_locators
        calls["n"] += 1
        return sources, alt_ops if calls["n"] == on_call else base_ops

    return type("_NthEnum", (), {"enumerate_legacy_surface": staticmethod(_enumerate)})()


def test_three_boundary_drift_and_changed_ids(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    extra_op = EffectiveOperation("op:zzz-extra", "http_read", "http", "GET", "/legacy/v1/extra", (w.up.ff_loc,), "active")
    drift_ops = (*w.operations, extra_op)
    # Enumerator call 1 replays the inventory readback; calls 2-4 replay target, reservation, and pre-effect.
    for boundary, ts_us, ops, on_call in (
        ("target", w.at.target_rb_us, drift_ops, 2),
        ("reservation", w.at.resv_rb_us, drift_ops, 3),
        ("pre_effect", w.at.pre_rb_us, w.operations[:-1], 4),
    ):
        rb_drift = w.make_readback(tag=f"drift-{on_call}", ts_us=ts_us, ops=ops)
        proof_loc = _rewire_boundary(w, boundary, rb_drift)
        prof = w.make_profile(surface_enumerator=_nth_call_enum(w.sources, w.operations, ops, on_call=on_call))
        _raises_closed(
            f"classified_operations: expected {len(ops)} operations, got {len(w.operations)}",
            lambda p=proof_loc, q=prof: verify_retirement_effect(p, profile=q),
        )

    ep_bad_a = _rewire_ret_effect(w, res_patch={"actual_changed_operation_ids": [w.retired_ids[0]]})
    _raises_closed("actual_changed_operation_ids", lambda: verify_retirement_effect(ep_bad_a, profile=w.make_profile()))


def test_monotonic_chronology_inversions(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    prof = w.make_profile()

    resv_after_pre = "reservation_readback.captured_at_utc > pre_effect_readback.captured_at_utc"
    for boundary, tag, ts_us, edge in (
        ("reservation", "late-resv", w.at.pre_rb_us + 10_000_000, resv_after_pre),
        ("pre_effect", "early-pre", w.at.resv_rb_us - 5_000_000, resv_after_pre),
        ("target", "late-target", w.at.auth_us + 5_000_000, "target_readback.captured_at_utc > authorization.issued_at_utc"),
    ):
        proof_loc = _rewire_boundary(w, boundary, w.make_readback(tag=tag, ts_us=ts_us))
        _raises_closed(f"chronology violated ({edge})", lambda p=proof_loc: verify_retirement_effect(p, profile=prof))

    ep_inv_auth = _rewire_ret_effect(w, auth_patch={"issued_at_utc": _iso_us(w.at.reserved_us + 1_000_000)})
    _raises_closed("causal chronology or authorization expiry violated", lambda: verify_retirement_effect(ep_inv_auth, profile=prof))

    ep_inv_exec = _rewire_ret_effect(w, exec_patch={"executed_at_utc": _iso_us(w.at.result_done_us)})
    _raises_closed("post-result execution/consumption/proof chronology violated", lambda: verify_retirement_effect(ep_inv_exec, profile=prof))


def test_boundary_readbacks_bound_to_inventory_capture(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()

    # Control: a fresh snapshot with unchanged identity passes although its source-set digest differs.
    rb_ok, enum_ok = w.make_resnapshot_readback(tag="resnap-ok", ts_us=w.at.pre_rb_us)
    eff = verify_retirement_effect(_rewire_boundary(w, "pre_effect", rb_ok), profile=w.make_profile(surface_enumerator=enum_ok))
    _expect_eq(eff.pre_effect_readback.readback_locator, rb_ok)

    alt_contract = w.sign_put(
        {**_strip(w.store.get_json_artifact(w.enum_contract_loc)), "enumeration_contract_id": "enum-contract:s17-02"},
        "legacy_surface_policy_owner",
    )
    algo_rb = w.make_readback(tag="m1-algo", ts_us=w.at.resv_rb_us, capture_algorithm_digest="sha256:" + "5" * 64)
    contract_rb = w.make_readback(tag="m1-contract", ts_us=w.at.target_rb_us, legacy_surface_enumeration_contract_locator=alt_contract.to_dict())
    default_enum = w.surface_enumerator
    for boundary, field, (rb_loc, enum) in (
        ("pre_effect", "runtime_binary_digest", w.make_resnapshot_readback(tag="m1-bin", ts_us=w.at.pre_rb_us, runtime_binary_digest="sha256:" + "9" * 64)),
        ("reservation", "environment_ref", w.make_resnapshot_readback(tag="m1-env", ts_us=w.at.resv_rb_us, environment_ref="env:staging")),
        ("target", "cell_ref", w.make_resnapshot_readback(tag="m1-cell", ts_us=w.at.target_rb_us, cell_ref="cell:other")),
        ("reservation", "capture_algorithm_digest", (algo_rb, default_enum)),
        ("target", "legacy_surface_enumeration_contract_locator", (contract_rb, default_enum)),
    ):
        prof = w.make_profile(surface_enumerator=enum)
        # Valid on its own (signature, locator digest, snapshot binding, replay): only the inventory binding differs.
        verify_legacy_deployment_readback(rb_loc, profile=prof, stabilization_completion_locator=w.up.comp_loc)
        proof_loc = _rewire_boundary(w, boundary, rb_loc)
        index = tuple(_BOUNDARIES).index(boundary)
        _raises_closed(
            f"legacy_deployment_readback[{index}].{field}:",
            lambda p=proof_loc, q=prof: verify_retirement_effect(p, profile=q),
        )


def test_record_bucket_order_and_late_evaluation(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    prof = w.make_profile()
    record = _strip(w.store.get_json_artifact(w.ret_ver_loc))
    first, second, *rest = record["bucket_locators"]

    swapped = w.sign_put({**record, "bucket_locators": [second, first, *rest]}, "retirement_verifier")
    _raises_closed(
        "retirement_verification_record.bucket[0].bucket_index",
        lambda: verify_retirement_verification_record(swapped, profile=prof),
    )

    late_us = w.t_cov_end_us + 1_000_000
    late_bucket = w.sign_put(
        {
            **_strip(w.store.get_json_artifact(w.bucket_locs[0])), "evaluated_at_utc": _iso_us(late_us),
            "clock_attestation_locator": w.make_clk("late-bucket", late_us).to_dict(),
        },
        "monitoring_verifier",
    )
    late_record = w.sign_put({**record, "bucket_locators": [late_bucket.to_dict(), second, *rest]}, "retirement_verifier")
    _raises_closed(
        "retirement_verification_record.bucket[0].evaluated_at_utc: later than retirement_verification_record.completed_at_utc",
        lambda: verify_retirement_verification_record(late_record, profile=prof),
    )


def test_bucket_slo_and_heartbeat_failures(s17_ret_world: S17World) -> None:
    w = s17_ret_world.clone()
    prof = w.make_profile()
    base_b = _strip(w.store.get_json_artifact(w.bucket_locs[0]))

    direct_obs = [{"operation_id": w.retired_ids[0], "direct_call_count": 1}, {"operation_id": w.retired_ids[1], "direct_call_count": 0}]
    b_direct = w.sign_put({**base_b, "direct_legacy_read_call_count": 1, "retired_read_call_observations": direct_obs, "retirement_slo_met": False}, "monitoring_verifier")
    _raises_closed("retirement SLO", lambda: verify_retirement_hour_bucket(b_direct, profile=prof, retirement_effect_proof_locator=w.ret_proof_loc))

    b_idle = w.sign_put({**base_b, "gateway_query_count": 0, "retirement_slo_met": False}, "monitoring_verifier")
    _raises_closed("retirement SLO", lambda: verify_retirement_hour_bucket(b_idle, profile=prof, retirement_effect_proof_locator=w.ret_proof_loc))

    stale_clk = w.make_clk("stale-hb", w.t_eff_us + 10_000_000)
    bad_hbs = [{**base_b["monitor_heartbeats"][0], "clock_attestation_locator": stale_clk.to_dict()}, base_b["monitor_heartbeats"][1]]
    b_stale_hb = w.sign_put({**base_b, "monitor_heartbeats": bad_hbs}, "monitoring_verifier")
    _raises_closed("outside authenticated clock interval", lambda: verify_retirement_hour_bucket(b_stale_hb, profile=prof, retirement_effect_proof_locator=w.ret_proof_loc))

    b_bad_sig = w.sign_put(base_b, "retirement_verifier")
    _raises_closed("monitoring_verifier", lambda: verify_retirement_hour_bucket(b_bad_sig, profile=prof, retirement_effect_proof_locator=w.ret_proof_loc))

    b_bad_obs = w.sign_put({**base_b, "retired_read_call_observations": [{"operation_id": w.retired_ids[0], "direct_call_count": 0}]}, "monitoring_verifier")
    _raises_closed("diverge from retired set A", lambda: verify_retirement_hour_bucket(b_bad_obs, profile=prof, retirement_effect_proof_locator=w.ret_proof_loc))


def test_store_scan_unselected_bucket_attack(s17_ret_world: S17World) -> None:
    base_b = _strip(s17_ret_world.store.get_json_artifact(s17_ret_world.bucket_locs[0]))

    w_idle = s17_ret_world.clone()
    w_idle.sign_put({**base_b, "bucket_id": "ret-bkt:unselected-idle", "gateway_query_count": 0, "retirement_slo_met": False}, "monitoring_verifier")
    _raises_closed("retirement SLO", lambda: verify_retirement_verification_record(w_idle.ret_ver_loc, profile=w_idle.make_profile()))  # type: ignore[arg-type]

    w_sig = s17_ret_world.clone()
    w_sig.sign_put({**base_b, "bucket_id": "ret-bkt:unselected-bad-sig"}, "retirement_verifier")
    _raises_closed("monitoring_verifier", lambda: verify_retirement_verification_record(w_sig.ret_ver_loc, profile=w_sig.make_profile()))  # type: ignore[arg-type]

    w_bad_json = s17_ret_world.clone()
    w_bad_json.store.put_bytes(
        b'{"$schema":"smart_ads/retirement_hour_bucket/v1","retirement_execution_result_locator":{"object_ref":"'
        + w_bad_json.ret_res_loc.object_ref.encode("utf-8")
        + b'"},bad}',
    )
    _raises_closed("malformed unselected retirement_hour_bucket JSON", lambda: verify_retirement_verification_record(w_bad_json.ret_ver_loc, profile=w_bad_json.make_profile()))  # type: ignore[arg-type]
