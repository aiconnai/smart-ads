"""Unit tests for strict S17 terminal `migration_completion_record/v1` verification."""
from __future__ import annotations

from collections.abc import Mapping
import inspect
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application.migration_completion_verification import (
    VerifiedMigrationCompletion,
    verify_migration_completion_record,
)
from smart_ads.contracts.jcs import ArtifactLocator
from tests.contract._s14_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.unit._s16_readiness_fixtures import _strip, make_completion_retention_head
from tests.unit._s17_world_fixtures import (
    S17World,
    _expect_eq,
    _iso_us,
    _raises_closed,
    build_s17_world,
)

_S17_TEST_FILES: tuple[Path, ...] = tuple(
    Path(__file__).resolve().parent / name
    for name in (
        "_s17_world_fixtures.py",
        "test_s17_legacy_surface_verification.py",
        "test_s17_retirement_verification.py",
        "test_s17_migration_completion.py",
    )
)


@pytest.fixture(scope="module")
def s17_comp_world(tmp_path_factory: pytest.TempPathFactory) -> S17World:
    return build_s17_world(tmp_path_factory.mktemp("s17_comp"), include_buckets=True, include_completion=True)


def _resign_completion(w: S17World, *, role: str = "completion_authority", **patch: Any) -> ArtifactLocator:
    assert_loc = w.completion_loc
    _expect(assert_loc is not None, "completion_loc must be seeded")
    base = _strip(w.store.get_json_artifact(assert_loc))  # type: ignore[arg-type]
    return w.sign_put({**base, **patch}, role)


def test_migration_completion_signature_no_opt_out() -> None:
    params = set(inspect.signature(verify_migration_completion_record).parameters)
    _expect("require_signed" not in params, "verify_migration_completion_record must not expose require_signed")
    _expect("allow_unpinned" not in params, "verify_migration_completion_record must not expose allow_unpinned")


def test_migration_completion_positive_and_governance_only(s17_comp_world: S17World) -> None:
    w = s17_comp_world.clone()
    before_blobs = dict(w.store._blobs)
    _expect(w.completion_loc is not None, "completion_loc must exist")
    ver = verify_migration_completion_record(w.completion_loc, profile=w.make_profile())  # type: ignore[arg-type]
    _expect(isinstance(ver, VerifiedMigrationCompletion), "expected VerifiedMigrationCompletion")
    _expect(ver.supersession_active is True, "supersession_active must be True")
    _expect_eq(ver.retirement_verification.bucket_count_verified, 168)
    _expect_eq(w.store._blobs, before_blobs, "verification must be pure governance read without store mutation")


def test_completion_r4_1_head_mismatch(s17_comp_world: S17World) -> None:
    w = s17_comp_world.clone()
    alt_head, _ = make_completion_retention_head(
        w.store, w.sign_put, w.keys, w.reg_loc, cell_ref="cell:alt-r4", run_loc=w.up.run_loc,
        comp_loc=w.up.comp_loc, issued_at_utc=w.up.comp_doc["completed_at_utc"], tag="alt-r4",
    )
    bad_comp = _resign_completion(
        w,
        stabilization_retention_root_set_head_locator=alt_head.to_dict(),
        stabilization_retention_root_set_head_digest=alt_head.content_digest,
    )
    _raises_closed("stabilization_retention_root_set_head_locator", lambda: verify_migration_completion_record(bad_comp, profile=w.make_profile()))
    _raises_closed(
        "stabilization_retention_root_set_head_locator",
        lambda: verify_migration_completion_record(w.completion_loc, profile=w.make_profile(stabilization_retention_root_set_head_locator=alt_head)),  # type: ignore[arg-type]
    )


def test_completion_cutover_and_readiness_tampering(s17_comp_world: S17World) -> None:
    w = s17_comp_world.clone()
    prof = w.make_profile()

    for field, swap_loc in (
        ("cutover_authorization_locator", w.ret_auth_loc),
        ("cutover_reservation_locator", w.ret_resv_loc),
        ("cutover_execution_locator", w.ret_exec_loc),
        ("cutover_consumption_locator", w.ret_cons_loc),
        ("cutover_effect_proof_locator", w.ret_proof_loc),
        ("readiness_attestation_effect_proof_locator", w.up.cut_proof_loc),
    ):
        bad_c = _resign_completion(w, **{field: swap_loc.to_dict()})
        _raises_closed(field, lambda c=bad_c: verify_migration_completion_record(c, profile=prof))

    bad_man_dig = _resign_completion(w, readiness_manifest_digest="sha256:" + "0" * 64)
    _raises_closed("readiness_manifest_digest", lambda: verify_migration_completion_record(bad_man_dig, profile=prof))

    alt_man = w.sign_put({**_strip(w.store.get_json_artifact(w.up.man_loc)), "generated_at_utc": "2026-11-12T00:00:00Z"}, "readiness_builder")
    alt_mvr = w.sign_put({**_strip(w.store.get_json_artifact(w.up.mvr_loc)), "validated_at_utc": "2026-11-12T00:00:01Z"}, "readiness_validator")
    alt_att = w.sign_put({**_strip(w.store.get_json_artifact(w.up.att_loc)), "attested_at_utc": "2026-11-12T00:00:02Z"}, "readiness_attestor")
    for field, alt_loc, extra in (
        ("readiness_manifest_locator", alt_man, {}),
        ("manifest_validation_record_locator", alt_mvr, {}),
        ("readiness_attestation_locator", alt_att, {"readiness_attestation_digest": alt_att.content_digest}),
    ):
        bad_r = _resign_completion(w, **{field: alt_loc.to_dict(), **extra})
        _raises_closed(field, lambda c=bad_r: verify_migration_completion_record(c, profile=prof))


def test_completion_retirement_inventory_clock_and_signer_tampering(s17_comp_world: S17World) -> None:
    w = s17_comp_world.clone()
    prof = w.make_profile()
    cut_ef: Mapping[str, Any] = w.store.get_json_artifact(w.up.cut_proof_loc)

    for field, swap_dict in (
        ("retirement_authorization_locator", cut_ef["authorization_locator"]),
        ("retirement_reservation_locator", cut_ef["reservation_locator"]),
        ("retirement_execution_locator", cut_ef["execution_locator"]),
        ("retirement_consumption_locator", cut_ef["consumption_locator"]),
        ("retirement_effect_proof_locator", w.up.cut_proof_loc.to_dict()),
    ):
        bad_q = _resign_completion(w, **{field: swap_dict})
        _raises_closed(field, lambda c=bad_q: verify_migration_completion_record(c, profile=prof))

    alt_res = w.sign_put({**_strip(w.store.get_json_artifact(w.ret_res_loc)), "retirement_result_id": "ret-res:alt"}, "retirement_executor")
    bad_res = _resign_completion(w, retirement_execution_result_locator=alt_res.to_dict(), retirement_execution_result_digest=alt_res.content_digest)
    _raises_closed("retirement_execution_result_locator", lambda: verify_migration_completion_record(bad_res, profile=prof))

    alt_inv = w.sign_put({**_strip(w.store.get_json_artifact(w.inv_loc)), "inventory_id": "inv:alt"}, "legacy_surface_verifier")
    bad_inv = _resign_completion(w, legacy_read_endpoint_inventory_locator=alt_inv.to_dict(), legacy_read_endpoint_inventory_digest=alt_inv.content_digest)
    _raises_closed("legacy_read_endpoint_inventory_locator", lambda: verify_migration_completion_record(bad_inv, profile=prof))

    early_us = w.t_cov_end_us - 1_000_000
    early_clk = w.make_clk("early-comp", early_us)
    early_comp = _resign_completion(w, completed_at_utc=_iso_us(early_us), clock_attestation_locator=early_clk.to_dict())
    _raises_closed("precedes retirement_verification_record.completed_at_utc", lambda: verify_migration_completion_record(early_comp, profile=prof))

    wrong_sig = _resign_completion(w, role="retirement_verifier")
    _raises_closed("completion_authority", lambda: verify_migration_completion_record(wrong_sig, profile=prof))


def test_s17_test_suite_budgets_and_no_asserts() -> None:
    expect_line_budgets(*_S17_TEST_FILES)
    expect_no_asserts(*_S17_TEST_FILES)
