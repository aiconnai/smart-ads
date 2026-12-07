"""Unit tests for strict S17 legacy surface enumeration, snapshot, readback, and inventory verifiers."""
from __future__ import annotations

from dataclasses import replace
import inspect
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application import legacy_surface_verification as lsv
from smart_ads.application.legacy_surface_verification import (
    S17_RETIREMENT_ROLE_KEYS,
    S17StrictProfile,
    VerifiedLegacyDeploymentReadback,
    VerifiedLegacyDeploymentStateSnapshot,
    VerifiedLegacyReadEndpointInventory,
    VerifiedLegacySurfaceEnumerationContract,
    verify_legacy_deployment_readback,
    verify_legacy_deployment_state_snapshot,
    verify_legacy_read_endpoint_inventory,
    verify_legacy_surface_enumeration_contract,
    verify_reenumeration_equal,
)
from smart_ads.contracts.effects import sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.legacy_deployment import (
    LegacyDeploymentReadback,
    LegacyDeploymentStateSnapshot,
    LegacySurfaceEnumerationContract,
    compute_deployment_source_set_digest,
)
from smart_ads.contracts.legacy_inventory import PRESERVED_WRITE_CLASSES, LegacyReadEndpointInventory
from smart_ads.contracts.migration_completion import MigrationCompletionRecord
from smart_ads.contracts.retirement import RETIREMENT_ACTION
from smart_ads.contracts.seam import GitReleaseIdentity
from tests.contract._s14_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.unit._s16_readiness_fixtures import _strip
from tests.unit._s17_world_fixtures import (
    FakeLegacySurfaceEnumerator,
    S17World,
    _expect_eq,
    _iso_us,
    _raises_closed,
    build_s17_world,
)


@pytest.fixture(scope="module")
def s17_surf_world(tmp_path_factory: pytest.TempPathFactory) -> S17World:
    return build_s17_world(tmp_path_factory.mktemp("s17_surf"), include_buckets=False, include_completion=False)


def test_strict_signatures_no_opt_out() -> None:
    targets = (
        S17StrictProfile,
        verify_legacy_surface_enumeration_contract,
        verify_legacy_deployment_state_snapshot,
        verify_legacy_deployment_readback,
        verify_legacy_read_endpoint_inventory,
        verify_reenumeration_equal,
    )
    for target in targets:
        params = set(inspect.signature(target).parameters)
        _expect("require_signed" not in params, f"{target.__name__} must not expose require_signed")
        _expect("allow_unpinned" not in params, f"{target.__name__} must not expose allow_unpinned")


def test_profile_strictness_rejections(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    no_enum = type("_NoEnum", (), {
        "put_bytes": w.store.put_bytes, "get_bytes": w.store.get_bytes,
        "has_object": w.store.has_object, "put_json_artifact": w.store.put_json_artifact,
        "get_json_artifact": w.store.get_json_artifact,
    })()
    _raises_closed("EnumerableCellObjectStorePort", lambda: w.make_profile(store=no_enum))
    _raises_closed("P1SignatureVerifierPort", lambda: w.make_profile(signature_verifier=None))
    _raises_closed("LegacySurfaceEnumeratorPort", lambda: w.make_profile(surface_enumerator="bad"))
    _raises_closed("ConsumerRoutingAnalyzerPort", lambda: w.make_profile(routing_analyzer="bad"))

    colliding = {r: w.keys[r].key_id for r in S17_RETIREMENT_ROLE_KEYS}
    colliding["retirement_executor"] = w.keys["cutover_executor"].key_id
    _raises_closed("disjoint", lambda: w.make_profile(retirement_role_key_ids=colliding))

    dup_s17 = {r: w.keys[r].key_id for r in S17_RETIREMENT_ROLE_KEYS}
    dup_s17["retirement_verifier"] = dup_s17["retirement_executor"]
    _raises_closed("pairwise distinct", lambda: w.make_profile(retirement_role_key_ids=dup_s17))

    bad_head = ArtifactLocator.from_digest(MigrationCompletionRecord.SCHEMA, "sha256:" + "1" * 64)
    _raises_closed("artifact_type", lambda: w.make_profile(stabilization_retention_root_set_head_locator=bad_head))


def test_enumeration_contract_positive_and_adversarial(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    prof = w.make_profile()
    ver = verify_legacy_surface_enumeration_contract(
        w.enum_contract_loc, profile=prof, reference_time_utc=_iso_us(w.t_comp_us),
    )
    _expect(isinstance(ver, VerifiedLegacySurfaceEnumerationContract), "expected VerifiedLegacySurfaceEnumerationContract")
    _expect_eq(ver.contract_locator, w.enum_contract_loc)

    _raises_closed(
        "outside [issued_at_utc, valid_until_utc)",
        lambda: verify_legacy_surface_enumeration_contract(
            w.enum_contract_loc, profile=prof, reference_time_utc=ver.contract.valid_until_utc,
        ),
    )
    _raises_closed(
        "outside [issued_at_utc, valid_until_utc)",
        lambda: verify_legacy_surface_enumeration_contract(
            w.enum_contract_loc, profile=prof, reference_time_utc="2020-01-01T00:00:00Z",
        ),
    )
    bad_sig = w.sign_put(w.store.get_json_artifact(w.enum_contract_loc), "clock")
    _raises_closed(
        "legacy_surface_policy_owner",
        lambda: verify_legacy_surface_enumeration_contract(bad_sig, profile=prof),
    )


def test_deployment_state_snapshot_positive_and_adversarial(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    prof = w.make_profile()
    ver = verify_legacy_deployment_state_snapshot(
        w.snap_loc, profile=prof, stabilization_completion_locator=w.up.comp_loc,
    )
    _expect(isinstance(ver, VerifiedLegacyDeploymentStateSnapshot), "expected VerifiedLegacyDeploymentStateSnapshot")
    _expect_eq(ver.snapshot_locator, w.snap_loc)

    snap_doc = _strip(w.store.get_json_artifact(w.snap_loc))
    stale_clk = w.make_clk("stale-snap", w.t_comp_us + 60_000_000)
    stale_snap = w.sign_put(
        {**snap_doc, "captured_at_utc": _iso_us(w.t_comp_us + 120_000_000), "clock_attestation_locator": stale_clk.to_dict()},
        "legacy_deployment_control_plane",
    )
    _raises_closed("outside authenticated clock interval", lambda: verify_legacy_deployment_state_snapshot(stale_snap, profile=prof))

    early_us = w.t_comp_us - 30_000_000
    early_clk = w.make_clk("early-snap", early_us)
    early_snap = w.sign_put(
        {**snap_doc, "captured_at_utc": _iso_us(early_us), "clock_attestation_locator": early_clk.to_dict()},
        "legacy_deployment_control_plane",
    )
    _raises_closed(
        "precedes stabilization completion",
        lambda: verify_legacy_deployment_state_snapshot(early_snap, profile=prof, stabilization_completion_locator=w.up.comp_loc),
    )

    bad_sig = w.sign_put(snap_doc, "legacy_surface_verifier")
    _raises_closed("legacy_deployment_control_plane", lambda: verify_legacy_deployment_state_snapshot(bad_sig, profile=prof))


def test_deployment_readback_positive_and_identity_mismatch(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    prof = w.make_profile()
    ver = verify_legacy_deployment_readback(
        w.inv_rb_loc, profile=prof, stabilization_completion_locator=w.up.comp_loc,
    )
    _expect(isinstance(ver, VerifiedLegacyDeploymentReadback), "expected VerifiedLegacyDeploymentReadback")
    _expect_eq(ver.readback_locator, w.inv_rb_loc)

    bad_rel = GitReleaseIdentity("mbras-tech/mbras-campaigns", "f" * 40, "e" * 40).to_dict()
    rb_bad_id = w.make_readback(tag="bad-id", ts_us=w.t_boundary_us, deployed_release_identity=bad_rel)
    _raises_closed("deployed_release_identity", lambda: verify_legacy_deployment_readback(rb_bad_id, profile=prof))

    rb_bad_bin = w.make_readback(tag="bad-bin", ts_us=w.t_boundary_us, runtime_binary_digest="sha256:" + "9" * 64)
    _raises_closed("runtime_binary_digest", lambda: verify_legacy_deployment_readback(rb_bad_bin, profile=prof))

    rb_bad_env = w.make_readback(tag="bad-env", ts_us=w.t_boundary_us, environment_ref="env:staging")
    _raises_closed("environment_ref", lambda: verify_legacy_deployment_readback(rb_bad_env, profile=prof))

    rb_bad_sig = w.make_readback(tag="bad-sig", ts_us=w.t_boundary_us, signer="legacy_surface_verifier")
    _raises_closed("legacy_deployment_surface_verifier", lambda: verify_legacy_deployment_readback(rb_bad_sig, profile=prof))


def test_deployment_readback_replay_and_dag_acyclicity(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    tampered_ops = w.operations[:-1]
    bad_enum = FakeLegacySurfaceEnumerator(w.sources, w.operations, tamper_ops=tampered_ops)
    _raises_closed(
        "replayed surface enumeration diverges",
        lambda: verify_legacy_deployment_readback(w.inv_rb_loc, profile=w.make_profile(surface_enumerator=bad_enum)),
    )

    desc_loc = ArtifactLocator.from_digest(LegacyReadEndpointInventory.SCHEMA, "sha256:" + "1" * 64)
    seam_con = _strip(w.store.get_json_artifact(w.up.seam_contract_loc))
    poison_con = w.sign_put({**seam_con, "descendant_ref": desc_loc.to_dict()}, "upstream")
    poison_sources = sort_artifact_locators((*w.sources, poison_con), field_name="poison_sources")
    poison_rb = w.make_readback(tag="desc", ts_us=w.t_boundary_us, sources=poison_sources)
    p_enum = FakeLegacySurfaceEnumerator(poison_sources, w.operations)
    _raises_closed(
        "S17 descendant schema",
        lambda: verify_legacy_deployment_readback(poison_rb, profile=w.make_profile(surface_enumerator=p_enum)),
    )

    ret_con = w.sign_put({**seam_con, "action": RETIREMENT_ACTION}, "upstream")
    ret_sources = sort_artifact_locators((*w.sources, ret_con), field_name="ret_sources")
    ret_rb = w.make_readback(tag="ret-pred", ts_us=w.t_boundary_us, sources=ret_sources)
    r_enum = FakeLegacySurfaceEnumerator(ret_sources, w.operations)
    _raises_closed(
        "retirement effect artifact forbidden",
        lambda: verify_legacy_deployment_readback(ret_rb, profile=w.make_profile(surface_enumerator=r_enum)),
    )

    _raises_closed(
        "cycle detected",
        lambda: lsv._check_predecessor_acyclic(
            w.make_profile(), w.snap_loc, readback_key=b"rb",
            visiting={lsv.canonicalize_jcs(w.snap_loc.to_dict())}, visited=set(), label="cycle",
        ),
    )


def test_read_endpoint_inventory_positive_and_adversarial(s17_surf_world: S17World) -> None:
    w = s17_surf_world.clone()
    prof = w.make_profile()
    ver = verify_legacy_read_endpoint_inventory(
        w.inv_loc, profile=prof, stabilization_completion_locator=w.up.comp_loc,
    )
    _expect(isinstance(ver, VerifiedLegacyReadEndpointInventory), "expected VerifiedLegacyReadEndpointInventory")
    _expect_eq(ver.retired_read_operation_ids, w.retired_ids)
    _expect_eq(len(ver.preserved_write_operation_ids), len(PRESERVED_WRITE_CLASSES))
    inv_classes = {op.preserved_class for op in ver.inventory.classified_operations if op.preserved_class is not None}
    _expect_eq(inv_classes, set(PRESERVED_WRITE_CLASSES))

    inv_model = LegacyReadEndpointInventory.from_dict(w.store.get_json_artifact(w.inv_loc), require_signed=True)
    rb_model = LegacyDeploymentReadback.from_dict(w.store.get_json_artifact(w.inv_rb_loc), require_signed=True)
    verify_reenumeration_equal(inv_model, rb_model)

    flipped_ops = (replace(w.operations[0], effective_deployment_state="active"), *w.operations[1:])
    flipped_rb_loc = w.make_readback(tag="flip", ts_us=w.t_boundary_us, ops=flipped_ops)
    flipped_rb = LegacyDeploymentReadback.from_dict(w.store.get_json_artifact(flipped_rb_loc), require_signed=True)
    _raises_closed("inactive_evidence_locator", lambda: verify_reenumeration_equal(inv_model, flipped_rb))

    inv_doc = _strip(w.store.get_json_artifact(w.inv_loc))
    f_enum = FakeLegacySurfaceEnumerator(w.sources, flipped_ops)
    bad_inv_ev = w.sign_put(
        {**inv_doc, "legacy_deployment_readback_locator": flipped_rb_loc.to_dict(), "legacy_deployment_readback_digest": flipped_rb_loc.content_digest},
        "legacy_surface_verifier",
    )
    _raises_closed(
        "inactive_evidence_locator",
        lambda: verify_legacy_read_endpoint_inventory(bad_inv_ev, profile=w.make_profile(surface_enumerator=f_enum)),
    )

    bad_sha = w.sign_put({**inv_doc, "release_commit_sha": "0" * 40}, "legacy_surface_verifier")
    _raises_closed("release_commit_sha", lambda: verify_legacy_read_endpoint_inventory(bad_sha, profile=prof))

    bad_sig = w.sign_put(inv_doc, "legacy_deployment_surface_verifier")
    _raises_closed("legacy_surface_verifier", lambda: verify_legacy_read_endpoint_inventory(bad_sig, profile=prof))
