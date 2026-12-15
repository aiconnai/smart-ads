"""Offline Gate 3 draft and Certification7BRecord CLI tests."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import ArtifactLocator, ClosedValidationError, P1Integrity, canonicalize_jcs
from smart_ads.contracts.gate3 import Gate3SelectionReceipt
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA
from tests.unit._bundle_7b_world import build_world
from tools.readiness_ops import (
    build_and_verify_7b_record,
    build_gate3_selection_draft,
    cert7b_main,
)


def _sample_gate3_params() -> dict[str, Any]:
    dig = "sha256:" + "1" * 64
    fp = {
        "selected_meta_api_version": "v21.0",
        "reference_client_identity_digest": "sha256:" + "0" * 64,
        "official_source_locators_digest": dig,
        "candidate_driver_contract_digest": "sha256:" + "4" * 64,
        "canonical_query_digest": "sha256:" + "5" * 64,
        "parser_code_digest": dig,
        "adapter_code_digest": dig,
        "mapping_rules_digest": dig,
        "schema_bundle_digest": dig,
        "resource_mapping_contract_digest": dig,
        "authorized_certification_scope": "scope:campaigns-active",
    }
    ref_client = {
        "client_name": "direct_rest",
        "client_version": "1.0.0",
        "package_or_binary_digest": "sha256:" + "2" * 64,
    }
    fp["reference_client_identity_digest"] = ArtifactLocator.for_canonical_bytes(
        "smart_ads/reference_client_identity/v1", canonicalize_jcs(ref_client)
    ).content_digest
    drv_loc = ArtifactLocator.from_digest("smart_ads/pipeboard_phase1_contract/v1", "sha256:" + "4" * 64).to_dict()
    return {
        "migration_run_context_locator": ArtifactLocator.from_digest("smart_ads/migration_run_context/v1", "sha256:" + "2" * 64).to_dict(),
        "selected_meta_api_version": "v21.0",
        "implementation_kind": "direct_rest",
        "reference_client_identity": ref_client,
        "selection_role": "certification",
        "certification_selection_locator": None,
        "certification_fingerprint": fp,
        "revalidated_at_utc": "2026-11-11T03:00:00Z",
        "valid_until_utc": "2026-11-11T03:15:00Z",
        "freshness_profile_locator": ArtifactLocator.from_digest("smart_ads/gate3_freshness_profile/v1", "sha256:" + "3" * 64).to_dict(),
        "candidate_driver_contract_locator": drv_loc,
        "candidate_driver_contract_digest": drv_loc["content_digest"],
        "canonical_query_digest": "sha256:" + "5" * 64,
        "authorized_certification_scope": "scope:campaigns-active",
        "evidence_packet_locator": ArtifactLocator.from_digest("smart_ads/gate3_evidence_packet/v1", "sha256:" + "6" * 64).to_dict(),
        "supported_versions_observed_digest": "sha256:" + "7" * 64,
    }


def test_cert7b_cli_builds_canonical_19_member_gate3_draft_and_blocks_ancestor_symlinks(tmp_path: Path) -> None:
    params = _sample_gate3_params()
    real_dir = tmp_path / "real" / "sub"
    real_dir.mkdir(parents=True)
    params_path = real_dir / "gate3_params.json"
    out_path = real_dir / "gate3_draft.json"
    params_path.write_bytes(canonicalize_jcs(params))

    assert cert7b_main(["build-gate3-selection", "--params", str(params_path), "--out", str(out_path)]) == 0
    draft = json.loads(out_path.read_text(encoding="utf-8"))
    parsed = Gate3SelectionReceipt.from_dict(draft, require_signed=False)
    assert parsed.selected_meta_api_version == "v21.0"

    assert cert7b_main(["build-gate3-selection", "--params", str(params_path), "--out", str(out_path)]) == 2
    assert cert7b_main(["build-gate3-selection", "--params", str(params_path), "--out", str(real_dir)]) == 2

    # Ancestor symlink traversal (depth >= 2) blocked on both --params and --out
    sym_root = tmp_path / "symdir"
    sym_root.symlink_to(tmp_path / "real")
    assert cert7b_main(["build-gate3-selection", "--params", str(sym_root / "sub" / "gate3_params.json")]) == 2
    assert cert7b_main(["build-gate3-selection", "--params", str(params_path), "--out", str(sym_root / "sub" / "out2.json")]) == 2

    with pytest.raises(ClosedValidationError, match="unexpected \\$schema"):
        build_gate3_selection_draft({**params, "$schema": "smart_ads/gate3_selection_receipt/v99"})
    with pytest.raises(ClosedValidationError, match="forbidden"):
        build_gate3_selection_draft({**params, "Private_Key": "deadbeef"})
    with pytest.raises(ClosedValidationError, match="forbidden"):
        build_gate3_selection_draft({**params, "note": "-----BEGIN RSA PRIVATE KEY-----\n..."})


def test_build_and_verify_7b_record_round_trips_and_validates_signer_and_args(tmp_path: Path) -> None:
    world = build_world()
    rec_dict = dict(world.record)
    verify_args: dict[str, Any] = {k: v for k, v in world.kwargs.items() if k != "gate3_selection"}
    rec, rec_loc = build_and_verify_7b_record(
        record_payload=rec_dict,
        verify_args=verify_args,
        gate3_selection=world.kwargs["gate3_selection"],
        require_signed=False,
    )
    assert rec.bundle_outcome == "verified"
    assert rec_loc.artifact_type == CERTIFICATION_7B_RECORD_SCHEMA

    unsigned_integ = P1Integrity(
        key_id="key:ed25519:" + "1" * 64,
        key_registry_snapshot_locator=ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "8" * 64),
    )
    with pytest.raises(ClosedValidationError, match="signed P1Integrity"):
        build_and_verify_7b_record(
            record_payload={k: v for k, v in rec_dict.items() if k != "integrity"},
            verify_args=verify_args,
            gate3_selection=world.kwargs["gate3_selection"],
            signer=lambda _s, _b: unsigned_integ,
        )
    with pytest.raises(ClosedValidationError, match="invalid verification args"):
        build_and_verify_7b_record(
            record_payload=rec_dict, verify_args={}, gate3_selection=world.kwargs["gate3_selection"],
        )

    rec_params = tmp_path / "record_7b.json"
    out_path = tmp_path / "verified_out.json"
    rec_params.write_bytes(canonicalize_jcs(rec_dict))
    assert cert7b_main(["validate-7b-shape", "--params", str(rec_params), "--out", str(out_path)]) == 0
    out_doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert out_doc["status"] == "shape_only_not_full_7b_verification"
    assert out_doc["effect_authorized"] is False
