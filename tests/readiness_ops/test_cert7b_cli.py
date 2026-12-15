"""Offline Gate 3 draft and Certification7BRecord CLI tests."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import ArtifactLocator, ClosedValidationError, canonicalize_jcs
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA, GATE3_SELECTION_SCHEMA
from smart_ads.reconciliation.bundle_executions import Gate3CertificationFingerprint
from tests.unit._bundle_7b_world import build_world
from tools.readiness_ops import (
    build_and_verify_7b_record,
    build_gate3_selection_draft,
    cert7b_main,
)


def _sample_fingerprint_dict() -> dict[str, str]:
    dig = "sha256:" + "1" * 64
    return {
        "selected_meta_api_version": "v21.0",
        "reference_client_identity_digest": dig,
        "official_source_locators_digest": dig,
        "candidate_driver_contract_digest": dig,
        "canonical_query_digest": dig,
        "parser_code_digest": dig,
        "adapter_code_digest": dig,
        "mapping_rules_digest": dig,
        "schema_bundle_digest": dig,
        "resource_mapping_contract_digest": dig,
        "authorized_certification_scope": "scope:campaigns-active",
    }


def test_cert7b_cli_build_gate3_draft_and_rejects_private_key_or_symlink(tmp_path: Path) -> None:
    run_loc = ArtifactLocator.from_digest("smart_ads/migration_run_context/v1", "sha256:" + "2" * 64).to_dict()
    reg_loc = ArtifactLocator.from_digest("smart_ads/private_registry_snapshot/v1", "sha256:" + "3" * 64).to_dict()
    params = {
        "selection_role": "certification",
        "migration_run_context_locator": run_loc,
        "registry_snapshot_locator": reg_loc,
        "certification_fingerprint": _sample_fingerprint_dict(),
    }
    params_path = tmp_path / "gate3_params.json"
    out_path = tmp_path / "gate3_draft.json"
    params_path.write_bytes(canonicalize_jcs(params))

    rc = cert7b_main(["build-gate3-draft", "--params", str(params_path), "--out", str(out_path)])
    assert rc == 0
    draft = json.loads(out_path.read_text(encoding="utf-8"))
    assert draft["$schema"] == GATE3_SELECTION_SCHEMA
    assert draft["effect_authorized"] is False
    assert draft["status"] == "draft_requires_offline_human_signature"

    # Existing out file without --allow-overwrite fails closed
    assert cert7b_main(["build-gate3-draft", "--params", str(params_path), "--out", str(out_path)]) == 2

    # Symlink params rejected
    sym = tmp_path / "sym_params.json"
    sym.symlink_to(params_path)
    assert cert7b_main(["build-gate3-draft", "--params", str(sym)]) == 2

    # Private key material rejected
    with pytest.raises(ClosedValidationError, match="forbidden key field"):
        build_gate3_selection_draft({**params, "private_key": "deadbeef"})


def test_build_and_verify_7b_record_round_trips_real_bundle(tmp_path: Path) -> None:
    world = build_world()
    rec_dict = dict(world.record)
    verify_args: dict[str, Any] = {
        k: v
        for k, v in world.kwargs.items()
        if k != "gate3_selection"
    }
    rec, rec_loc = build_and_verify_7b_record(
        record_payload=rec_dict,
        verify_args=verify_args,
        gate3_selection=world.kwargs["gate3_selection"],
        require_signed=False,
    )
    assert rec.bundle_outcome == "verified"
    assert rec_loc.artifact_type == CERTIFICATION_7B_RECORD_SCHEMA
    assert Gate3CertificationFingerprint.from_dict(_sample_fingerprint_dict()).selected_meta_api_version == "v21.0"

    rec_params = tmp_path / "record_7b.json"
    out_path = tmp_path / "verified_out.json"
    rec_params.write_bytes(canonicalize_jcs(rec_dict))
    assert cert7b_main(["verify-7b-draft", "--params", str(rec_params), "--out", str(out_path)]) == 0
    out_doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert out_doc["status"] == "draft_schema_verified"
    assert out_doc["effect_authorized"] is False
