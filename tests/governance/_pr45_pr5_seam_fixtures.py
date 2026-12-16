"""Hermetic PR 5 seam, canonical build-chain, and consumer fixtures for governance tests."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
from pathlib import Path
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts.consumer import (
    ConsumerDeploymentReadback,
    ConsumerFeatureFlagContract,
    IbviAdsDelegationContract,
    ReadEntrypointSelector,
    TripartiteCanonicalSide,
    TripartiteConsumerSide,
    TripartiteGitArtifactRef,
    TripartiteLegacySide,
    TripartiteTarget,
    compute_consumer_contract_digest,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, jcs_sha256, loads_strict_json
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.seam import (
    CompatibilitySurfaceSpec,
    GitParentEdge,
    GitReleaseIdentity,
    LegacyBaselineIdentity,
    LegacySeamContract,
    LegacySeamRelease,
    SeamGitArtifactRef,
    WheelObjectLocator,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.reconciliation.certification_7a import _extract_verified_wheel_members
from smart_ads.transports.mcp.schemas import ALLOWED_MCP_METHODS
from tests.governance._pr45_fixtures import REPO_ROOT, sign_and_store_envelope, signer_for_schema
from tests.unit.test_certification_7a_record import build_valid_7a_world
from tools.governance import (
    artifacts as gov_artifacts,
    decomposition as gov_decomp,
    decomposition_scope as gov_scope,
    gov1_convergence,
    gov1_wheel,
)

_ADR_IDENTITY: dict[str, str] = {
    "repository": "aiconnai/smart-ads",
    "commit_sha": "a3f19ef668748c64c5c679710c231426c5e05f6a",
    "path": "docs/adr/ADR-0001-smart-ads-read-gateway.md",
    "git_blob_oid": "1" * 40,
    "file_content_sha256": "sha256:239b53e0af44c176b78c363dc271c9fd882910bd4ab2ffb6844cb8fb2458640e",
}
_PINNED_D26C73D_RAW_COMMIT: bytes = (
    b"commit 1226\x00tree 68ff6d6dbd6d7ecaafa3bca7d5de85a54d705798\n"
    b"parent 3b8df601bd39773e181b53b8136fc52cb2eb6f38\n"
    b"parent d10a3536cc4c8901ae90a2675d734c79ae3951b5\n"
    b"author Ronaldo Martins <ron@ldinho.com.br> 1787952987 -0300\n"
    b"committer GitHub <noreply@github.com> 1787952987 -0300\n"
    b"gpgsig -----BEGIN PGP SIGNATURE-----\n"
    b" \n"
    b" wsFcBAABCAAQBQJqkf9bCRC1aQ7uu5UhlAAAsAYQACcTpM1McKkf41rZe1fQN3fh\n"
    b" W+9Ce3u8hwME6Up90yOZIxQ8pXEvwOVhfth5umbGxEq4XlNj3K7JvqvfyeLGO3ez\n"
    b" /eMITrG3KYnPf7w7AgjJvutz3J3Tyvbui7jkBy0Gt2VVKkpvgwFlPvYKv52XsxXB\n"
    b" LodviegUZ21Kq40e3qfJgABjP4n/8VjRwqrSP/Q3TPCLFRK4BjQOSG0041EbMtcA\n"
    b" ri3lI6nQE7Kk2+wmz/WwJpoiSOGdmsT/+/OHBqt7HEKeIrMUDp8EBleFnHQjM4HA\n"
    b" DP1xy/53/g++czDRdseYXIpfPyQZdv+PDMWrilccZKqgDY0BVw0aWbJetm4Tbc+i\n"
    b" JjgWacHN+woKw6JBK7X4AhIr8WL03inbCprOPPQTGoxOxsZbiqRuOm6tBgwD7vlE\n"
    b" j55r+oOzscZwjWwBaYycZRQN8tG4OOaGkMr70anz51YzwJfAzxEIuRKpKrvDTxYY\n"
    b" 0ircstR0jZFhCYKYDDSlKtOAgiL5CMD3c+T7oSfTmxMf9dbl2YFJfdFpMXAkfqsR\n"
    b" c9UHlKh9bgtP93KZjKu1GeiPDaxxAWX2cyYlvVzuti1OrELSmWk2SkxYt/Hxrh1M\n"
    b" 6IvwPnJ/OWmCrltvQLCpHxvMqg4xRW3cqLnRAouqhP32ovbX406LGfYBKayQMmPB\n"
    b" Od3sAFACXN3WrPJVjG/3\n"
    b" =cDnn\n"
    b" -----END PGP SIGNATURE-----\n"
    b" \n\n"
    b"Merge pull request #129 from mbras-tech/fix/norm-name-spec-compliance\n\n"
    b"refactor(customer-match): remover normalizadores de nome n\xc3\xa3o utilizados"
)
_MCP_IO_KEYS = (
    "audit_calls", "credential_calls", "filesystem_calls",
    "network_calls", "provider_calls", "registry_calls",
)
_MCP_MATRIX_ROWS: tuple[tuple[str, int, str, str], ...] = (
    ("additional_property", -32602, "Invalid params", "validated_request_id"),
    ("batch_array", -32600, "Invalid Request", "null"),
    ("body_over_64k", -32600, "Invalid Request", "null"),
    ("duplicate_json_key", -32600, "Invalid Request", "null"),
    ("invalid_params", -32602, "Invalid params", "validated_request_id"),
    ("invalid_utf8", -32700, "Parse error", "null"),
    ("malformed_json", -32700, "Parse error", "null"),
    ("missing_or_invalid_ibvi_ads_delegation", -32600, "Invalid Request", "validated_request_id"),
    ("nesting_depth_over_8", -32600, "Invalid Request", "null"),
    ("non_object_request", -32600, "Invalid Request", "null"),
    ("unsupported_method", -32601, "Method not found", "validated_request_id"),
)


def sign_env(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], payload: Mapping[str, Any]
) -> tuple[dict[str, Any], ArtifactLocator]:
    signer = signer_for_schema(signer, str(payload["$schema"]), payload.get("action"))
    return sign_and_store_envelope(
        store, payload, signer["priv_pem"],
        registry_locator=signer["reg_locator"], key_id=signer["key_id"],
    )


def sign_model(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], obj: Any
) -> tuple[Any, ArtifactLocator]:
    signed, loc = sign_env(store, signer, obj.to_dict())
    return type(obj).from_dict(signed, require_signed=True), loc


def put_git_prov(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any],
    repo: str, commit_sha: str, path: str, raw: bytes,
) -> tuple[GitArtifactProvenance, ArtifactLocator]:
    prov = GitArtifactProvenance(
        repo, commit_sha, path, compute_git_blob_oid(raw),
        "sha256:" + hashlib.sha256(raw).hexdigest(), "2026-11-11T02:58:00Z",
    )
    return sign_model(store, signer, prov)


def _make_raw_git_commit(tree_oid: str, parent_oids: Sequence[str], message: str) -> tuple[str, bytes]:
    lines = [f"tree {tree_oid}", *(f"parent {p}" for p in parent_oids)]
    lines.append("author Ronaldo <ronaldo@example.com> 1700000000 +0000")
    lines.append("committer Ronaldo <ronaldo@example.com> 1700000000 +0000")
    body = ("\n".join(lines) + f"\n\n{message}\n").encode("utf-8")
    raw = b"commit " + str(len(body)).encode("ascii") + b"\x00" + body
    return hashlib.sha1(raw).hexdigest(), raw


def _populate_decomp_entry(entry: dict[str, Any], item: Mapping[str, Any]) -> None:
    path = str(item["source_path"])
    grp = gov_decomp.path_routing_group(path)
    entry["system_owner"] = "principal:ronaldo"
    if grp in ("pinna-write-plane", "google-canary", "funnel"):
        entry.update({
            "decision_status": "deferred", "migration_mode": gov_decomp.GROUP_MODES[grp],
            "target_repository": gov_scope.REPOSITORY,
            "deferral_authority_ref": {
                "repository": _ADR_IDENTITY["repository"], "commit_sha": _ADR_IDENTITY["commit_sha"],
                "path": _ADR_IDENTITY["path"], "file_content_sha256": _ADR_IDENTITY["file_content_sha256"],
                "section": "9.2",
            },
        })
    elif grp in ("ledger-controller", "disablement-governance"):
        entry.update({
            "decision_status": "approved", "migration_mode": "legacy_governance_only",
            "target_repository": gov_scope.REPOSITORY, "target_layer": "legacy_governance", "target_path": path,
            "target_selector": {
                "selector_kind": "retained_source", "inventory_id": item["inventory_id"],
                "source_commit": gov_scope.BASELINE, "source_selector_digest": item["source_selector_digest"],
            },
            "preserved_invariants": ["inv:legacy"], "required_tests": ["tests/unit/test_seam_and_tripartite_verification.py"],
        })
    elif grp == "codex-tooling":
        entry.update({
            "decision_status": "approved", "migration_mode": "repository_tooling",
            "target_repository": "aiconnai/smart-ads", "target_layer": "repository_tooling",
            "target_path": f"tooling/governance/{Path(path).name}",
            "preserved_invariants": ["inv:tooling"], "required_tests": ["tests/unit/test_seam_and_tripartite_verification.py"],
        })
    elif grp == "operator-conductor":
        entry.update({
            "decision_status": "approved", "migration_mode": "reimplement_clean",
            "target_repository": "aiconnai/smart-ads", "target_layer": "core_engine",
            "target_path": "src/smart_ads/application/seam_parity.py",
            "preserved_invariants": ["inv:seam"], "required_tests": ["tests/unit/test_seam_and_tripartite_verification.py"],
        })
    else:
        entry.update({
            "decision_status": "approved", "migration_mode": "reference_only",
            "target_repository": "aiconnai/smart-ads", "target_layer": "core_engine",
        })


def build_real_decomp_artifacts(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any]
) -> tuple[ArtifactLocator, ArtifactLocator]:
    paths: list[str] = loads_strict_json(
        (REPO_ROOT / "tests" / "governance" / "fixtures" / "decomposition_scope_paths.json").read_bytes()
    )
    files = {
        p: (
            b"import pytest\ndef test_boundary():\n    return 1\n"
            if p == gov_decomp.SECURITY_PATH
            else (b"def run_conductor():\n    return 1\n" if p == "scripts/operator/conductor.py" else f"# {p}\n".encode("utf-8"))
        )
        for p in paths
    }
    snap = gov_scope.SourceSnapshot(files, {p: "100644" for p in paths})
    inv = gov_decomp.resolve_inventory(snap)
    tmpl = gov_decomp.decision_template(inv)
    items_by_id = {i["inventory_id"]: i for i in inv["items"]}
    for entry in tmpl:
        _populate_decomp_entry(entry, items_by_id[entry["inventory_id"]])
    cand = gov_decomp.build_candidate(snap, inv, tmpl, "2026-09-07T00:00:00Z")
    manifest_u = {"$schema": "smart_ads/decomposition_manifest/v1", **cand["payload"]}
    manifest_u["manifest_digest"] = gov_decomp.manifest_digest(manifest_u)
    _, manifest_loc = sign_env(store, signer, manifest_u)
    head_u = {
        "$schema": "smart_ads/decomposition_manifest_head/v1", "repository": "mbras-tech/mbras-campaigns",
        "commit_sha": "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d",
        "source_tree_oid": "68ff6d6dbd6d7ecaafa3bca7d5de85a54d705798",
        "scope_digest": jcs_sha256(inv["inventory_scope"]), "head_epoch": 1,
        "active_manifest_locator": manifest_loc.to_dict(), "active_manifest_digest": manifest_loc.content_digest,
        "previous_head_locator": None, "previous_head_digest": None,
        "update_kind": "genesis", "updated_at_utc": "2026-09-07T00:05:00Z",
    }
    _, head_loc = sign_env(store, signer, head_u)
    return head_loc, manifest_loc


def build_run_and_merge_artifacts(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], *, release_sha: str, reviewed_sha: str
) -> tuple[ArtifactLocator, ArtifactLocator, str]:
    g2_pol = gov_artifacts.build_gate2_authority_policy(
        "mbras-tech/mbras-campaigns", "refs/heads/main", "docs/adr/ADR-0001-smart-ads-read-gateway.md",
        "sha256:" + ("4" * 64), ["principal:ronaldo"], signer["reg_locator"].to_dict(), signer["key_id"],
    )
    _, pol_loc = sign_env(store, signer, g2_pol)
    g2_rec_loc = ArtifactLocator.from_digest("smart_ads/gate2_approval_receipt/v1", "sha256:" + ("5" * 64))
    run_u = gov_artifacts.build_migration_run_context(
        gate2_receipt_locator=g2_rec_loc.to_dict(), approved_adr_git_identity=_ADR_IDENTITY,
        legacy_source_identity=gov_scope.LEGACY_SOURCE_IDENTITY, tenant_ref="tenant:ibvi",
        cell_ref="cell:ibvi-primary", run_id="run:pr5-cli-001", created_at_utc="2026-11-10T00:00:00Z",
        key_registry_snapshot_locator=signer["reg_locator"].to_dict(), signer_key_id=signer["key_id"],
    )
    _, run_loc = sign_env(store, signer, run_u)
    merge_u = gov_artifacts.build_protected_merge_evidence(
        repository="mbras-tech/mbras-campaigns", protected_branch="main", pr_number=77,
        reviewed_head_sha=reviewed_sha, protected_merge_sha=release_sha, adr_git_identity=_ADR_IDENTITY,
        required_ci_results=[{"check": "pytest", "status": "success"}],
        exact_head_review_evidence=[{"reviewer": "principal:ronaldo", "reviewed_head_sha": reviewed_sha, "state": "APPROVED"}],
        branch_protection_policy={"locator": pol_loc.to_dict(), "digest": pol_loc.content_digest},
        signer_key_id=signer["key_id"], registry_locator=signer["reg_locator"].to_dict(), branch_protection_verified=True,
    )
    _, merge_loc = sign_env(store, signer, merge_u)
    return run_loc, merge_loc, pol_loc.content_digest


def build_legacy_seam_artifacts(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any],
    run_loc: ArtifactLocator, head_loc: ArtifactLocator, manifest_loc: ArtifactLocator,
) -> tuple[LegacySeamContract, ArtifactLocator, LegacySeamRelease, ArtifactLocator, bytes]:
    base_id = LegacyBaselineIdentity()
    base_ref = store.put_bytes(_PINNED_D26C73D_RAW_COMMIT)
    mid_sha, mid_raw = _make_raw_git_commit("2" * 40, (base_id.commit_sha,), "mid commit")
    mid_ref = store.put_bytes(mid_raw)
    rel_tree = "3" * 40
    rel_sha, rel_raw = _make_raw_git_commit(rel_tree, (mid_sha,), "protected release")
    rel_ref = store.put_bytes(rel_raw)
    rel_id = GitReleaseIdentity("mbras-tech/mbras-campaigns", rel_sha, rel_tree)
    seam_bytes = b"def project_seam(payload):\n    return payload\n"
    seam_prov, seam_prov_loc = put_git_prov(
        store, signer, "mbras-tech/mbras-campaigns", rel_sha, "scripts/operator/seam_adapter.py", seam_bytes
    )
    _, merge_loc, pol_digest = build_run_and_merge_artifacts(
        store, signer, release_sha=rel_sha, reviewed_sha="6" * 40
    )
    surfaces = tuple(
        CompatibilitySurfaceSpec(m, "smart_ads/collection_result/v1", "smart_ads/finding/v1", f"mapping:{i}")
        for i, m in enumerate(ALLOWED_MCP_METHODS)
    )
    con_u = LegacySeamContract(
        run_loc, base_id, rel_id, manifest_loc, manifest_loc.content_digest,
        seam_prov_loc, seam_prov.file_content_sha256, "seam-v1", surfaces,
    )
    con_s, con_loc = sign_model(store, signer, con_u)
    edges = (GitParentEdge(rel_sha, mid_sha, rel_ref), GitParentEdge(mid_sha, base_id.commit_sha, mid_ref))
    seam_art = SeamGitArtifactRef(seam_prov.path, seam_prov.git_blob_oid, seam_prov.file_content_sha256, seam_prov_loc)
    rel_u = LegacySeamRelease(
        run_loc, base_id, base_ref, head_loc, manifest_loc, manifest_loc.content_digest, rel_id, edges,
        "refs/heads/main", 77, "6" * 40, rel_sha, merge_loc, pol_digest, seam_art, con_loc, con_loc.content_digest,
    )
    rel_s, rel_loc = sign_model(store, signer, rel_u)
    return con_s, con_loc, rel_s, rel_loc, seam_bytes


def _build_canonical_prov_and_boundary(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator, w7a: Any
) -> tuple[WheelObjectLocator, ArtifactLocator, ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    whl_bytes, commit_sha = w7a.wheel_bytes, w7a.record.source_commit_sha
    store.put_bytes(whl_bytes)
    whl_obj = WheelObjectLocator.for_wheel_bytes(whl_bytes)
    sbx_u = {
        **{k: v for k, v in w7a.store[w7a.record.sealed_sandbox_profile_locator].items() if k != "integrity"},
        "migration_run_context_locator": run_loc.to_dict(),
    }
    _, sbx_loc = sign_env(store, signer, sbx_u)
    pyp_b, uvl_b = b"[project]\nname = 'smart-ads'\n", b"version = 1\n"
    s_files = {"pyproject.toml": pyp_b, "uv.lock": uvl_b, "src/smart_ads/__init__.py": b""}
    snap = gov1_wheel.GitBuildSnapshot(
        commit_sha, "a" * 40, s_files, {k: "100644" for k in s_files},
        "sha256:" + hashlib.sha256(pyp_b).hexdigest(), "sha256:" + hashlib.sha256(uvl_b).hexdigest(),
        "hatchling.build", "1.33.0", w7a.record.build_backend_digest,
    )
    prov_u = gov1_wheel.build_wheel_build_provenance_envelope(
        migration_run_context_locator=run_loc.to_dict(), build_run_id=w7a.record.build_run_id,
        built_at_utc="2026-09-07T10:00:05Z", snapshot=snap, source_date_epoch=1_700_000_000,
        schema_bundle_digest=w7a.record.schema_bundle_digest, wheel_bytes=whl_bytes,
        registry_locator=signer["reg_locator"].to_dict(), signer_key_id=signer["key_id"],
    )
    _, prov_loc = sign_env(store, signer, prov_u)
    _, rec_entries, rec_digest, mods = _extract_verified_wheel_members(whl_bytes)
    bound_u = {
        "$schema": "smart_ads/wheel_boundary_report/v1", "migration_run_context_locator": run_loc.to_dict(),
        "build_run_id": w7a.record.build_run_id, "verified_at_utc": "2026-09-07T10:00:10Z",
        "repository": "aiconnai/smart-ads", "source_commit_sha": commit_sha, "wheel_digest": whl_obj.wheel_digest,
        "build_backend_digest": w7a.record.build_backend_digest, "schema_bundle_digest": w7a.record.schema_bundle_digest,
        "sorted_record_entries": rec_entries, "sorted_record_digest": rec_digest,
        "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True,
        "packaged_modules": mods, "wheel_build_provenance_locator": prov_loc.to_dict(),
    }
    _, bound_loc = sign_env(store, signer, bound_u)
    return whl_obj, sbx_loc, prov_loc, bound_loc


def build_canonical_chain(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator
) -> dict[str, Any]:
    w7a = build_valid_7a_world(certified_at_utc="2026-09-07T10:00:25Z")
    commit_sha = w7a.record.source_commit_sha
    whl_obj, sbx_loc, prov_loc, bound_loc = _build_canonical_prov_and_boundary(store, signer, run_loc, w7a)
    _, neg_loc = sign_model(store, signer, replace(w7a.negative_report, migration_run_context_locator=run_loc, sealed_sandbox_profile_locator=sbx_loc, wheel_build_provenance_locator=prov_loc, integrity=None))
    zero_io = dict.fromkeys(_MCP_IO_KEYS, 0)
    mcp_cases = [{"case_id": cid, "expected_code": code, "observed_code": code, "expected_message": msg, "observed_message": msg, "expected_id_policy": pol, "observed_id_matches_policy": True, "response_shape_valid": True, "io_counters": dict(zero_io)} for cid, code, msg, pol in _MCP_MATRIX_ROWS]
    mcp_u = {
        "$schema": "smart_ads/mcp_rejection_matrix_report/v1", "migration_run_context_locator": run_loc.to_dict(),
        "sealed_sandbox_profile_locator": sbx_loc.to_dict(), "build_run_id": w7a.record.build_run_id,
        "executed_at_utc": "2026-09-07T10:00:12Z", "source_commit_sha": commit_sha,
        "build_backend_digest": w7a.record.build_backend_digest, "wheel_digest": whl_obj.wheel_digest,
        "schema_bundle_digest": w7a.record.schema_bundle_digest, "allowed_methods": list(ALLOWED_MCP_METHODS),
        "body_64k_boundary_verified": True, "cases": mcp_cases,
    }
    _, mcp_rep_loc = sign_env(store, signer, mcp_u)
    rec7a_s, cert7a_loc = sign_model(store, signer, replace(w7a.record, migration_run_context_locator=run_loc, sealed_sandbox_profile_locator=sbx_loc, negative_security_test_report_locator=neg_loc, wheel_build_provenance_locator=prov_loc, wheel_boundary_report_locator=bound_loc, wheel_digest=whl_obj.wheel_digest, integrity=None))
    conv_u = {
        "$schema": gov1_convergence.GOV1_CONVERGENCE_SCHEMA, "migration_run_context_locator": run_loc.to_dict(),
        "wheel_boundary_report_locator": bound_loc.to_dict(), "sealed_sandbox_profile_locator": sbx_loc.to_dict(),
        "negative_security_test_report_locator": neg_loc.to_dict(), "mcp_rejection_matrix_report_locator": mcp_rep_loc.to_dict(),
        "certification_7a_record_locator": cert7a_loc.to_dict(), "build_run_id": rec7a_s.build_run_id,
        "converged_at_utc": "2026-09-07T10:01:00Z", "source_commit_sha": commit_sha,
        "wheel_digest": whl_obj.wheel_digest, "build_backend_digest": rec7a_s.build_backend_digest,
        "schema_bundle_digest": rec7a_s.schema_bundle_digest, "convergence_status": "PASS",
    }
    _, conv_loc = sign_env(store, signer, conv_u)
    return {
        "whl_obj": whl_obj, "commit_sha": commit_sha, "prov_loc": prov_loc,
        "bound_loc": bound_loc, "cert7a_loc": cert7a_loc, "conv_loc": conv_loc,
    }


def build_consumer_artifacts(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator
) -> dict[str, Any]:
    c_sha, cond_bytes = "7" * 40, b"# hermes /ibvi-ads conductor policy\n"
    adp_bytes = (
        b"FLAG_KEY = 'ibvi_ads.smart_ads_read_v1'\n"
        b"def fetch_campaigns(flags, smart_client, legacy_client, payload):\n"
        b"    if flags.is_enabled(FLAG_KEY) is True:\n"
        b"        return smart_client.call('/ibvi-ads', 'smart_ads.queries.get_campaign_performance_v1', payload)\n"
        b"    else:\n"
        b"        return legacy_client.call('legacy:mbras_direct', payload)\n"
    )
    flag_bytes = canonicalize_jcs({
        "flag_key": "ibvi_ads.smart_ads_read_v1", "default_enabled": False,
        "disabled_legacy_route": "legacy:mbras_direct", "enabled_smart_ads_route": "/ibvi-ads",
    })
    store.put_bytes(adp_bytes)
    store.put_bytes(flag_bytes)
    store.put_bytes(cond_bytes)
    _, cond_loc = put_git_prov(store, signer, "limaronaldo/hermes-ronaldo", c_sha, "conductor/ibvi_ads.py", cond_bytes)
    adp_p, adp_loc = put_git_prov(store, signer, "limaronaldo/hermes-ronaldo", c_sha, "ibvi_ads/adapter.py", adp_bytes)
    flg_p, flg_loc = put_git_prov(store, signer, "limaronaldo/hermes-ronaldo", c_sha, "ibvi_ads/flags.json", flag_bytes)
    alg_p, alg_loc = put_git_prov(store, signer, "aiconnai/smart-ads", "b" * 40, "src/smart_ads/adapters/consumer/routing_analyzer.py", b"# analyzer")
    del_s, del_loc = sign_model(store, signer, IbviAdsDelegationContract(run_loc, "limaronaldo/hermes-ronaldo", c_sha, cond_loc, "conductor:hermes", "front:pinna", "/ibvi-ads", "sha256:" + ("8" * 64), ALLOWED_MCP_METHODS, True))
    adp_art = TripartiteGitArtifactRef(adp_p.path, adp_p.git_blob_oid, adp_p.file_content_sha256, adp_loc)
    flg_art = TripartiteGitArtifactRef(flg_p.path, flg_p.git_blob_oid, flg_p.file_content_sha256, flg_loc)
    rv_alg = AlgorithmProvenanceIdentity("algorithm:ast-router-v1", "1.0.0", alg_loc, alg_p.repository, alg_p.commit_sha, alg_p.path, alg_p.git_blob_oid, alg_p.file_content_sha256, "cpython-3.12", ConsumerFeatureFlagContract.SCHEMA)
    ff_s, ff_loc = sign_model(store, signer, ConsumerFeatureFlagContract(run_loc, "limaronaldo/hermes-ronaldo", c_sha, adp_art, flg_art, "ibvi_ads.smart_ads_read_v1", False, "legacy:mbras_direct", "/ibvi-ads", (ReadEntrypointSelector("fetch_campaigns", "smart_ads.queries.get_campaign_performance_v1"),), rv_alg, del_loc))
    _, dep_res_loc = sign_env(store, signer, {"$schema": "smart_ads/deployment_config_execution_result/v1", "migration_run_context_locator": run_loc.to_dict(), "tenant_ref": "tenant:ibvi", "cell_ref": "cell:ibvi-primary", "deployment_configuration_digest": "sha256:" + ("d" * 64), "target_runtime_ref": "runtime:hermes-prod", "consumer_repository": "limaronaldo/hermes-ronaldo", "consumer_commit_sha": c_sha, "deployed_release_id": "release:hermes-001", "runtime_binary_sha256": "sha256:" + ("c" * 64), "verification_status": "VERIFIED", "verified_at_utc": "2026-11-11T02:59:00Z"})
    _, clk_loc = sign_model(store, signer, ClockAttestation("clock:rb-001", "2026-11-11T03:00:00.500000Z", 200, "2026-11-11T02:59:55Z", "2026-11-11T03:00:30Z", 60))
    rb_s, rb_loc = sign_model(store, signer, ConsumerDeploymentReadback(run_loc, "limaronaldo/hermes-ronaldo", c_sha, dep_res_loc, "release:hermes-001", "sha256:" + ("c" * 64), clk_loc, "2026-11-11T03:00:00.500000Z", replace(rv_alg, schema_id=ConsumerDeploymentReadback.SCHEMA), "sha256:" + ("d" * 64), adp_art, f"cell-object:{adp_art.file_content_sha256}", flg_art, f"cell-object:{flg_art.file_content_sha256}", "ibvi_ads.smart_ads_read_v1", False, "legacy:mbras_direct", "/ibvi-ads", ff_loc, ff_loc.content_digest, del_loc, del_loc.content_digest))
    return {
        "c_sha": c_sha, "cond_bytes": cond_bytes, "adp_bytes": adp_bytes, "flag_bytes": flag_bytes,
        "del_s": del_s, "del_loc": del_loc, "ff_s": ff_s, "ff_loc": ff_loc, "rb_s": rb_s, "rb_loc": rb_loc,
    }


def build_tripartite_target(
    store: FilesystemCellObjectStore, *, rel_s: LegacySeamRelease, rel_loc: ArtifactLocator,
    con_loc: ArtifactLocator, can: Mapping[str, Any], cons: Mapping[str, Any],
) -> TripartiteTarget:
    ff_s = cons["ff_s"]
    cons_dig = compute_consumer_contract_digest(
        adapter_git_artifact=ff_s.adapter_git_artifact,
        feature_flag_git_artifact=ff_s.feature_flag_git_artifact,
        resolved_feature_flag_contract_envelope=store.get_json_artifact(cons["ff_loc"]),
        resolved_delegation_contract_envelope=store.get_json_artifact(cons["del_loc"]),
    )
    return TripartiteTarget(
        TripartiteLegacySide("mbras-tech/mbras-campaigns", rel_s.protected_release_identity.commit_sha, rel_loc, rel_s.seam_git_artifact, con_loc, con_loc.content_digest),
        TripartiteCanonicalSide("aiconnai/smart-ads", can["commit_sha"], can["whl_obj"], can["whl_obj"].wheel_digest, can["prov_loc"]),
        TripartiteConsumerSide("limaronaldo/hermes-ronaldo", cons["c_sha"], ff_s.adapter_git_artifact, ff_s.feature_flag_git_artifact, cons["ff_loc"], cons["del_loc"], cons_dig),
    )
