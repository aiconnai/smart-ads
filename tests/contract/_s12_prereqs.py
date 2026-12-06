"""Real signed Gate-3 / activation / legacy-step2 prerequisite artifacts for retention fixtures.

The helpers are store-agnostic: callers inject ``put_model`` / ``put_env`` / ``put_bytes`` that
persist (and, when applicable, sign) an artifact and return its locator or object ref.
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
import hashlib
import io
from typing import Any
import zipfile

from smart_ads.application.gate3_verification import (
    PINNED_UPSTREAM_COMMIT_SHA, PINNED_UPSTREAM_PATH, PINNED_UPSTREAM_REPOSITORY,
)
from smart_ads.contracts import (
    CompatibilitySurfaceSpec, GitParentEdge, GitReleaseIdentity, IbviAdsDelegationContract,
    LegacyBaselineIdentity, LegacySeamContract, LegacySeamRelease, ReadEntrypointSelector,
    SeamGitArtifactRef, TripartiteGitArtifactRef, WheelObjectLocator,
)
from smart_ads.contracts.activation_reconciliation import SmartAdsLiveReadActivationReceipt
from smart_ads.contracts.consumer import ConsumerFeatureFlagContract
from smart_ads.contracts.gate3 import (
    Gate3CertificationFingerprintContract, Gate3EvidencePacket, Gate3FreshnessProfile,
    Gate3ReferenceClientIdentity, Gate3SelectionReceipt, official_source_locators_digest,
    supported_versions_observed_digest,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from smart_ads.transports.mcp import ALLOWED_MCP_METHODS
from tools.governance import artifacts, legacy_step2

PutModel = Callable[[Any], ArtifactLocator]
PutEnv = Callable[[str, Mapping[str, Any]], ArtifactLocator]
PutBytes = Callable[[bytes], str]

_HERMES = "limaronaldo/hermes-ronaldo"
_SCOPE = "scope:campaigns-active"
_DM = "smart_ads/decomposition_manifest/v1"
_DMH = "smart_ads/decomposition_manifest_head/v1"
_PME = "smart_ads/protected_merge_evidence/v1"
_METHOD = "smart_ads.queries.get_campaign_performance_v1"
_WHEEL_SCHEMA = "smart_ads/wheel_build_provenance/v1"
_CLIENT_REPO, _CLIENT_NAME, _CLIENT_VERSION = "facebook/facebook-python-business-sdk", "facebook-business", "21.0.5"
_CERT_AT, _RENEWAL_AT = "2026-11-10T00:00:00Z", "2026-11-10T00:05:00Z"


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _prov(
    put_model: PutModel, repo: str, path: str, *, commit: str = "b" * 40
) -> ArtifactLocator:
    raw = f"{repo}:{path}".encode("utf-8")
    return put_model(GitArtifactProvenance(
        repo, commit, path, compute_git_blob_oid(raw), "sha256:" + hashlib.sha256(raw).hexdigest(),
        "2026-11-10T00:00:00Z",
    ))


def _alg(schema: str, prov_loc: ArtifactLocator) -> AlgorithmProvenanceIdentity:
    return AlgorithmProvenanceIdentity(
        "algorithm:s12-verifier-v1", "1.0.0", prov_loc, "aiconnai/smart-ads", "b" * 40,
        "src/smart_ads/contracts/seam.py", "c" * 40, _digest("alg"), "cpython-3.12", schema,
    )


def _official_sources(put_model: PutModel) -> tuple[ArtifactLocator, ...]:
    locs = [
        _prov(put_model, PINNED_UPSTREAM_REPOSITORY, PINNED_UPSTREAM_PATH, commit=PINNED_UPSTREAM_COMMIT_SHA),
        _prov(put_model, _CLIENT_REPO, "facebook_business/api.py"),
    ]
    return tuple(sorted(locs, key=lambda loc: canonicalize_jcs(loc.to_dict())))


def _gate3_receipt_kwargs(
    run_loc: ArtifactLocator, driver_loc: ArtifactLocator, official: tuple[ArtifactLocator, ...],
    versions: tuple[str, ...], fresh_loc: ArtifactLocator, ev_loc: ArtifactLocator,
    window: tuple[str, str] = (_CERT_AT, "2026-11-10T00:15:00Z"),
) -> dict[str, Any]:
    ident = Gate3ReferenceClientIdentity(_CLIENT_NAME, _CLIENT_VERSION, _digest("sdk-wheel"))
    fingerprint = Gate3CertificationFingerprintContract(
        "v21.0", ident.digest(), official_source_locators_digest(official), driver_loc.content_digest,
        _digest("query"), _digest("parser"), _digest("adapter"), _digest("mapping"),
        _digest("schema-bundle"), _digest("resource-mapping"), "scope:gate3-cert",
    )
    return {
        "migration_run_context_locator": run_loc, "selected_meta_api_version": "v21.0",
        "implementation_kind": "official_sdk", "reference_client_identity": ident,
        "selection_status": "selected", "certification_fingerprint": fingerprint,
        "revalidated_at_utc": window[0], "maximum_age_seconds": 900,
        "valid_until_utc": window[1], "freshness_profile_locator": fresh_loc,
        "candidate_driver_contract_locator": driver_loc,
        "candidate_driver_contract_digest": driver_loc.content_digest,
        "canonical_query_digest": _digest("query"), "authorized_certification_scope": "scope:gate3-cert",
        "evidence_packet_locator": ev_loc,
        "supported_versions_observed_digest": supported_versions_observed_digest(versions),
    }


def build_gate3_renewal(
    run_loc: ArtifactLocator, driver_loc: ArtifactLocator, put_model: PutModel,
    *, windows: Mapping[str, tuple[str, str]] | None = None,
) -> ArtifactLocator:
    """Store profile, per-role evidence packets, certification and later renewal; return renewal.

    ``windows`` maps ``certification`` / ``operational_renewal`` to ``(revalidated_at, valid_until)``;
    the defaults keep the certification strictly earlier than the renewal.
    """
    win = {
        "certification": (_CERT_AT, "2026-11-10T00:15:00Z"),
        "operational_renewal": (_RENEWAL_AT, "2026-11-10T00:20:00Z"), **(windows or {}),
    }
    fresh_loc = put_model(Gate3FreshnessProfile(
        "gate3-freshness-2026", "principal:gate3-owner", 900, 1000, 60,
        "2026-11-01T00:00:00Z", "2027-11-01T00:00:00Z",
    ))
    official, versions = _official_sources(put_model), ("v20.0", "v21.0")

    def receipt(role: str, cert_loc: ArtifactLocator | None) -> ArtifactLocator:
        at, until = win[role]
        ev_loc = put_model(Gate3EvidencePacket(
            run_loc, fresh_loc, "scope:gate3-cert", _digest("query"), driver_loc, driver_loc.content_digest,
            official, official_source_locators_digest(official), versions,
            supported_versions_observed_digest(versions), at, until, "principal:gate3-verifier",
        ))
        base = _gate3_receipt_kwargs(run_loc, driver_loc, official, versions, fresh_loc, ev_loc, (at, until))
        return put_model(Gate3SelectionReceipt(
            selection_role=role, certification_selection_locator=cert_loc, **base,
        ))

    return receipt("operational_renewal", receipt("certification", None))


def _stub_wheel_bytes() -> bytes:
    """Minimal PEP 427 wheel (stored members, valid RECORD) packaging exactly the expected modules."""
    mods = _EXPECTED_PACKAGED_MODULES
    pkgs = {m for m in mods if any(o.startswith(m + ".") for o in mods)}
    members = {m.replace(".", "/") + ("/__init__.py" if m in pkgs else ".py"): b"" for m in mods}
    members["smart_ads-0.1.0.dist-info/METADATA"] = b"Metadata-Version: 2.1\nName: smart-ads\nVersion: 0.1.0\n"
    rec = "smart_ads-0.1.0.dist-info/RECORD"
    rows = [
        f"{p},sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        + f",{len(raw)}" for p, raw in sorted(members.items())
    ]
    members[rec] = ("\n".join([*rows, f"{rec},,"]) + "\n").encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for name, raw in sorted(members.items()):
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 9, 7, 10, 0, 5))
            info.compress_type, info.external_attr = zipfile.ZIP_STORED, 0o100644 << 16
            zf.writestr(info, raw)
    return buf.getvalue()


def _wheel_provenance(run_loc: ArtifactLocator, put_bytes: PutBytes) -> dict[str, Any]:
    """Closed ``wheel_build_provenance/v1`` body bound to real stored wheel bytes."""
    raw = _stub_wheel_bytes()
    wheel = WheelObjectLocator.for_wheel_bytes(raw)
    if put_bytes(raw) != wheel.object_ref:
        raise ValueError("wheel bytes stored under an unexpected object_ref")
    return {
        "migration_run_context_locator": run_loc.to_dict(), "build_run_id": "build:s12-001",
        "built_at_utc": "2026-11-09T00:00:00Z", "repository": "aiconnai/smart-ads",
        "source_commit_sha": "b" * 40, "source_tree_oid": "c" * 40, "source_date_epoch": 1789000000,
        "python_abi_tag": "cp312", "build_backend": "hatchling.build", "build_backend_version": "1.33.0",
        "build_backend_digest": _digest("backend"), "pyproject_sha256": _digest("pyproject"),
        "uv_lock_sha256": _digest("uv-lock"), "schema_bundle_digest": _digest("schema-bundle"),
        "wheel": wheel.to_dict(), "wheel_digest": wheel.wheel_digest,
    }


def _seam_release(
    run_loc: ArtifactLocator, prov_loc: ArtifactLocator, put_model: PutModel, put_env: PutEnv,
    put_bytes: PutBytes,
) -> ArtifactLocator:
    dm_loc, dmh_loc = (put_env(s, {"$schema": s, "v": 1}) for s in (_DM, _DMH))
    pme_loc = put_env(_PME, {"$schema": _PME, "v": 1})
    base_id, rel_id = LegacyBaselineIdentity(), GitReleaseIdentity("mbras-tech/mbras-campaigns", "e" * 40, "f" * 40)
    surf = CompatibilitySurfaceSpec(
        "surface:a_campaign", "smart_ads/collection_result/v1", "smart_ads/analytics_landing_row/v1", "mapping:campaign-v1",
    )
    seam_sha = _digest("seam-file")
    put_bytes(b"seam-file")
    contract_loc = put_model(LegacySeamContract(
        run_loc, base_id, rel_id, dm_loc, dm_loc.content_digest, prov_loc, seam_sha, "seam-v1", (surf,),
    ))
    mid = "a" * 40
    edges = (
        GitParentEdge(rel_id.commit_sha, mid, put_bytes(b"commit 10\x00edge-one")),
        GitParentEdge(mid, base_id.commit_sha, put_bytes(b"commit 10\x00edge-two")),
    )
    return put_model(LegacySeamRelease(
        run_loc, base_id, put_bytes(b"commit 12\x00baseline-raw"), dmh_loc, dm_loc, dm_loc.content_digest,
        rel_id, edges, "refs/heads/main", 42, "2" * 40, rel_id.commit_sha, pme_loc, _digest("pme-policy"),
        SeamGitArtifactRef("scripts/operator/seam_adapter.py", "1" * 40, seam_sha, prov_loc),
        contract_loc, contract_loc.content_digest,
    ))


def _consumer_contracts(
    run_loc: ArtifactLocator, put_model: PutModel, prov_loc: ArtifactLocator
) -> tuple[ArtifactLocator, ArtifactLocator]:
    adp = TripartiteGitArtifactRef("src/ibvi_ads/adapter.py", "4" * 40, _digest("adp"), prov_loc)
    flags = TripartiteGitArtifactRef("src/ibvi_ads/flags.py", "5" * 40, _digest("flags"), prov_loc)
    deleg_loc = put_model(IbviAdsDelegationContract(
        run_loc, _HERMES, "3" * 40, prov_loc, "conductor:hermes-main", "front:pinna", "/ibvi-ads",
        _digest("deleg-ctx"), ALLOWED_MCP_METHODS, True,
    ))
    flag_loc = put_model(ConsumerFeatureFlagContract(
        run_loc, _HERMES, "3" * 40, adp, flags, "ibvi_ads.smart_ads_read_v1", False,
        "legacy:mbras_campaigns_direct", "/ibvi-ads",
        (ReadEntrypointSelector("CampaignGateway.fetch", _METHOD),),
        _alg(ConsumerFeatureFlagContract.SCHEMA, prov_loc), deleg_loc,
    ))
    return deleg_loc, flag_loc


def _step2_facts() -> dict[str, Any]:
    def path_evidence(path: str, flag: str, fill: str, authorized: bool) -> dict[str, Any]:
        return {
            "path": path, "git_blob_oid": fill * 40, "file_content_sha256": "sha256:" + fill * 64,
            "byte_length": 100, flag: True, "introduced_by_commit": "c" * 40,
            "introducing_pull_request": 18, "last_modified_by_commit": "d" * 40,
            "present_in_w1_gate_tree": authorized, "w1_gate_tree_blob_oid": "e" * 40 if authorized else None,
        }
    return {
        "resolved_baseline": {"commit_sha": artifacts._LEGACY_SOURCE_IDENTITY["commit_sha"]},
        "readiness_evidence": path_evidence(legacy_step2.READINESS_PATH, "state_present", "a", True),
        "authorization_record": path_evidence(legacy_step2.AUTHORIZATION_PATH, "decision_authorized", "f", False),
        "w1_gate": {"sha": legacy_step2.W1_GATE_MERGE_SHA, "is_ancestor": True, "type": "commit"},
        "wave1_protected_merges": {
            label: {"sha": sha, "is_ancestor": True}
            for label, sha in legacy_step2._DEFAULT_WAVE1_MERGES.items()
        },
    }


def build_step2_envelope(
    key_reg_loc: ArtifactLocator, *, resolved_at_utc: str = "2026-11-10T00:00:00Z"
) -> dict[str, Any]:
    """Unsigned ``legacy_step2_implementation_evidence/v1`` body (no run-context keys, no integrity)."""
    env = legacy_step2.build_legacy_step2_evidence(
        facts=_step2_facts(), resolved_at_utc=resolved_at_utc,
        key_registry_snapshot_locator=key_reg_loc.to_dict(), signer_key_id="key:ed25519:" + "0" * 64,
    )
    return {k: v for k, v in env.items() if k != "integrity"}


def build_activation(
    run_loc: ArtifactLocator, step2_loc: ArtifactLocator, put_model: PutModel, put_env: PutEnv,
    put_bytes: PutBytes,
) -> ArtifactLocator:
    """Store the referenced seam/delegation/flag/wheel artifacts and the real activation receipt."""
    prov_loc = _prov(put_model, "aiconnai/smart-ads", "src/smart_ads/contracts/seam.py")
    put_bytes(b"aiconnai/smart-ads:src/smart_ads/contracts/seam.py")
    prov = _wheel_provenance(run_loc, put_bytes)
    wheel_loc = put_env(_WHEEL_SCHEMA, {"$schema": _WHEEL_SCHEMA, **prov})
    seam_loc = _seam_release(run_loc, prov_loc, put_model, put_env, put_bytes)
    deleg_loc, flag_loc = _consumer_contracts(run_loc, put_model, prov_loc)
    return put_model(SmartAdsLiveReadActivationReceipt(
        "activation-001", True, run_loc, wheel_loc, prov["wheel_digest"], seam_loc, seam_loc.content_digest,
        _HERMES, "3" * 40, deleg_loc, deleg_loc.content_digest, flag_loc, flag_loc.content_digest,
        _SCOPE, "principal:ops-lead", step2_loc, step2_loc.content_digest,
        "2026-11-10T00:00:00Z", "2026-11-12T00:00:00Z",
    ))


def build_s12_prereqs(
    run_loc: ArtifactLocator, key_reg_loc: ArtifactLocator, driver_loc: ArtifactLocator,
    put_model: PutModel, put_env: PutEnv, put_bytes: PutBytes,
) -> dict[str, ArtifactLocator]:
    """Return ``{"step2", "act", "gate3"}`` locators backed by real, verifier-consistent artifacts."""
    step2_schema = "smart_ads/legacy_step2_implementation_evidence/v1"
    step2_loc = put_env(step2_schema, build_step2_envelope(key_reg_loc))
    return {
        "step2": step2_loc,
        "act": build_activation(run_loc, step2_loc, put_model, put_env, put_bytes),
        "gate3": build_gate3_renewal(run_loc, driver_loc, put_model),
    }
