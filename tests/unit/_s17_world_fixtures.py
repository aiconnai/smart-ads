"""Shared signed Subprojeto-17 legacy surface, retirement, and migration completion fixtures."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import copy
from dataclasses import dataclass, replace
import datetime
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore, InMemoryCellObjectStore
from smart_ads.application.legacy_surface_verification import S17_RETIREMENT_ROLE_KEYS, S17StrictProfile
from smart_ads.application.stabilization_verification import S16_COMPLETION_RETENTION_ROLE_KEYS, S16_INCIDENT_EXEMPTION_ROLE_KEYS, S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts import ArtifactLocator, ClosedValidationError, P1Integrity
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, sort_artifact_locators,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, p1_content_digest
from smart_ads.contracts.legacy_deployment import (
    PERMITTED_SOURCE_ARTIFACT_TYPES,
    EffectiveOperation,
    LegacyDeploymentReadback,
    LegacyDeploymentStateSnapshot,
    LegacySurfaceEnumerationContract,
    compute_deployment_source_set_digest,
)
from smart_ads.contracts.legacy_inventory import (
    PLANE_PRESERVE_WRITE,
    PLANE_RETIRE_READ,
    PRESERVED_WRITE_CLASSES,
    ClassifiedOperation,
    LegacyReadEndpointInventory,
    compute_legacy_read_write_disjointness_digest,
    compute_legacy_static_source_set_digest,
    compute_preserved_write_id_set_digest,
    compute_retired_read_id_set_digest,
)
from smart_ads.contracts.migration_completion import MigrationCompletionRecord
from smart_ads.contracts.retirement import (
    RETIREMENT_ACTION,
    RETIREMENT_BUCKET_COUNT,
    RETIREMENT_DAG_SLOT,
    RETIREMENT_TARGET_KIND,
    RetirementExecutionResult,
    RetirementHourBucket,
    RetirementTarget,
    RetirementVerificationRecord,
    compute_retirement_bucket_window,
    compute_retirement_coverage_end_utc,
)
from smart_ads.contracts.seam import LegacySeamRelease
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s14_instances import _expect
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import make_ed25519_keypair, sign_and_store_envelope
from tests.governance._s16_cli_fixtures import S16World, seed_s16_world
from tests.unit._s16_readiness_fixtures import S16_ALL_SIGNER_NAMES, _strip, s16_identity_pins, s16_nested_pins
from tools.governance import p1 as gov_p1

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
S17_ALL_SIGNER_NAMES: tuple[str, ...] = tuple(dict.fromkeys((*S16_ALL_SIGNER_NAMES, *S17_RETIREMENT_ROLE_KEYS)))


def _expect_eq(observed: Any, expected: Any, message: str = "") -> None:
    detail = f"{message}: {observed!r} != {expected!r}" if message else f"{observed!r} != {expected!r}"
    _expect(observed == expected, detail)


def _raises_closed(fragment: str, fn: Callable[[], Any]) -> ClosedValidationError:
    with pytest.raises(ClosedValidationError) as info:
        fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value!r}")
    return info.value


def _iso_us(us: int, *, secs: bool = False) -> str:
    return (_EPOCH + datetime.timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%SZ" if secs else "%Y-%m-%dT%H:%M:%S.%fZ")


def _ts_us(value: str) -> int:
    return int((datetime.datetime.fromisoformat(value.replace("Z", "+00:00")) - _EPOCH).total_seconds() * 1_000_000)


def _pair(prefix: str, loc: ArtifactLocator) -> dict[str, Any]:
    return {f"{prefix}_locator": loc.to_dict(), f"{prefix}_digest": loc.content_digest}


def _capture_members(tag: str, ts_us: int, clock_loc: ArtifactLocator) -> dict[str, Any]:
    return {"captured_at_utc": _iso_us(ts_us), "clock_attestation_locator": clock_loc.to_dict(), "capture_method_version": f"cap-{tag}"}


def _surface_members(sources: tuple[ArtifactLocator, ...], ops: tuple[EffectiveOperation, ...]) -> dict[str, Any]:
    return {
        "deployment_source_locators": [s.to_dict() for s in sources],
        "deployment_source_set_digest": compute_deployment_source_set_digest(sources),
        "effective_operations": [o.to_dict() for o in ops],
    }


class _S17UnitVerifier:
    """Real Ed25519 P1 verifier supporting anchor-signed `entries` registries with signature caching."""

    def __init__(self, keys: Mapping[str, s14.Key], anchor_key: s14.Key) -> None:
        self._raw = {k.key_id: k.raw32 for k in keys.values()}
        self._anchor_id = anchor_key.key_id
        self._anchor_raw32 = anchor_key.raw32
        self._cache: set[tuple[str, str, str, str, str]] = set()
        self._rkids: dict[tuple[ArtifactLocator, bytes], set[str]] = {}

    def _verify_sig(self, env: dict[str, Any], domain: str, raw32: bytes, integ: P1Integrity, reg_dig: str) -> None:
        ckey = (domain, p1_content_digest(env), integ.key_id, integ.signature_base64 or "", reg_dig)
        if ckey in self._cache:
            return
        try:
            gov_p1.verify_envelope(copy.deepcopy(env), domain, raw32)
        except (KeyError, ValueError) as exc:
            raise ClosedValidationError(f"verifier: {exc!r}") from None
        self._cache.add(ckey)

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None:
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        env_dict = dict(envelope)
        if str(envelope["$schema"]) == "smart_ads/key_authorization_registry/v1":
            if integ.key_id != self._anchor_id or integ.key_registry_snapshot_locator is not None:
                raise ClosedValidationError("verifier: invalid root registry anchor")
            self._verify_sig(env_dict, domain_prefix, self._anchor_raw32, integ, "anchor")
            return
        if (rloc := integ.key_registry_snapshot_locator) is None:
            raise ClosedValidationError("verifier: key_registry_snapshot_locator required")
        rk = (rloc, store.get_bytes(rloc.object_ref))
        if (reg_kids := self._rkids.get(rk)) is None:
            reg = store.get_json_artifact(rloc)
            reg_kids = self._rkids[rk] = {e["key_id"] for e in reg.get("entries", ()) if isinstance(e, Mapping)} | set(reg.get("keys", ()))
        if integ.key_id not in reg_kids or integ.key_id not in self._raw:
            raise ClosedValidationError("verifier: key not in registry snapshot")
        self._verify_sig(env_dict, domain_prefix, self._raw[integ.key_id], integ, rloc.content_digest)


class FakeLegacySurfaceEnumerator:
    """Deterministic `LegacySurfaceEnumeratorPort` test adapter with optional replay-tamper override."""

    def __init__(
        self,
        sources: tuple[ArtifactLocator, ...],
        operations: tuple[EffectiveOperation, ...],
        *,
        tamper_ops: tuple[EffectiveOperation, ...] | None = None,
        tamper_sources: tuple[ArtifactLocator, ...] | None = None,
        by_source_digest: Mapping[str, tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]] | None = None,
    ) -> None:
        self.sources = sources
        self.operations = operations
        self.tamper_ops = tamper_ops
        self.tamper_sources = tamper_sources
        self.by_source_digest = dict(by_source_digest or {})

    def enumerate_legacy_surface(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        enumeration_contract_locator: ArtifactLocator,
        deployment_source_locators: tuple[ArtifactLocator, ...],
    ) -> tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]:
        _ = snapshot_locator, enumeration_contract_locator
        if self.tamper_sources is not None or self.tamper_ops is not None:
            return (
                self.sources if self.tamper_sources is None else self.tamper_sources,
                self.operations if self.tamper_ops is None else self.tamper_ops,
            )
        src_dig = compute_deployment_source_set_digest(deployment_source_locators)
        if src_dig in self.by_source_digest:
            return self.by_source_digest[src_dig]
        return self.sources, self.operations


@dataclass(frozen=True)
class RetirementInstants:
    """Strictly increasing causal instants of the seeded retirement effect, in epoch microseconds."""

    target_rb_us: int
    auth_us: int
    reserved_us: int
    resv_rb_us: int
    pre_rb_us: int
    effective_us: int
    result_done_us: int
    executed_us: int
    consumed_us: int
    proof_us: int

    @classmethod
    def after(cls, t_comp_us: int) -> RetirementInstants:
        return cls(*(t_comp_us + secs * 1_000_000 for secs in (180, 190, 200, 210, 220, 240, 300, 360, 420, 480)))


@dataclass(frozen=True)
class S17World:
    """Self-contained signed S15+S16+S17 store handle with fast in-memory cloning and profile factory."""

    keys: Mapping[str, s14.Key]
    verifier: _S17UnitVerifier
    store: InMemoryCellObjectStore
    reg_loc: ArtifactLocator
    s16_world: S16World
    up: SimpleNamespace
    enum_contract_loc: ArtifactLocator
    snap_loc: ArtifactLocator
    inv_rb_loc: ArtifactLocator
    target_rb_loc: ArtifactLocator
    resv_rb_loc: ArtifactLocator
    pre_rb_loc: ArtifactLocator
    inv_loc: ArtifactLocator
    sources: tuple[ArtifactLocator, ...]
    operations: tuple[EffectiveOperation, ...]
    classified_ops: tuple[ClassifiedOperation, ...]
    retired_ids: tuple[str, ...]
    preserved_ids: tuple[str, ...]
    ret_auth_loc: ArtifactLocator
    ret_resv_loc: ArtifactLocator
    ret_exec_loc: ArtifactLocator
    ret_cons_loc: ArtifactLocator
    ret_proof_loc: ArtifactLocator
    ret_res_loc: ArtifactLocator
    bucket_locs: tuple[ArtifactLocator, ...]
    ret_ver_loc: ArtifactLocator | None
    completion_loc: ArtifactLocator | None
    surface_enumerator: FakeLegacySurfaceEnumerator
    t_comp_us: int
    t_boundary_us: int
    t_eff_us: int
    t_cov_end_us: int
    at: RetirementInstants

    def clone(self) -> S17World:
        dst = InMemoryCellObjectStore()
        dst._blobs.update(self.store._blobs)
        return replace(self, store=dst)

    def sign_put(self, doc: Mapping[str, Any], role: str) -> ArtifactLocator:
        schema = str(doc["$schema"])
        key = self.keys[role]
        body = {**_strip(doc), "integrity": P1Integrity(key.key_id, self.reg_loc).to_dict()}
        signed = gov_p1.sign_envelope(body, ADR_P1_DOMAIN_PREFIXES[schema], key.pem)
        return self.store.put_json_artifact(schema, signed)

    def make_clk(self, tag: str, ts_us: int, *, unc_ms: int = 10, role: str = "clock") -> ArtifactLocator:
        issued, until = _iso_us(ts_us - 60_000_000, secs=True), _iso_us(ts_us + 120_000_000, secs=True)
        return self.sign_put(ClockAttestation(f"clock:{tag}", _iso_us(ts_us), unc_ms, issued, until, 600).to_dict(), role)

    def make_profile(self, **overrides: Any) -> S17StrictProfile:
        base: dict[str, Any] = {
            "store": self.store, "signature_verifier": self.verifier,
            "role_key_ids": {r: self.keys[r].key_id for r in S16_STABILIZATION_ROLE_KEYS},
            **s16_nested_pins(self.keys),
            "incident_role_key_ids": {r: self.keys[r].key_id for r in S16_INCIDENT_EXEMPTION_ROLE_KEYS},
            "retention_role_key_ids": {r: self.keys[r].key_id for r in S16_COMPLETION_RETENTION_ROLE_KEYS},
            "retirement_role_key_ids": {r: self.keys[r].key_id for r in S17_RETIREMENT_ROLE_KEYS},
            "expected_clock_key_id": self.keys["clock"].key_id, **s16_identity_pins(),
            "routing_analyzer": Cpython312AstConsumerRoutingAnalyzer(),
            "surface_enumerator": self.surface_enumerator,
            "stabilization_retention_root_set_head_locator": self.up.ret_head_loc,
        }
        return S17StrictProfile(**{**base, **overrides})

    def make_readback(
        self, *, tag: str, ts_us: int, sources: tuple[ArtifactLocator, ...] | None = None,
        ops: tuple[EffectiveOperation, ...] | None = None, signer: str = "legacy_deployment_surface_verifier",
        **patch: Any,
    ) -> ArtifactLocator:
        srcs = self.sources if sources is None else sort_artifact_locators(sources, field_name="sources")
        eff_ops = self.operations if ops is None else ops
        base = _strip(self.store.get_json_artifact(self.pre_rb_loc))
        clk = self.make_clk(f"rb-{tag}", ts_us)
        return self.sign_put({**base, **_capture_members(tag, ts_us, clk), **_surface_members(srcs, eff_ops), **patch}, signer)

    def make_resnapshot_readback(self, *, tag: str, ts_us: int, **patch: Any) -> tuple[ArtifactLocator, FakeLegacySurfaceEnumerator]:
        """Readback over a fresh snapshot, `patch` applied to both; the returned enumerator replays it and the originals."""
        doc = {**_strip(self.store.get_json_artifact(self.snap_loc)), "snapshot_id": f"snap:{tag}", **patch}
        snap_loc = self.sign_put(doc, "legacy_deployment_control_plane")
        kept = tuple(s for s in self.sources if s != self.snap_loc)
        srcs = sort_artifact_locators((*kept, snap_loc), field_name="sources")
        rb_loc = self.make_readback(tag=tag, ts_us=ts_us, sources=srcs, legacy_deployment_state_snapshot_locator=snap_loc.to_dict(), **patch)
        replays = {compute_deployment_source_set_digest(srcs): (srcs, self.operations)}
        return rb_loc, FakeLegacySurfaceEnumerator(self.sources, self.operations, by_source_digest=replays)


def make_s17_keys(tmp_dir: Path) -> dict[str, s14.Key]:
    return {name: s14.Key(*make_ed25519_keypair(tmp_dir, name)) for name in S17_ALL_SIGNER_NAMES}


def _s17_action_overrides() -> dict[str, tuple[tuple[str, str], ...]]:
    return {
        "legacy_deployment_control_plane": ((LegacyDeploymentStateSnapshot.SCHEMA, "sign"),),
        "legacy_surface_policy_owner": ((LegacySurfaceEnumerationContract.SCHEMA, "sign"),),
        "legacy_deployment_surface_verifier": ((LegacyDeploymentReadback.SCHEMA, "sign"),),
        "legacy_surface_verifier": ((LegacyReadEndpointInventory.SCHEMA, "sign"),),
        "retirement_authorizer": ((AuthorizationReceipt.SCHEMA, RETIREMENT_ACTION),),
        "retirement_executor": ((ExecutionReceipt.SCHEMA, RETIREMENT_ACTION), (RetirementExecutionResult.SCHEMA, "sign")),
        "retirement_verifier": ((RetirementVerificationRecord.SCHEMA, "sign"),),
        "completion_authority": ((MigrationCompletionRecord.SCHEMA, "sign"),),
    }


def _sign_put_fs(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    key = keys[role]
    return sign_and_store_envelope(store, _strip(doc), key.pem, registry_locator=reg, key_id=key.key_id)[1]


def _make_clk_fs(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, tag: str, ts_us: int, *, unc_ms: int = 10) -> ArtifactLocator:
    issued, until = _iso_us(ts_us - 60_000_000, secs=True), _iso_us(ts_us + 120_000_000, secs=True)
    return _sign_put_fs(store, keys, reg, ClockAttestation(f"clock:{tag}", _iso_us(ts_us), unc_ms, issued, until, 600).to_dict(), "clock")


def _extract_upstream(w16: S16World, store: Any, keys: Mapping[str, s14.Key]) -> SimpleNamespace:
    cut_loc, cut_proof_loc = w16.locs["cut_loc"], w16.locs["cut_proof"]
    cut_doc = store.get_json_artifact(cut_loc)
    g4_loc = ArtifactLocator.from_dict(cut_doc["gate4_verification_record_locator"])
    g4_doc = store.get_json_artifact(g4_loc)
    man_loc = ArtifactLocator.from_dict(g4_doc["manifest_locator"])
    man_doc = store.get_json_artifact(man_loc)
    slots = {s["slot"]: ArtifactLocator.from_dict(s["locator"]) for s in man_doc["prerequisite_locators"]}
    seam_loc = ArtifactLocator.from_dict(g4_doc["legacy_seam_release_locator"])
    seam_rel = LegacySeamRelease.from_dict(store.get_json_artifact(seam_loc), require_signed=True)
    bound_loc = ArtifactLocator.from_dict(store.get_json_artifact(slots["gov1_convergence"])["wheel_boundary_report_locator"])
    wheel_prov_loc = ArtifactLocator.from_dict(store.get_json_artifact(bound_loc)["wheel_build_provenance_locator"])
    wprov = store.get_json_artifact(wheel_prov_loc)
    cap_git = GitArtifactProvenance("aiconnai/smart-ads", wprov["source_commit_sha"], "src/smart_ads/application/legacy_surface_verification.py", compute_git_blob_oid(b"cap"), "sha256:" + hashlib.sha256(b"cap").hexdigest(), "2026-11-11T02:58:00Z")
    cap_git_loc = _sign_put_fs(store, keys, w16.registry_loc, cap_git.to_dict(), "git_provenance_verifier")
    return SimpleNamespace(
        run_loc=ArtifactLocator.from_dict(cut_doc["migration_run_context_locator"]), cut_loc=cut_loc, cut_proof_loc=cut_proof_loc,
        cut_doc=cut_doc, g4_loc=g4_loc, g4_doc=g4_doc, man_loc=man_loc, man_dig=g4_doc["manifest_digest"],
        mvr_loc=ArtifactLocator.from_dict(g4_doc["manifest_validation_record_locator"]),
        att_loc=ArtifactLocator.from_dict(g4_doc["readiness_attestation_locator"]),
        rep_loc=ArtifactLocator.from_dict(g4_doc["readiness_attestation_effect_proof_locator"]),
        ff_loc=ArtifactLocator.from_dict(cut_doc["consumer_feature_flag_contract_locator"]),
        del_loc=ArtifactLocator.from_dict(cut_doc["ibvi_ads_delegation_contract_locator"]),
        dep_res_loc=ArtifactLocator.from_dict(store.get_json_artifact(slots["deployment_config_effect_proof"])["action_result_locator"]),
        seam_loc=seam_loc, seam_rel=seam_rel, seam_contract_loc=seam_rel.seam_contract_locator,
        seam_prov_loc=seam_rel.seam_git_artifact.git_provenance_locator,
        wheel_prov_loc=wheel_prov_loc, cap_git_loc=cap_git_loc,
        comp_loc=w16.locs["comp"], comp_doc=store.get_json_artifact(w16.locs["comp"]), ret_head_loc=w16.ret_head_loc,
    )


def _build_ops_and_sources(up: SimpleNamespace, snap_loc: ArtifactLocator) -> tuple[
    tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...], tuple[ClassifiedOperation, ...], tuple[str, ...], tuple[str, ...]
]:
    sources = sort_artifact_locators((up.ff_loc, up.dep_res_loc, up.seam_prov_loc, up.del_loc, snap_loc, up.seam_contract_loc), field_name="sources")
    refs = (up.ff_loc, up.seam_prov_loc)
    raw_specs: list[tuple[str, str, str, str, str, str, str | None, ArtifactLocator | None]] = [
        ("op:read-01-campaigns", "http_read", "http", "GET", "/legacy/v1/campaigns", "inactive", None, up.ff_loc),
        ("op:read-02-insights", "mcp_read", "mcp", "POST", "legacy.get_insights", "active", None, None),
        *((f"op:write-{i:02d}-{cls}", "http_write", "http", "POST", f"/legacy/v1/{cls}", "active", cls, None) for i, cls in enumerate(PRESERVED_WRITE_CLASSES, start=1)),
    ]
    raw_specs.sort(key=lambda r: r[0].encode("utf-8"))
    eff_ops = tuple(EffectiveOperation(oid, kind, proto, mth, path, refs, state) for oid, kind, proto, mth, path, state, _, _ in raw_specs)
    cls_ops = tuple(ClassifiedOperation(oid, kind, proto, mth, path, refs, PLANE_RETIRE_READ if pcls is None else PLANE_PRESERVE_WRITE, pcls, ev) for oid, kind, proto, mth, path, _, pcls, ev in raw_specs)
    a_ids = tuple(op.operation_id for op in cls_ops if op.plane == PLANE_RETIRE_READ)
    b_ids = tuple(op.operation_id for op in cls_ops if op.plane == PLANE_PRESERVE_WRITE)
    return sources, eff_ops, cls_ops, a_ids, b_ids


def _build_contract_and_snapshot(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace, t_comp_us: int) -> tuple[ArtifactLocator, ArtifactLocator]:
    t_snap_us = t_comp_us + 60_000_000
    ec_loc = _sign_put_fs(store, keys, reg, {
        "$schema": LegacySurfaceEnumerationContract.SCHEMA, "enumeration_contract_id": "enum-contract:s17-01",
        "root_selectors": ["root:legacy-http", "root:legacy-mcp"], "traversal_algorithm_id": "algo:bfs-v1",
        "traversal_algorithm_digest": "sha256:" + "1" * 64, "normalization_algorithm_id": "algo:norm-v1",
        "normalization_algorithm_digest": "sha256:" + "2" * 64, "operation_id_derivation_id": "algo:opid-v1",
        "operation_id_derivation_digest": "sha256:" + "3" * 64, "completeness_check_ids": ["chk:routes", "chk:tools"],
        "permitted_source_artifact_types": list(PERMITTED_SOURCE_ARTIFACT_TYPES),
        "issued_at_utc": _iso_us(t_comp_us - 3_600_000_000), "valid_until_utc": _iso_us(t_comp_us + 30 * 86_400_000_000),
    }, "legacy_surface_policy_owner")
    roots = sort_artifact_locators((up.ff_loc, up.dep_res_loc, up.seam_prov_loc, up.del_loc, up.seam_contract_loc), field_name="roots")
    snap_loc = _sign_put_fs(store, keys, reg, {
        "$schema": LegacyDeploymentStateSnapshot.SCHEMA, "snapshot_id": "snap:s17-01", "migration_run_context_locator": up.run_loc.to_dict(),
        "environment_ref": "env:prod", "cell_ref": up.cut_doc["binding_ref"].replace("binding:", "cell:"), "captured_at_utc": _iso_us(t_snap_us),
        "clock_attestation_locator": _make_clk_fs(store, keys, reg, "snap", t_snap_us).to_dict(),
        "deployed_release_identity": up.seam_rel.protected_release_identity.to_dict(),
        "runtime_binary_digest": "sha256:" + "a" * 64, "effective_configuration_digest": "sha256:" + "b" * 64,
        "routing_digest": "sha256:" + "c" * 64, "service_graph_digest": "sha256:" + "d" * 64,
        "configured_source_root_locators": [r.to_dict() for r in roots], "linearization_id": "lin:s17-01",
    }, "legacy_deployment_control_plane")
    return ec_loc, snap_loc


def _build_surface_artifacts(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace, t_comp_us: int) -> SimpleNamespace:
    ec_loc, snap_loc = _build_contract_and_snapshot(store, keys, reg, up, t_comp_us)
    at, t_inv_us = RetirementInstants.after(t_comp_us), t_comp_us + 150_000_000
    sources, ops, cls_ops, a_ids, b_ids = _build_ops_and_sources(up, snap_loc)
    rb_common = {
        "$schema": LegacyDeploymentReadback.SCHEMA, "migration_run_context_locator": up.run_loc.to_dict(),
        **_pair("legacy_seam_release", up.seam_loc), **_surface_members(sources, ops),
        "environment_ref": "env:prod", "cell_ref": up.cut_doc["binding_ref"].replace("binding:", "cell:"),
        "deployed_release_identity": up.seam_rel.protected_release_identity.to_dict(), "runtime_binary_digest": "sha256:" + "a" * 64,
        "legacy_deployment_state_snapshot_locator": snap_loc.to_dict(), "legacy_surface_enumeration_contract_locator": ec_loc.to_dict(),
        "capture_tool_git_artifact_provenance_locator": up.cap_git_loc.to_dict(), "capture_tool_wheel_build_provenance_locator": up.wheel_prov_loc.to_dict(),
        "capture_algorithm_digest": "sha256:" + "4" * 64,
    }
    inv_rb_loc, target_rb_loc, resv_rb_loc, pre_rb_loc = (
        _sign_put_fs(store, keys, reg, {**rb_common, **_capture_members(tag, ts_us, _make_clk_fs(store, keys, reg, f"{tag}-rb", ts_us))}, "legacy_deployment_surface_verifier")
        for tag, ts_us in (("inv", t_comp_us + 120_000_000), ("target", at.target_rb_us), ("resv", at.resv_rb_us), ("pre", at.pre_rb_us))
    )
    inv_loc = _sign_put_fs(store, keys, reg, {
        "$schema": LegacyReadEndpointInventory.SCHEMA, "inventory_id": "inv:s17-01", "migration_run_context_locator": up.run_loc.to_dict(),
        **_pair("legacy_deployment_readback", inv_rb_loc), **_pair("legacy_seam_release", up.seam_loc),
        "release_commit_sha": up.seam_rel.protected_release_identity.commit_sha, "static_git_source_locators": [up.seam_prov_loc.to_dict()],
        "static_git_source_set_digest": compute_legacy_static_source_set_digest((up.seam_prov_loc,)), "classified_operations": [c.to_dict() for c in cls_ops],
        "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(a_ids), "preserved_write_operation_ids_digest": compute_preserved_write_id_set_digest(b_ids),
        "inventory_disjointness_digest": compute_legacy_read_write_disjointness_digest(a_ids, b_ids),
        "finalized_at_utc": _iso_us(t_inv_us), "clock_attestation_locator": _make_clk_fs(store, keys, reg, "inv", t_inv_us).to_dict(),
    }, "legacy_surface_verifier")
    return SimpleNamespace(ec_loc=ec_loc, snap_loc=snap_loc, inv_rb_loc=inv_rb_loc, target_rb_loc=target_rb_loc, resv_rb_loc=resv_rb_loc, pre_rb_loc=pre_rb_loc, inv_loc=inv_loc, sources=sources, ops=ops, cls_ops=cls_ops, a_ids=a_ids, b_ids=b_ids, at=at)


def _build_ret_result(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace, surf: SimpleNamespace, decom_dig: str) -> ArtifactLocator:
    return _sign_put_fs(store, keys, reg, {
        "$schema": RetirementExecutionResult.SCHEMA, "retirement_result_id": "ret-res:s17-01", "migration_run_context_locator": up.run_loc.to_dict(),
        **_pair("legacy_read_endpoint_inventory", surf.inv_loc),
        "decommission_configuration_digest": decom_dig, "tenant_ref": up.cut_doc["tenant_ref"], "binding_ref": up.cut_doc["binding_ref"],
        "target_resource_ref": "target:legacy-reads", "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(surf.a_ids),
        "actual_changed_operation_ids": list(surf.a_ids), "changed_preserved_operation_ids": [],
        **_pair("reservation_boundary_readback", surf.resv_rb_loc), **_pair("pre_effect_boundary_readback", surf.pre_rb_loc),
        "effective_retirement_at_utc": _iso_us(surf.at.effective_us), "completed_at_utc": _iso_us(surf.at.result_done_us),
        "clock_attestation_locator": _make_clk_fs(store, keys, reg, "ret-res", surf.at.result_done_us).to_dict(), "write_plane_and_ibvi_ads_preserved": True,
    }, "retirement_executor")


def _build_retirement_effect(store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace, surf: SimpleNamespace) -> SimpleNamespace:
    at, decom_dig, nonce = surf.at, "sha256:" + "f" * 64, "nonce-s17-ret-0001"
    subj = RetirementTarget(RETIREMENT_TARGET_KIND, up.run_loc, up.comp_loc, surf.inv_loc, surf.inv_loc.content_digest, surf.target_rb_loc, surf.target_rb_loc.content_digest, decom_dig, up.cut_doc["tenant_ref"], up.cut_doc["binding_ref"], "target:legacy-reads").to_dict()
    base = {"migration_run_context_locator": up.run_loc.to_dict(), "action": RETIREMENT_ACTION, "dag_slot": RETIREMENT_DAG_SLOT}
    preds = sort_artifact_locators((up.comp_loc, up.ret_head_loc), field_name="ret_preds")
    auth_loc = _sign_put_fs(store, keys, reg, {"$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:s17-ret-01", "subject": subj, "parameters_digest": "sha256:" + "e" * 64, "predecessor_locators": [p.to_dict() for p in preds], "approving_principal_ref": "principal:ret-01", "single_use_nonce": nonce, "issued_at_utc": _iso_us(at.auth_us), "valid_until_utc": _iso_us(at.auth_us + 3_600_000_000)}, "retirement_authorizer")
    resv_loc = _sign_put_fs(store, keys, reg, {"$schema": AuthorizationReservationRecord.SCHEMA, **base, "reservation_id": "resv:s17-ret-01", "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "single_use_nonce": nonce, "subject": subj, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": _iso_us(at.reserved_us)}, "reservation_service")
    res_loc = _build_ret_result(store, keys, reg, up, surf, decom_dig)
    exec_loc = _sign_put_fs(store, keys, reg, {"$schema": ExecutionReceipt.SCHEMA, **base, "execution_id": "exec:s17-ret-01", "authorization_locator": auth_loc.to_dict(), "reservation_locator": resv_loc.to_dict(), "single_use_nonce": nonce, "subject": subj, "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": _iso_us(at.executed_us)}, "retirement_executor")
    cons_loc = _sign_put_fs(store, keys, reg, {"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:s17-ret-01", "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "reservation_locator": resv_loc.to_dict(), "execution_locator": exec_loc.to_dict(), "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": _iso_us(at.consumed_us)}, "consumption_ledger")
    proof_loc = _sign_put_fs(store, keys, reg, {"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:s17-ret-01", "authorization_locator": auth_loc.to_dict(), "reservation_locator": resv_loc.to_dict(), "execution_locator": exec_loc.to_dict(), "consumption_locator": cons_loc.to_dict(), "action_result_locator": res_loc.to_dict(), "verified_at_utc": _iso_us(at.proof_us)}, "readiness_builder")
    return SimpleNamespace(auth_loc=auth_loc, resv_loc=resv_loc, exec_loc=exec_loc, cons_loc=cons_loc, proof_loc=proof_loc, res_loc=res_loc, t_eff_us=at.effective_us)


def _build_buckets_and_record(
    store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace,
    surf: SimpleNamespace, eff: SimpleNamespace, *, include_buckets: bool,
) -> tuple[tuple[ArtifactLocator, ...], ArtifactLocator | None, int]:
    t_eff_iso = _iso_us(eff.t_eff_us)
    t_cov_end_us = eff.t_eff_us + RETIREMENT_BUCKET_COUNT * 3_600_000_000
    if not include_buckets:
        return (), None, t_cov_end_us
    ret_dig = compute_retired_read_id_set_digest(surf.a_ids)
    obs = [{"operation_id": oid, "direct_call_count": 0} for oid in surf.a_ids]
    buckets: list[ArtifactLocator] = []
    for idx in range(RETIREMENT_BUCKET_COUNT):
        start_s, end_s = compute_retirement_bucket_window(t_eff_iso, idx)
        end_us = eff.t_eff_us + (idx + 1) * 3_600_000_000
        clk = _make_clk_fs(store, keys, reg, f"rbkt-{idx}", end_us - 500_000, unc_ms=500)
        hbs = [
            {"monitor_ref": "mon:a", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": _iso_us(end_us - 1_000_000), "clock_attestation_locator": clk.to_dict()},
            {"monitor_ref": "mon:b", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": _iso_us(end_us - 500_000), "clock_attestation_locator": clk.to_dict()},
        ]
        b_doc = {
            "$schema": RetirementHourBucket.SCHEMA, "bucket_id": f"ret-bkt:{idx:03d}",
            "migration_run_context_locator": up.run_loc.to_dict(),
            **_pair("retirement_execution_result", eff.res_loc), **_pair("legacy_read_endpoint_inventory", surf.inv_loc),
            "retired_read_operation_ids_digest": ret_dig, "effective_retirement_at_utc": t_eff_iso,
            "bucket_index": idx, "bucket_start_at_utc": start_s, "bucket_end_at_utc": end_s,
            "gateway_query_count": 100, "direct_legacy_read_call_count": 0, "retired_read_call_observations": obs,
            "routing_coverage_complete": True, "telemetry_source_ref": "telemetry:prom",
            "monitor_heartbeats": hbs, "retirement_slo_met": True, "evaluated_at_utc": end_s, "clock_attestation_locator": clk.to_dict(),
        }
        buckets.append(_sign_put_fs(store, keys, reg, b_doc, "monitoring_verifier"))
    cov_end = compute_retirement_coverage_end_utc(t_eff_iso)
    ver_clk = _make_clk_fs(store, keys, reg, "ret-ver", t_cov_end_us)
    ret_ver_loc = _sign_put_fs(store, keys, reg, {
        "$schema": RetirementVerificationRecord.SCHEMA, "verification_id": "ret-ver:s17-01",
        "migration_run_context_locator": up.run_loc.to_dict(), "retirement_effect_proof_locator": eff.proof_loc.to_dict(),
        **_pair("retirement_execution_result", eff.res_loc), **_pair("legacy_read_endpoint_inventory", surf.inv_loc),
        "effective_retirement_at_utc": t_eff_iso, "coverage_start_at_utc": t_eff_iso, "coverage_end_at_utc": cov_end,
        "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": RETIREMENT_BUCKET_COUNT, "gap_count": 0,
        "completed_at_utc": cov_end, "clock_attestation_locator": ver_clk.to_dict(),
    }, "retirement_verifier")
    return tuple(buckets), ret_ver_loc, t_cov_end_us


def _build_migration_completion(
    store: Any, keys: Mapping[str, s14.Key], reg: ArtifactLocator, up: SimpleNamespace,
    surf: SimpleNamespace, eff: SimpleNamespace, ret_ver_loc: ArtifactLocator, t_cov_end_us: int,
) -> ArtifactLocator:
    cut_ef = store.get_json_artifact(up.cut_proof_loc)
    t_fin_us = t_cov_end_us + 60_000_000
    comp_clk = _make_clk_fs(store, keys, reg, "mig-comp", t_fin_us)
    doc = {
        "$schema": MigrationCompletionRecord.SCHEMA, "completion_id": "mig-comp:s17-01",
        "migration_run_context_locator": up.run_loc.to_dict(),
        **_pair("legacy_seam_release", up.seam_loc),
        "readiness_manifest_locator": up.man_loc.to_dict(), "readiness_manifest_digest": up.man_dig,
        "manifest_validation_record_locator": up.mvr_loc.to_dict(), **_pair("readiness_attestation", up.att_loc),
        "readiness_attestation_effect_proof_locator": up.rep_loc.to_dict(),
        "cutover_authorization_locator": cut_ef["authorization_locator"], "cutover_reservation_locator": cut_ef["reservation_locator"],
        "cutover_execution_locator": cut_ef["execution_locator"], "cutover_consumption_locator": cut_ef["consumption_locator"],
        "cutover_effect_proof_locator": up.cut_proof_loc.to_dict(), **_pair("cutover_execution_result", up.cut_loc),
        **_pair("stabilization_period_completion_record", up.comp_loc),
        **_pair("stabilization_retention_root_set_head", up.ret_head_loc),
        "retirement_authorization_locator": eff.auth_loc.to_dict(), "retirement_reservation_locator": eff.resv_loc.to_dict(),
        "retirement_execution_locator": eff.exec_loc.to_dict(), "retirement_consumption_locator": eff.cons_loc.to_dict(),
        "retirement_effect_proof_locator": eff.proof_loc.to_dict(),
        **_pair("retirement_execution_result", eff.res_loc), **_pair("legacy_read_endpoint_inventory", surf.inv_loc),
        **_pair("retirement_verification_record", ret_ver_loc),
        "completed_at_utc": _iso_us(t_fin_us), "clock_attestation_locator": comp_clk.to_dict(),
    }
    return _sign_put_fs(store, keys, reg, doc, "completion_authority")


def build_s17_world(tmp_path: Path, *, include_buckets: bool = True, include_completion: bool = True) -> S17World:
    """Build a complete signed S15+S16+S17 world in an isolated `InMemoryCellObjectStore`."""
    keys = make_s17_keys(tmp_path / "keys")
    w16 = seed_s16_world(tmp_path / "s16", keys, include_completion=True, include_incident=False, action_overrides=_s17_action_overrides())
    fs_store = FilesystemCellObjectStore(w16.root)
    up = _extract_upstream(w16, fs_store, keys)
    t_comp_us = _ts_us(up.comp_doc["completed_at_utc"])
    surf = _build_surface_artifacts(fs_store, keys, w16.registry_loc, up, t_comp_us)
    eff = _build_retirement_effect(fs_store, keys, w16.registry_loc, up, surf)
    buckets, ret_ver_loc, t_cov_end_us = _build_buckets_and_record(fs_store, keys, w16.registry_loc, up, surf, eff, include_buckets=include_buckets)
    comp_rec_loc = _build_migration_completion(fs_store, keys, w16.registry_loc, up, surf, eff, ret_ver_loc, t_cov_end_us) if (include_buckets and include_completion and ret_ver_loc is not None) else None
    mem = InMemoryCellObjectStore()
    for ref in fs_store.iter_object_refs():
        mem._blobs[ref] = fs_store.get_bytes(ref)
    return S17World(
        keys=keys, verifier=_S17UnitVerifier(keys, keys["trust_anchor"]), store=mem, reg_loc=w16.registry_loc,
        s16_world=w16, up=up, enum_contract_loc=surf.ec_loc, snap_loc=surf.snap_loc,
        inv_rb_loc=surf.inv_rb_loc, target_rb_loc=surf.target_rb_loc, resv_rb_loc=surf.resv_rb_loc, pre_rb_loc=surf.pre_rb_loc, inv_loc=surf.inv_loc,
        sources=surf.sources, operations=surf.ops, classified_ops=surf.cls_ops, retired_ids=surf.a_ids, preserved_ids=surf.b_ids,
        ret_auth_loc=eff.auth_loc, ret_resv_loc=eff.resv_loc, ret_exec_loc=eff.exec_loc, ret_cons_loc=eff.cons_loc,
        ret_proof_loc=eff.proof_loc, ret_res_loc=eff.res_loc, bucket_locs=buckets, ret_ver_loc=ret_ver_loc,
        completion_loc=comp_rec_loc, surface_enumerator=FakeLegacySurfaceEnumerator(surf.sources, surf.ops),
        t_comp_us=t_comp_us, t_boundary_us=surf.at.target_rb_us, t_eff_us=eff.t_eff_us, t_cov_end_us=t_cov_end_us, at=surf.at,
    )
