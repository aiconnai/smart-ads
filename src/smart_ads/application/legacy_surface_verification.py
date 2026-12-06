"""Store-backed strict S17 legacy deployment snapshot, readback, and endpoint inventory verifiers (ADR-0001 §§11.4, 12.7)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Protocol, TypeVar, runtime_checkable

from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.predecessor_validators import (
    PREDECESSOR_P1_DOMAIN_PREFIXES, _CERTIFICATION_7A_SCHEMA, _GOV1_CONVERGENCE_SCHEMA, _WHEEL_BOUNDARY_SCHEMA,
    _WHEEL_PROVENANCE_CORE_KEYS, _WHEEL_PROVENANCE_SCHEMA, _check_store_and_verifier, _load_verified_p1_dict,
    _load_verified_p1_model, _ts_us, verify_stored_canonical_build_chain,
)
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity
from smart_ads.application.retention_service import _check_store_and_codec
from smart_ads.application.rollback_drill_checks import authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS, S16CheckContext, make_s16_check_context
from smart_ads.contracts.effects import _typed_locator
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.legacy_deployment import (
    EffectiveOperation, LegacyDeploymentReadback, LegacyDeploymentStateSnapshot, LegacySurfaceEnumerationContract,
    compute_deployment_source_set_digest,
)
from smart_ads.contracts.legacy_inventory import (
    PLANE_PRESERVE_WRITE, PLANE_RETIRE_READ, LegacyReadEndpointInventory, compute_legacy_static_source_set_digest,
    require_classification_matches_readback,
)
from smart_ads.contracts.migration_completion import MIGRATION_COMPLETION_RECORD_SCHEMA
from smart_ads.contracts.retention import RetentionRootSetHead
from smart_ads.contracts.retirement import (
    RETIREMENT_ACTION, RETIREMENT_EXECUTION_RESULT_SCHEMA, RETIREMENT_HOUR_BUCKET_SCHEMA, RETIREMENT_VERIFICATION_RECORD_SCHEMA,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_ed25519_key_id, validate_sha256_prefixed
from smart_ads.contracts.seam import LegacySeamRelease, WheelObjectLocator
from smart_ads.contracts.stabilization import StabilizationPeriodCompletionRecord
from smart_ads.ports.consumer import ConsumerRoutingAnalyzerPort, P1SignatureVerifierPort
from smart_ads.ports.storage import EnumerableCellObjectStorePort, ParquetLandingCodecPort

_T = TypeVar("_T")
_CANONICAL_REPO: Final[str] = "aiconnai/smart-ads"
_MAX_PREDECESSOR_SCAN_DEPTH: Final[int] = 128

S17_RETIREMENT_ROLE_KEYS: Final[tuple[str, ...]] = (
    "legacy_deployment_control_plane",
    "legacy_surface_policy_owner",
    "legacy_deployment_surface_verifier",
    "legacy_surface_verifier",
    "retirement_authorizer",
    "retirement_executor",
    "retirement_verifier",
    "completion_authority",
)

_READBACK_DESCENDANT_SCHEMAS: Final[frozenset[str]] = frozenset({
    LegacyDeploymentReadback.SCHEMA, LegacyReadEndpointInventory.SCHEMA, RETIREMENT_EXECUTION_RESULT_SCHEMA,
    RETIREMENT_HOUR_BUCKET_SCHEMA, RETIREMENT_VERIFICATION_RECORD_SCHEMA, MIGRATION_COMPLETION_RECORD_SCHEMA,
})


@runtime_checkable
class LegacySurfaceEnumeratorPort(Protocol):
    """Deterministic port re-enumerating legacy effective deployed operations from verified inputs."""

    def enumerate_legacy_surface(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        enumeration_contract_locator: ArtifactLocator,
        deployment_source_locators: tuple[ArtifactLocator, ...],
    ) -> tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]:
        """Return `(deployment_source_locators, effective_operations)` matching canonical sorting."""
        ...


def _check_retirement_roles(value: object, *, taken: set[str]) -> Mapping[str, str]:
    if not isinstance(value, Mapping) or set(value) != set(S17_RETIREMENT_ROLE_KEYS):
        raise ClosedValidationError(f"retirement_role_key_ids: must pin exactly {list(S17_RETIREMENT_ROLE_KEYS)!r}")
    checked = {role: validate_ed25519_key_id(value[role], field_name=f"retirement_role_key_ids[{role!r}]") for role in S17_RETIREMENT_ROLE_KEYS}
    vals = list(checked.values())
    if len(set(vals)) != len(vals):
        raise ClosedValidationError("retirement_role_key_ids: role key ids must be pairwise distinct")
    if taken & set(vals):
        raise ClosedValidationError("retirement_role_key_ids: keys must be disjoint from all S15/S16 roles and clock key")
    return MappingProxyType(checked)


def _require_pinned_signer(
    verifier: P1SignatureVerifierPort, record: Any, role: str, keys: Mapping[str, str], *, label: str, pins_name: str
) -> None:
    if isinstance(record, Mapping):
        raw = record.get("integrity")
        integ = None if raw is None else P1Integrity.from_dict(raw, require_signed=True)
    else:
        integ = getattr(record, "integrity", None)
    if integ is None:
        raise ClosedValidationError(f"{label}.integrity: signed integrity required")
    if integ.key_id != keys[role]:
        hist = getattr(verifier, "is_authenticated_historical_role_key", None)
        if not (callable(hist) and hist(integ, role)):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match {pins_name}[{role!r}]")


@dataclass(frozen=True, slots=True)
class S17StrictProfile:
    """Closed strict verification profile for all S17 verifiers (zero unsigned/unpinned opt-outs)."""

    store: EnumerableCellObjectStorePort
    signature_verifier: P1SignatureVerifierPort
    role_key_ids: Mapping[str, str]
    rollback_role_key_ids: Mapping[str, str]
    shadow_operator_key_ids: Mapping[str, str]
    shadow_effect_key_ids: Mapping[str, str]
    cert_7b_role_key_ids: Mapping[str, str]
    cert_7b_algorithm_digests: Mapping[str, str]
    incident_role_key_ids: Mapping[str, str]
    retention_role_key_ids: Mapping[str, str]
    retirement_role_key_ids: Mapping[str, str]
    expected_clock_key_id: str
    expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity
    expected_validator_identity: ExpectedValidatorIdentity
    routing_analyzer: ConsumerRoutingAnalyzerPort
    surface_enumerator: LegacySurfaceEnumeratorPort
    stabilization_retention_root_set_head_locator: ArtifactLocator
    parquet_codec: ParquetLandingCodecPort | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.store, EnumerableCellObjectStorePort) or not callable(getattr(self.store, "iter_object_refs", None)):
            raise ClosedValidationError("store: expected EnumerableCellObjectStorePort (iter_object_refs)")
        _check_store_and_verifier(self.store, self.signature_verifier, True)
        _check_store_and_codec(self.store, self.parquet_codec, True)
        if self.routing_analyzer is None or not isinstance(self.routing_analyzer, ConsumerRoutingAnalyzerPort) or not callable(getattr(self.routing_analyzer, "analyze_consumer_routing", None)):
            raise ClosedValidationError("routing_analyzer: expected ConsumerRoutingAnalyzerPort")
        if self.surface_enumerator is None or not isinstance(self.surface_enumerator, LegacySurfaceEnumeratorPort) or not callable(getattr(self.surface_enumerator, "enumerate_legacy_surface", None)):
            raise ClosedValidationError("surface_enumerator: expected LegacySurfaceEnumeratorPort")
        head_loc = _typed_locator(self.stabilization_retention_root_set_head_locator, field_name="stabilization_retention_root_set_head_locator", expected_type=RetentionRootSetHead.SCHEMA)
        ctx = make_s16_check_context(
            store=self.store, signature_verifier=self.signature_verifier, require_signed=True, role_key_ids=self.role_key_ids,
            allow_unpinned=False, expected_clock_key_id=self.expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS,
            rollback_role_key_ids=self.rollback_role_key_ids, shadow_operator_key_ids=self.shadow_operator_key_ids,
            shadow_effect_key_ids=self.shadow_effect_key_ids, cert_7b_role_key_ids=self.cert_7b_role_key_ids,
            cert_7b_algorithm_digests=self.cert_7b_algorithm_digests, incident_role_key_ids=self.incident_role_key_ids,
            require_incident_roles=True, retention_role_key_ids=self.retention_role_key_ids, require_retention_roles=True,
            expected_gate4_verifier_identity=self.expected_gate4_verifier_identity, expected_validator_identity=self.expected_validator_identity,
            routing_analyzer=self.routing_analyzer,
        )
        taken: set[str] = {ctx.clock_key_id or ""}
        for grp in (ctx.role_key_ids, ctx.rollback_role_key_ids, ctx.shadow_operator_key_ids, ctx.shadow_effect_key_ids, ctx.cert_7b_role_key_ids, ctx.incident_role_key_ids, ctx.retention_role_key_ids):
            if grp is not None:
                taken.update(grp.values())
        ret_roles = _check_retirement_roles(self.retirement_role_key_ids, taken=taken)
        for attr, val in (
            ("role_key_ids", ctx.role_key_ids), ("rollback_role_key_ids", ctx.rollback_role_key_ids),
            ("shadow_operator_key_ids", ctx.shadow_operator_key_ids), ("shadow_effect_key_ids", ctx.shadow_effect_key_ids),
            ("cert_7b_role_key_ids", ctx.cert_7b_role_key_ids), ("cert_7b_algorithm_digests", ctx.cert_7b_algorithm_digests),
            ("incident_role_key_ids", ctx.incident_role_key_ids), ("retention_role_key_ids", ctx.retention_role_key_ids),
            ("retirement_role_key_ids", ret_roles), ("expected_clock_key_id", ctx.clock_key_id),
            ("stabilization_retention_root_set_head_locator", head_loc),
        ):
            object.__setattr__(self, attr, val)

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        checked = _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
        return _load_verified_p1_model(self.store, checked, cls, signature_verifier=self.signature_verifier, require_signed=True, label=label)

    def load_dict(self, locator: object, schema: str, core_keys: frozenset[str] | None, *, label: str) -> dict[str, Any]:
        checked = _typed_locator(locator, field_name=label, expected_type=schema)
        return _load_verified_p1_dict(self.store, checked, expected_schema=schema, core_keys=core_keys, signature_verifier=self.signature_verifier, require_signed=True, label=label)

    def require_s17_signer(self, record: Any, role: str, *, label: str) -> None:
        if role not in self.retirement_role_key_ids:
            raise ClosedValidationError(f"retirement_role_key_ids: unknown S17 role {role!r}")
        _require_pinned_signer(self.signature_verifier, record, role, self.retirement_role_key_ids, label=label, pins_name="retirement_role_key_ids")

    def require_s16_signer(self, record: Any, role: str, *, label: str) -> None:
        for pins_name, mapping in (("role_key_ids", self.role_key_ids), ("retention_role_key_ids", self.retention_role_key_ids), ("incident_role_key_ids", self.incident_role_key_ids)):
            if role in mapping:
                _require_pinned_signer(self.signature_verifier, record, role, mapping, label=label, pins_name=pins_name)
                return
        raise ClosedValidationError(f"s16 role pins: unknown S16 role {role!r}")

    def retirement_effect_keys(self) -> Mapping[str, str]:
        return MappingProxyType({
            "authorization": self.retirement_role_key_ids["retirement_authorizer"],
            "reservation": self.role_key_ids["reservation_service"],
            "execution": self.retirement_role_key_ids["retirement_executor"],
            "consumption": self.role_key_ids["consumption_ledger"],
            "effect_proof": self.role_key_ids["readiness_builder"],
        })

    def s16_ctx(self) -> S16CheckContext:
        return S16CheckContext(
            store=self.store, verifier=self.signature_verifier, require_signed=True, allow_unpinned=False,
            role_key_ids=self.role_key_ids, clock_key_id=self.expected_clock_key_id, parquet_codec=self.parquet_codec,
            rollback_role_key_ids=self.rollback_role_key_ids, shadow_operator_key_ids=self.shadow_operator_key_ids,
            shadow_effect_key_ids=self.shadow_effect_key_ids, cert_7b_role_key_ids=self.cert_7b_role_key_ids,
            cert_7b_algorithm_digests=self.cert_7b_algorithm_digests, incident_role_key_ids=self.incident_role_key_ids,
            retention_role_key_ids=self.retention_role_key_ids,
            expected_gate4_verifier_identity=self.expected_gate4_verifier_identity,
            expected_validator_identity=self.expected_validator_identity, routing_analyzer=self.routing_analyzer,
        )

    def s16_stabilization_kwargs(self) -> dict[str, Any]:
        return {
            "store": self.store, "retention_root_set_head_locator": self.stabilization_retention_root_set_head_locator,
            "role_key_ids": self.role_key_ids, "rollback_role_key_ids": self.rollback_role_key_ids,
            "shadow_operator_key_ids": self.shadow_operator_key_ids, "shadow_effect_key_ids": self.shadow_effect_key_ids,
            "cert_7b_role_key_ids": self.cert_7b_role_key_ids, "cert_7b_algorithm_digests": self.cert_7b_algorithm_digests,
            "incident_role_key_ids": self.incident_role_key_ids, "retention_role_key_ids": self.retention_role_key_ids,
            "expected_gate4_verifier_identity": self.expected_gate4_verifier_identity,
            "expected_validator_identity": self.expected_validator_identity, "signature_verifier": self.signature_verifier,
            "require_signed": True, "allow_unpinned": False, "expected_clock_key_id": self.expected_clock_key_id,
            "routing_analyzer": self.routing_analyzer,
        }


@dataclass(frozen=True, slots=True)
class VerifiedLegacySurfaceEnumerationContract:
    """Verified signed `legacy_surface_enumeration_contract/v1`."""
    contract: LegacySurfaceEnumerationContract
    contract_locator: ArtifactLocator


@dataclass(frozen=True, slots=True)
class VerifiedLegacyDeploymentStateSnapshot:
    """Verified signed `legacy_deployment_state_snapshot/v1` with authenticated capture clock bounds."""
    snapshot: LegacyDeploymentStateSnapshot
    snapshot_locator: ArtifactLocator
    clock_lower_us: int
    clock_upper_us: int


@dataclass(frozen=True, slots=True)
class VerifiedLegacyDeploymentReadback:
    """Verified signed `legacy_deployment_readback/v1` bound to snapshot, contract, seam release, and replay."""
    readback: LegacyDeploymentReadback
    readback_locator: ArtifactLocator
    snapshot: LegacyDeploymentStateSnapshot
    enumeration_contract: LegacySurfaceEnumerationContract
    seam_release: LegacySeamRelease
    clock_lower_us: int
    clock_upper_us: int


@dataclass(frozen=True, slots=True)
class VerifiedLegacyReadEndpointInventory:
    """Verified signed `legacy_read_endpoint_inventory/v1` with retired-read (A) and preserved-write (B) IDs."""
    inventory: LegacyReadEndpointInventory
    inventory_locator: ArtifactLocator
    readback: LegacyDeploymentReadback
    seam_release: LegacySeamRelease
    retired_read_operation_ids: tuple[str, ...]
    preserved_write_operation_ids: tuple[str, ...]
    clock_lower_us: int
    clock_upper_us: int


def _require_profile(profile: object) -> S17StrictProfile:
    if type(profile) is not S17StrictProfile:
        raise ClosedValidationError("profile: expected S17StrictProfile")
    return profile


def _load_signed_s17(profile: S17StrictProfile, locator: object, cls: type[_T], role: str, *, loc_field: str, label: str) -> tuple[_T, ArtifactLocator]:
    loc = _typed_locator(locator, field_name=loc_field, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
    record = profile.model(loc, cls, label=label)
    same_locator(record.locator(), loc, field_name=f"{label}.locator")  # type: ignore[attr-defined]
    profile.require_s17_signer(record, role, label=label)
    return record, record.locator()  # type: ignore[attr-defined]


def _resolve_source_locator(profile: S17StrictProfile, loc: ArtifactLocator, *, label: str) -> dict[str, Any]:
    if loc.artifact_type in ADR_P1_DOMAIN_PREFIXES or loc.artifact_type in PREDECESSOR_P1_DOMAIN_PREFIXES:
        doc = profile.load_dict(loc, loc.artifact_type, None, label=label)
    else:
        raw = profile.store.get_json_artifact(loc)
        doc = dict(require_mapping(raw, label=label))
        if type(doc.get("$schema")) is not str or doc["$schema"] != loc.artifact_type:
            raise ClosedValidationError(f"{label}.$schema: expected {loc.artifact_type!r}")
        if ArtifactLocator.for_canonical_bytes(loc.artifact_type, canonicalize_jcs(doc)) != loc:
            raise ClosedValidationError(f"{label}: Layer-3 canonical JCS digest mismatch against locator")
    if loc.artifact_type == LegacyDeploymentStateSnapshot.SCHEMA:
        profile.require_s17_signer(doc, "legacy_deployment_control_plane", label=label)
    return doc


def _scan_payload_locators(node: Any, *, is_root: bool, depth: int, out: list[ArtifactLocator]) -> None:
    if depth > _MAX_PREDECESSOR_SCAN_DEPTH:
        raise ClosedValidationError("legacy_deployment_readback: predecessor JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        if not is_root and node.get("$schema") == ArtifactLocator.SCHEMA:
            out.append(ArtifactLocator.from_dict(node))
            return
        for key, val in node.items():
            if not (is_root and key == "integrity"):
                _scan_payload_locators(val, is_root=False, depth=depth + 1, out=out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _scan_payload_locators(item, is_root=False, depth=depth + 1, out=out)


def _check_predecessor_acyclic(
    profile: S17StrictProfile, loc: ArtifactLocator, *, readback_key: bytes, visiting: set[bytes], visited: set[bytes], label: str
) -> None:
    loc_key = canonicalize_jcs(loc.to_dict())
    if loc_key == readback_key:
        raise ClosedValidationError(f"{label}: reverse edge to legacy_deployment_readback forbidden")
    if loc.artifact_type in _READBACK_DESCENDANT_SCHEMAS:
        raise ClosedValidationError(f"{label}: S17 descendant schema {loc.artifact_type!r} forbidden in predecessor")
    if loc_key in visiting:
        raise ClosedValidationError(f"{label}: cycle detected at {loc.object_ref!r}")
    if loc_key in visited:
        return
    visiting.add(loc_key)
    doc = _resolve_source_locator(profile, loc, label=label)
    if doc.get("action") == RETIREMENT_ACTION:
        raise ClosedValidationError(f"{label}: retirement effect artifact forbidden in readback predecessor")
    children: list[ArtifactLocator] = []
    _scan_payload_locators(doc, is_root=True, depth=0, out=children)
    for idx, child in enumerate(children):
        c_key = canonicalize_jcs(child.to_dict())
        if c_key == readback_key or child.artifact_type in _READBACK_DESCENDANT_SCHEMAS or c_key in visiting or (c_key not in visited and profile.store.has_object(child.object_ref)):
            _check_predecessor_acyclic(profile, child, readback_key=readback_key, visiting=visiting, visited=visited, label=f"{label}.child[{idx}]")
    visiting.remove(loc_key)
    visited.add(loc_key)


def _find_gov1_chain_for_wheel_prov(
    profile: S17StrictProfile, *, build_prov_loc: ArtifactLocator, wheel_prov: Mapping[str, Any], run_loc: ArtifactLocator, commit_sha: str
) -> tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    expected = (commit_sha, wheel_prov["build_run_id"], wheel_prov["wheel_digest"])
    run_jcs, prov_jcs = canonicalize_jcs(run_loc.to_dict()), canonicalize_jcs(build_prov_loc.to_dict())
    fallback: tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator] | None = None
    for ref in profile.store.iter_object_refs():
        raw = profile.store.get_bytes(ref)
        if not raw.startswith(b"{") or b'"smart_ads/gov1_convergence_record/v1"' not in raw:
            continue
        try:
            doc = loads_strict_json(raw)
        except (ClosedValidationError, UnicodeDecodeError, ValueError):
            continue
        if not isinstance(doc, Mapping) or doc.get("$schema") != _GOV1_CONVERGENCE_SCHEMA or not isinstance(doc.get("migration_run_context_locator"), Mapping):
            continue
        if canonicalize_jcs(doc["migration_run_context_locator"]) != run_jcs or (doc.get("source_commit_sha"), doc.get("build_run_id"), doc.get("wheel_digest")) != expected:
            continue
        bound_loc = ArtifactLocator.from_dict(doc["wheel_boundary_report_locator"], expected_type=_WHEEL_BOUNDARY_SCHEMA)
        cert7a_loc = ArtifactLocator.from_dict(doc["certification_7a_record_locator"], expected_type=_CERTIFICATION_7A_SCHEMA)
        gov1_loc = ArtifactLocator.for_canonical_bytes(_GOV1_CONVERGENCE_SCHEMA, canonicalize_jcs(doc))
        if not profile.store.has_object(bound_loc.object_ref):
            fallback = fallback or (bound_loc, cert7a_loc, gov1_loc)
            continue
        bound_doc = profile.store.get_json_artifact(bound_loc)
        if isinstance(bound_doc, Mapping) and isinstance(bound_doc.get("wheel_build_provenance_locator"), Mapping) and canonicalize_jcs(bound_doc["wheel_build_provenance_locator"]) == prov_jcs:
            return bound_loc, cert7a_loc, gov1_loc
    if fallback is not None:
        return fallback
    raise ClosedValidationError("legacy_deployment_readback: missing canonical build chain (gov1_convergence_record) for capture tool")


def _verify_capture_tool(profile: S17StrictProfile, rb: LegacyDeploymentReadback) -> None:
    capture_git = profile.model(rb.capture_tool_git_artifact_provenance_locator, GitArtifactProvenance, label="capture_tool_git_artifact_provenance")
    same_locator(ArtifactLocator.for_canonical_bytes(GitArtifactProvenance.SCHEMA, canonicalize_jcs(capture_git.to_dict())), rb.capture_tool_git_artifact_provenance_locator, field_name="capture_tool_git_artifact_provenance.locator")
    require_equal(capture_git.repository, _CANONICAL_REPO, field_name="capture_tool_git_artifact_provenance.repository")
    wheel_prov = profile.load_dict(rb.capture_tool_wheel_build_provenance_locator, _WHEEL_PROVENANCE_SCHEMA, _WHEEL_PROVENANCE_CORE_KEYS, label="capture_tool_wheel_build_provenance")
    wheel_obj = WheelObjectLocator.from_dict(wheel_prov["wheel"])
    wheel_digest = validate_sha256_prefixed(wheel_prov["wheel_digest"], field_name="capture_tool_wheel_build_provenance.wheel_digest")
    same_locator(ArtifactLocator.from_dict(wheel_prov["migration_run_context_locator"]), rb.migration_run_context_locator, field_name="capture_tool_wheel_build_provenance.migration_run_context_locator")
    require_equal(wheel_prov["source_commit_sha"], capture_git.commit_sha, field_name="capture_tool_wheel_build_provenance.source_commit_sha")
    bound_loc, cert7a_loc, gov1_loc = _find_gov1_chain_for_wheel_prov(
        profile, build_prov_loc=rb.capture_tool_wheel_build_provenance_locator, wheel_prov=wheel_prov,
        run_loc=rb.migration_run_context_locator, commit_sha=capture_git.commit_sha,
    )
    verify_stored_canonical_build_chain(
        profile.store, wheel_locator=wheel_obj, wheel_digest=wheel_digest,
        build_provenance_locator=rb.capture_tool_wheel_build_provenance_locator,
        wheel_boundary_report_locator=bound_loc, certification_7a_locator=cert7a_loc, gov1_convergence_locator=gov1_loc,
        expected_run_locator=rb.migration_run_context_locator, expected_commit_sha=capture_git.commit_sha,
        signature_verifier=profile.signature_verifier, require_signed=True,
    )


def verify_legacy_surface_enumeration_contract(
    contract_locator: ArtifactLocator, *, profile: S17StrictProfile, reference_time_utc: str | None = None
) -> VerifiedLegacySurfaceEnumerationContract:
    """Verify signed `legacy_surface_enumeration_contract/v1` and optional H-policy validity window."""
    checked = _require_profile(profile)
    contract, c_loc = _load_signed_s17(checked, contract_locator, LegacySurfaceEnumerationContract, "legacy_surface_policy_owner", loc_field="contract_locator", label="legacy_surface_enumeration_contract")
    if reference_time_utc is not None:
        ref_us = _ts_us(reference_time_utc, field_name="reference_time_utc")
        iss_us = _ts_us(contract.issued_at_utc, field_name="legacy_surface_enumeration_contract.issued_at_utc")
        unt_us = _ts_us(contract.valid_until_utc, field_name="legacy_surface_enumeration_contract.valid_until_utc")
        if not (iss_us <= ref_us < unt_us):
            raise ClosedValidationError("legacy_surface_enumeration_contract: reference_time_utc outside [issued_at_utc, valid_until_utc)")
    return VerifiedLegacySurfaceEnumerationContract(contract, c_loc)


def verify_legacy_deployment_state_snapshot(
    snapshot_locator: ArtifactLocator, *, profile: S17StrictProfile, stabilization_completion_locator: ArtifactLocator | None = None
) -> VerifiedLegacyDeploymentStateSnapshot:
    """Verify signed `legacy_deployment_state_snapshot/v1`, clock, source roots, and optional post-stabilization order."""
    checked = _require_profile(profile)
    snap, s_loc = _load_signed_s17(checked, snapshot_locator, LegacyDeploymentStateSnapshot, "legacy_deployment_control_plane", loc_field="snapshot_locator", label="legacy_deployment_state_snapshot")
    clk = authenticate_bound_clock(checked.s16_ctx(), snap.clock_attestation_locator, snap.captured_at_utc, label="legacy_deployment_state_snapshot")  # type: ignore[arg-type]
    for idx, root_loc in enumerate(snap.configured_source_root_locators):
        _resolve_source_locator(checked, root_loc, label=f"legacy_deployment_state_snapshot.configured_source_root_locators[{idx}]")
    if stabilization_completion_locator is not None:
        stab_loc = _typed_locator(stabilization_completion_locator, field_name="stabilization_completion_locator", expected_type=StabilizationPeriodCompletionRecord.SCHEMA)
        stab = checked.model(stab_loc, StabilizationPeriodCompletionRecord, label="stabilization_period_completion_record")
        same_locator(stab.locator(), stab_loc, field_name="stabilization_period_completion_record.locator")
        checked.require_s16_signer(stab, "stabilization_verifier", label="stabilization_period_completion_record")
        same_locator(snap.migration_run_context_locator, stab.migration_run_context_locator, field_name="legacy_deployment_state_snapshot.migration_run_context_locator")
        if clk.timestamp_us < _ts_us(stab.completed_at_utc, field_name="stabilization_period_completion_record.completed_at_utc"):
            raise ClosedValidationError("legacy_deployment_state_snapshot.captured_at_utc: precedes stabilization completion")
    return VerifiedLegacyDeploymentStateSnapshot(snap, s_loc, clk.lower_us, clk.upper_us)


def _check_readback_bindings(rb: LegacyDeploymentReadback, snap: LegacyDeploymentStateSnapshot, seam_release: LegacySeamRelease) -> None:
    same_locator(rb.migration_run_context_locator, snap.migration_run_context_locator, field_name="legacy_deployment_readback.migration_run_context_locator")
    same_locator(rb.migration_run_context_locator, seam_release.migration_run_context_locator, field_name="legacy_deployment_readback.migration_run_context_locator")
    require_equal(rb.environment_ref, snap.environment_ref, field_name="legacy_deployment_readback.environment_ref")
    require_equal(rb.cell_ref, snap.cell_ref, field_name="legacy_deployment_readback.cell_ref")
    require_equal(rb.deployed_release_identity, seam_release.protected_release_identity, field_name="legacy_deployment_readback.deployed_release_identity")
    require_equal(snap.deployed_release_identity, seam_release.protected_release_identity, field_name="legacy_deployment_state_snapshot.deployed_release_identity")
    require_equal(rb.runtime_binary_digest, snap.runtime_binary_digest, field_name="legacy_deployment_readback.runtime_binary_digest")
    if _ts_us(rb.captured_at_utc, field_name="legacy_deployment_readback.captured_at_utc") < _ts_us(snap.captured_at_utc, field_name="legacy_deployment_state_snapshot.captured_at_utc"):
        raise ClosedValidationError("legacy_deployment_readback.captured_at_utc: precedes snapshot.captured_at_utc")


def verify_legacy_deployment_readback(
    readback_locator: ArtifactLocator, *, profile: S17StrictProfile, stabilization_completion_locator: ArtifactLocator | None = None
) -> VerifiedLegacyDeploymentReadback:
    """Verify signed `legacy_deployment_readback/v1`, snapshot, contract, seam parity, build chain, DAG acyclicity, and replay."""
    checked = _require_profile(profile)
    rb, rb_loc = _load_signed_s17(checked, readback_locator, LegacyDeploymentReadback, "legacy_deployment_surface_verifier", loc_field="readback_locator", label="legacy_deployment_readback")
    clk = authenticate_bound_clock(checked.s16_ctx(), rb.clock_attestation_locator, rb.captured_at_utc, label="legacy_deployment_readback")  # type: ignore[arg-type]
    snap = verify_legacy_deployment_state_snapshot(rb.legacy_deployment_state_snapshot_locator, profile=checked, stabilization_completion_locator=stabilization_completion_locator).snapshot
    enum_contract = verify_legacy_surface_enumeration_contract(rb.legacy_surface_enumeration_contract_locator, profile=checked, reference_time_utc=rb.captured_at_utc).contract
    seam_release = checked.model(rb.legacy_seam_release_locator, LegacySeamRelease, label="legacy_seam_release")
    same_locator(seam_release.locator(), rb.legacy_seam_release_locator, field_name="legacy_seam_release.locator")
    checked.require_s16_signer(seam_release, "protected_release_verifier", label="legacy_seam_release")
    _check_readback_bindings(rb, snap, seam_release)
    _verify_capture_tool(checked, rb)
    rb_key, visiting, visited = canonicalize_jcs(rb_loc.to_dict()), set(), set()
    for lbl, loc in (
        ("snapshot", rb.legacy_deployment_state_snapshot_locator), ("enumeration_contract", rb.legacy_surface_enumeration_contract_locator),
        ("capture_tool_git", rb.capture_tool_git_artifact_provenance_locator), ("capture_tool_wheel", rb.capture_tool_wheel_build_provenance_locator),
        *((f"deployment_source_locators[{i}]", sl) for i, sl in enumerate(rb.deployment_source_locators)),
    ):
        _check_predecessor_acyclic(checked, loc, readback_key=rb_key, visiting=visiting, visited=visited, label=f"legacy_deployment_readback.{lbl}")
    require_equal(compute_deployment_source_set_digest(rb.deployment_source_locators), rb.deployment_source_set_digest, field_name="legacy_deployment_readback.deployment_source_set_digest")
    enum_sources, enum_ops = checked.surface_enumerator.enumerate_legacy_surface(
        snapshot_locator=rb.legacy_deployment_state_snapshot_locator,
        enumeration_contract_locator=rb.legacy_surface_enumeration_contract_locator,
        deployment_source_locators=rb.deployment_source_locators,
    )
    if not isinstance(enum_sources, (list, tuple)) or not isinstance(enum_ops, (list, tuple)) or tuple(enum_sources) != rb.deployment_source_locators or tuple(enum_ops) != rb.effective_operations:
        raise ClosedValidationError("legacy_deployment_readback: replayed surface enumeration diverges from declared sources or effective_operations")
    return VerifiedLegacyDeploymentReadback(rb, rb_loc, snap, enum_contract, seam_release, clk.lower_us, clk.upper_us)


def verify_legacy_read_endpoint_inventory(
    inventory_locator: ArtifactLocator, *, profile: S17StrictProfile, stabilization_completion_locator: ArtifactLocator | None = None
) -> VerifiedLegacyReadEndpointInventory:
    """Verify signed `legacy_read_endpoint_inventory/v1`, readback, static Git sources, inactive evidence, and A/B partition."""
    checked = _require_profile(profile)
    inv, inv_loc = _load_signed_s17(checked, inventory_locator, LegacyReadEndpointInventory, "legacy_surface_verifier", loc_field="inventory_locator", label="legacy_read_endpoint_inventory")
    clk = authenticate_bound_clock(checked.s16_ctx(), inv.clock_attestation_locator, inv.finalized_at_utc, label="legacy_read_endpoint_inventory")  # type: ignore[arg-type]
    v_rb = verify_legacy_deployment_readback(inv.legacy_deployment_readback_locator, profile=checked, stabilization_completion_locator=stabilization_completion_locator)
    rb, seam_release = v_rb.readback, v_rb.seam_release
    same_locator(inv.legacy_seam_release_locator, rb.legacy_seam_release_locator, field_name="legacy_read_endpoint_inventory.legacy_seam_release_locator")
    require_equal(inv.legacy_seam_release_digest, seam_release.locator().content_digest, field_name="legacy_read_endpoint_inventory.legacy_seam_release_digest")
    require_equal(inv.release_commit_sha, seam_release.protected_release_identity.commit_sha, field_name="legacy_read_endpoint_inventory.release_commit_sha")
    same_locator(inv.migration_run_context_locator, rb.migration_run_context_locator, field_name="legacy_read_endpoint_inventory.migration_run_context_locator")
    for idx, git_loc in enumerate(inv.static_git_source_locators):
        git_prov = checked.model(git_loc, GitArtifactProvenance, label=f"legacy_read_endpoint_inventory.static_git_source_locators[{idx}]")
        same_locator(ArtifactLocator.for_canonical_bytes(GitArtifactProvenance.SCHEMA, canonicalize_jcs(git_prov.to_dict())), git_loc, field_name=f"legacy_read_endpoint_inventory.static_git_source_locators[{idx}].locator")
    require_equal(compute_legacy_static_source_set_digest(inv.static_git_source_locators), inv.static_git_source_set_digest, field_name="legacy_read_endpoint_inventory.static_git_source_set_digest")
    for idx, op in enumerate(inv.classified_operations):
        if op.inactive_evidence_locator is not None:
            _resolve_source_locator(checked, op.inactive_evidence_locator, label=f"legacy_read_endpoint_inventory.classified_operations[{idx}].inactive_evidence_locator")
    require_classification_matches_readback(inv.classified_operations, rb.effective_operations)
    if clk.timestamp_us < _ts_us(rb.captured_at_utc, field_name="legacy_deployment_readback.captured_at_utc"):
        raise ClosedValidationError("legacy_read_endpoint_inventory.finalized_at_utc: precedes readback.captured_at_utc")
    retired_ids = tuple(op.operation_id for op in inv.classified_operations if op.plane == PLANE_RETIRE_READ)
    preserved_ids = tuple(op.operation_id for op in inv.classified_operations if op.plane == PLANE_PRESERVE_WRITE)
    return VerifiedLegacyReadEndpointInventory(inv, inv_loc, rb, seam_release, retired_ids, preserved_ids, clk.lower_us, clk.upper_us)


def verify_reenumeration_equal(inventory: LegacyReadEndpointInventory, readback: LegacyDeploymentReadback) -> None:
    """Enforce exact identity and operation classification parity between finalized inventory and fresh readback."""
    if type(inventory) is not LegacyReadEndpointInventory:
        raise ClosedValidationError("inventory: expected LegacyReadEndpointInventory")
    if type(readback) is not LegacyDeploymentReadback:
        raise ClosedValidationError("readback: expected LegacyDeploymentReadback")
    same_locator(inventory.migration_run_context_locator, readback.migration_run_context_locator, field_name="reenumeration.migration_run_context_locator")
    same_locator(inventory.legacy_seam_release_locator, readback.legacy_seam_release_locator, field_name="reenumeration.legacy_seam_release_locator")
    require_equal(readback.deployed_release_identity.commit_sha, inventory.release_commit_sha, field_name="reenumeration.release_commit_sha")
    require_classification_matches_readback(inventory.classified_operations, readback.effective_operations)


__all__ = [
    "LegacySurfaceEnumeratorPort", "S17StrictProfile", "S17_RETIREMENT_ROLE_KEYS",
    "VerifiedLegacyDeploymentReadback", "VerifiedLegacyDeploymentStateSnapshot",
    "VerifiedLegacyReadEndpointInventory", "VerifiedLegacySurfaceEnumerationContract",
    "verify_legacy_deployment_readback", "verify_legacy_deployment_state_snapshot",
    "verify_legacy_read_endpoint_inventory", "verify_legacy_surface_enumeration_contract",
    "verify_reenumeration_equal",
]
