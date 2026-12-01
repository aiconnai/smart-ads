"""Live-read activation, reservation reconciliation and decomposition fork adjudication verifiers (ADR-0001 §§9.2, 12.4)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.gate3_verification import authenticate_clock_attestation
from smart_ads.application.predecessor_validators import (
    _DECOMP_HEAD_CORE_KEYS, _DECOMP_MANIFEST_CORE_KEYS, _load_verified_p1_dict,
    _load_verified_p1_model, _ts_us, _validate_decomposition_head_fields, _validate_decomposition_manifest_fields,
    _verify_stored_wheel_build_provenance,
)
from smart_ads.contracts.activation_reconciliation import (
    QUARANTINED_STATUS, ReservationReconciliationRecord, SmartAdsLiveReadActivationReceipt,
)
from smart_ads.contracts.consumer import ConsumerFeatureFlagContract, IbviAdsDelegationContract
from smart_ads.contracts.effects import (
    AuthorizationReceipt, AuthorizationReservationRecord, _safe_int, _strict_str, _typed_locator,
)
from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.scalars import (
    ClosedValidationError, require_exact_keys, require_mapping, validate_envelope_timestamp_utc, validate_hex40,
    validate_sha256_prefixed,
)
from smart_ads.contracts.seam import LegacySeamRelease
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_DECOMP_HEAD_SCHEMA: Final[str] = "smart_ads/decomposition_manifest_head/v1"
_DECOMP_MANIFEST_SCHEMA: Final[str] = "smart_ads/decomposition_manifest/v1"
_STEP2_SCHEMA: Final[str] = "smart_ads/legacy_step2_implementation_evidence/v1"
_STEP2_LABEL: Final[str] = "legacy_step2_implementation_evidence"
_STEP2_CORE_KEYS: Final[frozenset[str]] = frozenset(
    "$schema legacy_source_identity required_state readiness_evidence authorization_record"
    " w1_gate_protected_merge_sha wave1_protected_merges authority resolved_at_utc".split()
)
_STEP2_REQUIRED_STATE: Final[str] = "STEP2_IMPLEMENTATION_AUTHORIZED_RUNTIME_BLOCKED"
_W1_GATE_MERGE_SHA: Final[str] = "25cc756c5f46db9ee67f17844196c4301c977ad6"
_LEGACY_SOURCE_IDENTITY: Final[Mapping[str, str]] = MappingProxyType({
    "repository": "mbras-tech/mbras-campaigns", "commit_sha": "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d",
})
_WAVE1_PROTECTED_MERGES: Final[Mapping[str, str]] = MappingProxyType({
    "W1A": "b4d4537f4df56248df872c51ab3cd7e3d1aed098",
    "W1B-G": "020d3e0c4a48ef9f059645eeb07968f68499c43b",
    "W1B-P": "a26f055dc7f9a4847310f21d34ba019da87bcca6",
})
_STEP2_AUTHORITY: Final[Mapping[str, Any]] = MappingProxyType({
    "non_authorizing": True, "same_run": False, "expiry": None, "nonce": None, "reservation": None,
    "credential": None, "provider_call": None, "deployment": None, "execution": None,
    "slot_eligibility": "legacy_provenance_only",
})
_STEP2_PATH_EVIDENCE: Final[Mapping[str, tuple[str, str]]] = MappingProxyType({
    "readiness_evidence": ("DOCUMENTATION/IBVI_ADS_STEP2_READINESS_EVIDENCE.md", "state_present"),
    "authorization_record": ("DOCUMENTATION/IBVI_ADS_STEP2_AUTHORIZATION.md", "decision_authorized"),
})
_PATH_EVIDENCE_BASE_KEYS: Final[frozenset[str]] = frozenset(
    "path git_blob_oid file_content_sha256 byte_length introduced_by_commit introducing_pull_request"
    " last_modified_by_commit present_in_w1_gate_tree w1_gate_tree_blob_oid".split()
)
_FORBIDDEN_RUN_KEYS: Final[frozenset[str]] = frozenset({"run", "run_context", "run_id"})
_ALLOWED_RUN_KEYS: Final[frozenset[str]] = frozenset({"same_run"})
_ACTIVATION_LABEL: Final[str] = "smart_ads_live_read_activation_receipt"
_FORK_LABEL: Final[str] = "decomposition_fork_adjudication"
_HEAD_SHARED_FIELDS: Final[tuple[str, ...]] = (
    "repository", "commit_sha", "source_tree_oid", "scope_digest", "previous_head_locator", "head_epoch",
)


@dataclass(frozen=True, slots=True)
class VerifiedLiveReadActivation:
    """Verified eligibility-only activation receipt with its transitively verified Step-2 evidence."""

    activation: SmartAdsLiveReadActivationReceipt
    activation_locator: ArtifactLocator
    legacy_step2_evidence_locator: ArtifactLocator
    legacy_step2_evidence: Mapping[str, Any]
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class VerifiedReservationReconciliation:
    """Verified reconciliation record bound to its quarantined `in_doubt` reservation."""

    record: ReservationReconciliationRecord
    reconciliation_locator: ArtifactLocator
    quarantined_reservation: AuthorizationReservationRecord
    replacement_authorization: AuthorizationReceipt | None


@dataclass(frozen=True, slots=True)
class VerifiedForkAdjudication:
    """Verified decomposition fork adjudication over its resolved competing tips."""

    adjudication: DecompositionForkAdjudication
    adjudication_locator: ArtifactLocator
    observed_head: Mapping[str, Any]
    competing_tip_heads: tuple[Mapping[str, Any], ...]
    proposed_rebase_manifest_locator: ArtifactLocator | None


def _jcs_equal(left: object, right: object) -> bool:
    return canonicalize_jcs(left) == canonicalize_jcs(right)


# --- live-read activation + transitive Step-2 -------------------------------------------------------------


def _reject_run_or_gate2_keys(value: object, path: str) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            lowered = str(key).lower().replace("-", "_")
            if lowered not in _ALLOWED_RUN_KEYS and (
                "gate2" in lowered or "migration_run_context" in lowered
                or lowered in _FORBIDDEN_RUN_KEYS or lowered.startswith("run_")
            ):
                raise ClosedValidationError(f"{path}: forbidden run/gate2 key {key!r} on legacy Step-2 evidence")
            _reject_run_or_gate2_keys(child, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            _reject_run_or_gate2_keys(child, f"{path}[{idx}]")


def _validate_step2_path_evidence(raw: object, *, field: str) -> None:
    expected_path, presence_key = _STEP2_PATH_EVIDENCE[field]
    label = f"{_STEP2_LABEL}.{field}"
    m = require_exact_keys(raw, _PATH_EVIDENCE_BASE_KEYS | {presence_key}, label=label)
    if _strict_str(m["path"], field_name=f"{label}.path") != expected_path:
        raise ClosedValidationError(f"{label}.path: expected {expected_path!r}")
    for key in ("git_blob_oid", "introduced_by_commit", "last_modified_by_commit"):
        validate_hex40(_strict_str(m[key], field_name=f"{label}.{key}"), field_name=f"{label}.{key}")
    validate_sha256_prefixed(_strict_str(m["file_content_sha256"], field_name=f"{label}.file_content_sha256"), field_name=f"{label}.file_content_sha256")
    _safe_int(m["byte_length"], field_name=f"{label}.byte_length", minimum=1)
    if m["introducing_pull_request"] is not None:
        _safe_int(m["introducing_pull_request"], field_name=f"{label}.introducing_pull_request", minimum=1)
    if m[presence_key] is not True:
        raise ClosedValidationError(f"{label}.{presence_key}: expected JSON literal true")
    present = m["present_in_w1_gate_tree"]
    if type(present) is not bool:
        raise ClosedValidationError(f"{label}.present_in_w1_gate_tree: expected JSON bool")
    blob = m["w1_gate_tree_blob_oid"]
    if present:
        validate_hex40(_strict_str(blob, field_name=f"{label}.w1_gate_tree_blob_oid"), field_name=f"{label}.w1_gate_tree_blob_oid")
    elif blob is not None:
        raise ClosedValidationError(f"{label}.w1_gate_tree_blob_oid: must be null when present_in_w1_gate_tree is false")


def _validate_step2_wave1(raw: object) -> None:
    label = f"{_STEP2_LABEL}.wave1_protected_merges"
    m = require_exact_keys(raw, frozenset(_WAVE1_PROTECTED_MERGES), label=label)
    for merge_label, pinned_sha in _WAVE1_PROTECTED_MERGES.items():
        entry = require_exact_keys(m[merge_label], frozenset({"sha", "is_ancestor"}), label=f"{label}[{merge_label}]")
        if entry["sha"] != pinned_sha or entry["is_ancestor"] is not True:
            raise ClosedValidationError(f"{label}[{merge_label}]: expected pinned sha {pinned_sha!r} with is_ancestor true")


def _validate_step2_fields(raw: Mapping[str, Any]) -> None:
    label = _STEP2_LABEL
    _reject_run_or_gate2_keys(raw, label)
    if not _jcs_equal(require_mapping(raw["legacy_source_identity"], label=f"{label}.legacy_source_identity"), dict(_LEGACY_SOURCE_IDENTITY)):
        raise ClosedValidationError(f"{label}.legacy_source_identity: mismatch against pinned legacy baseline")
    if raw["required_state"] != _STEP2_REQUIRED_STATE:
        raise ClosedValidationError(f"{label}.required_state: expected {_STEP2_REQUIRED_STATE!r}")
    if raw["w1_gate_protected_merge_sha"] != _W1_GATE_MERGE_SHA:
        raise ClosedValidationError(f"{label}.w1_gate_protected_merge_sha: expected {_W1_GATE_MERGE_SHA!r}")
    authority = require_mapping(raw["authority"], label=f"{label}.authority")
    if not _jcs_equal(authority, dict(_STEP2_AUTHORITY)):
        raise ClosedValidationError(f"{label}.authority: must be the non-authorizing legacy_provenance_only block")
    for field in _STEP2_PATH_EVIDENCE:
        _validate_step2_path_evidence(raw[field], field=field)
    _validate_step2_wave1(raw["wave1_protected_merges"])
    validate_envelope_timestamp_utc(raw["resolved_at_utc"], field_name=f"{label}.resolved_at_utc")


def _verify_legacy_step2(
    store: CellObjectStorePort, activation: SmartAdsLiveReadActivationReceipt,
    step2_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> tuple[ArtifactLocator, dict[str, Any]]:
    """Resolve Step-2 evidence; with ``require_signed`` it must carry a signature the effective verifier accepts."""
    loc = _typed_locator(activation.legacy_step2_evidence_locator, field_name=f"{_STEP2_LABEL}_locator", expected_type=_STEP2_SCHEMA)
    raw = _load_verified_p1_dict(
        store, loc, expected_schema=_STEP2_SCHEMA, core_keys=_STEP2_CORE_KEYS,
        signature_verifier=step2_verifier, require_signed=require_signed, label=_STEP2_LABEL,
    )
    recomputed = ArtifactLocator.for_canonical_bytes(_STEP2_SCHEMA, canonicalize_jcs(raw)).content_digest
    if activation.legacy_step2_evidence_digest != recomputed or loc.content_digest != recomputed:
        raise ClosedValidationError(f"{_ACTIVATION_LABEL}.legacy_step2_evidence_digest: mismatch against resolved Step-2 bytes")
    _validate_step2_fields(raw)
    resolved_us = _ts_us(raw["resolved_at_utc"], field_name=f"{_STEP2_LABEL}.resolved_at_utc")
    if resolved_us > _ts_us(activation.issued_at_utc, field_name="activation.issued_at_utc"):
        raise ClosedValidationError(f"{_STEP2_LABEL}.resolved_at_utc: must not be later than activation issued_at_utc")
    return loc, raw


def _require_same(label: str, pairs: tuple[tuple[str, object, object], ...]) -> None:
    for name, actual, expected in pairs:
        if actual != expected:
            raise ClosedValidationError(f"{label}.{name}: mismatch against {_ACTIVATION_LABEL}")


def _load_bound_model(
    store: CellObjectStorePort, locator: ArtifactLocator, digest: str, cls: type, *, label: str, sig: Mapping[str, Any],
) -> Any:
    obj = _load_verified_p1_model(store, locator, cls, label=label, **sig)
    if obj.locator() != locator or obj.locator().content_digest != digest:
        raise ClosedValidationError(f"{label}: resolved digest mismatch against {_ACTIVATION_LABEL}")
    return obj


def _verify_consumer_contracts(
    store: CellObjectStorePort, act: SmartAdsLiveReadActivationReceipt, sig: Mapping[str, Any]
) -> None:
    deleg = _load_bound_model(
        store, act.ibvi_ads_delegation_contract_locator, act.ibvi_ads_delegation_contract_digest,
        IbviAdsDelegationContract, label="ibvi_ads_delegation_contract", sig=sig,
    )
    flag = _load_bound_model(
        store, act.consumer_feature_flag_contract_locator, act.consumer_feature_flag_contract_digest,
        ConsumerFeatureFlagContract, label="consumer_feature_flag_contract", sig=sig,
    )
    for label, obj in (("ibvi_ads_delegation_contract", deleg), ("consumer_feature_flag_contract", flag)):
        _require_same(label, (
            ("migration_run_context_locator", obj.migration_run_context_locator, act.migration_run_context_locator),
            ("consumer_repository", obj.consumer_repository, act.consumer_repository),
            ("consumer_commit_sha", obj.consumer_commit_sha, act.consumer_commit_sha),
        ))
    _require_same("consumer_feature_flag_contract", (
        ("ibvi_ads_delegation_contract_locator", flag.ibvi_ads_delegation_contract_locator, act.ibvi_ads_delegation_contract_locator),
    ))
    # The read plane is entered only through the flag's entrypoints, which must stay inside the delegated MCP allowlist.
    if any(ep.mcp_method not in deleg.allowed_mcp_methods for ep in flag.read_entrypoints):
        raise ClosedValidationError("consumer_feature_flag_contract.read_entrypoints: method outside delegated allowlist")


def _verify_activation_bindings(
    store: CellObjectStorePort, act: SmartAdsLiveReadActivationReceipt, sig: Mapping[str, Any]
) -> None:
    """Resolve and cross-check the run, build, seam, delegation and default-off feature-flag bindings."""
    _verify_stored_wheel_build_provenance(
        store, act.wheel_build_provenance_locator, expected_run_locator=act.migration_run_context_locator,
        expected_wheel_digest=act.wheel_digest, **sig,
    )
    seam = _load_bound_model(
        store, act.legacy_seam_release_locator, act.legacy_seam_release_digest, LegacySeamRelease,
        label="legacy_seam_release", sig=sig,
    )
    _require_same("legacy_seam_release", (
        ("migration_run_context_locator", seam.migration_run_context_locator, act.migration_run_context_locator),
    ))
    _verify_consumer_contracts(store, act, sig)


def _verify_activation_clock(
    clock: object, activation: SmartAdsLiveReadActivationReceipt, *, store: CellObjectStorePort,
    signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> tuple[int, int]:
    fresh = authenticate_clock_attestation(
        clock, field_name="clock", store=store, signature_verifier=signature_verifier, require_signed=require_signed,
    )
    lower_us, upper_us = fresh.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
    issued_us = _ts_us(activation.issued_at_utc, field_name="activation.issued_at_utc")
    valid_until_us = _ts_us(activation.valid_until_utc, field_name="activation.valid_until_utc")
    if lower_us < issued_us:
        raise ClosedValidationError("smart_ads_live_read_activation_receipt: clock lower bound precedes issued_at_utc")
    if upper_us > valid_until_us:
        raise ClosedValidationError("smart_ads_live_read_activation_receipt: clock upper bound exceeds valid_until_utc")
    return lower_us, upper_us


def verify_live_read_activation_receipt(
    *, store: CellObjectStorePort, activation_locator: ArtifactLocator,
    expected_run_context_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    step2_signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True,
) -> VerifiedLiveReadActivation:
    """Verify a stored activation receipt, its run/build/seam/consumer bindings and its Step-2 evidence.

    Step-2 evidence is authenticated with ``step2_signature_verifier`` (falling back to
    ``signature_verifier``) and must be signed whenever ``require_signed`` is true.
    """
    checked_loc = _typed_locator(activation_locator, field_name="activation_locator", expected_type=SmartAdsLiveReadActivationReceipt.SCHEMA)
    sig: dict[str, Any] = {"signature_verifier": signature_verifier, "require_signed": require_signed}
    activation = _load_verified_p1_model(
        store, checked_loc, SmartAdsLiveReadActivationReceipt, label=_ACTIVATION_LABEL, **sig,
    )
    if expected_run_context_locator is not None:
        expected_run = _typed_locator(expected_run_context_locator, field_name="expected_run_context_locator", expected_type=_RUN_CONTEXT_SCHEMA)
        if activation.migration_run_context_locator != expected_run:
            raise ClosedValidationError(f"{_ACTIVATION_LABEL}.migration_run_context_locator: run mismatch")
    step2_verifier = step2_signature_verifier if step2_signature_verifier is not None else signature_verifier
    step2_loc, step2_raw = _verify_legacy_step2(store, activation, step2_verifier, require_signed)
    _verify_activation_bindings(store, activation, sig)
    lower_us, upper_us = (None, None) if clock is None else _verify_activation_clock(clock, activation, store=store, **sig)
    return VerifiedLiveReadActivation(
        activation=activation, activation_locator=checked_loc, legacy_step2_evidence_locator=step2_loc,
        legacy_step2_evidence=MappingProxyType(step2_raw), clock_lower_us=lower_us, clock_upper_us=upper_us,
    )


# --- reservation reconciliation ---------------------------------------------------------------------------


def _check_reservation_binding(record: ReservationReconciliationRecord, reservation: AuthorizationReservationRecord) -> None:
    label = "reservation_reconciliation_record"
    if reservation.reservation_status != QUARANTINED_STATUS:
        raise ClosedValidationError(f"{label}: quarantined reservation_status must be {QUARANTINED_STATUS!r}")
    if reservation.in_doubt_reason != record.in_doubt_reason:
        raise ClosedValidationError(f"{label}.in_doubt_reason: mismatch against quarantined reservation")
    if reservation.reservation_id != record.quarantined_reservation_id:
        raise ClosedValidationError(f"{label}.quarantined_reservation_id: mismatch against quarantined reservation")
    if reservation.single_use_nonce != record.quarantined_single_use_nonce:
        raise ClosedValidationError(f"{label}.quarantined_single_use_nonce: mismatch against quarantined reservation")
    if reservation.migration_run_context_locator != record.migration_run_context_locator:
        raise ClosedValidationError(f"{label}.migration_run_context_locator: mismatch against quarantined reservation")
    if reservation.locator() != record.quarantined_reservation_locator or record.quarantined_reservation_digest != reservation.locator().content_digest:
        raise ClosedValidationError(f"{label}.quarantined_reservation_digest: digest parity mismatch")
    if _ts_us(record.reconciled_at_utc, field_name=f"{label}.reconciled_at_utc") < _ts_us(reservation.reserved_at_utc, field_name="reservation.reserved_at_utc"):
        raise ClosedValidationError(f"{label}.reconciled_at_utc: precedes quarantined reserved_at_utc")


def _check_replacement(
    replacement: AuthorizationReceipt, *, record: ReservationReconciliationRecord,
    reservation: AuthorizationReservationRecord, reconciliation_locator: ArtifactLocator,
) -> None:
    label = "replacement_authorization"
    if _ts_us(replacement.issued_at_utc, field_name=f"{label}.issued_at_utc") <= _ts_us(record.reconciled_at_utc, field_name="record.reconciled_at_utc"):
        raise ClosedValidationError(f"{label}.issued_at_utc: must be strictly after reconciled_at_utc")
    if replacement.locator().content_digest == reservation.authorization_receipt_digest:
        raise ClosedValidationError(f"{label}: must be distinct from the quarantined authorization receipt")
    if replacement.single_use_nonce == reservation.single_use_nonce:
        raise ClosedValidationError(f"{label}.single_use_nonce: must be fresh (distinct from quarantined nonce)")
    if replacement.action != reservation.action or replacement.dag_slot != reservation.dag_slot:
        raise ClosedValidationError(f"{label}: action/dag_slot mismatch against quarantined reservation")
    if canonicalize_jcs(replacement.subject.to_dict()) != canonicalize_jcs(reservation.subject.to_dict()):
        raise ClosedValidationError(f"{label}.subject: mismatch against quarantined reservation")
    if replacement.migration_run_context_locator != record.migration_run_context_locator:
        raise ClosedValidationError(f"{label}.migration_run_context_locator: run mismatch")
    if reconciliation_locator not in replacement.predecessor_locators:
        raise ClosedValidationError(f"{label}.predecessor_locators: must reference the reconciliation record")


def verify_reservation_reconciliation(
    *, store: CellObjectStorePort, reconciliation_locator: ArtifactLocator,
    replacement_authorization: AuthorizationReceipt | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True,
) -> VerifiedReservationReconciliation:
    """Verify a stored reconciliation record, its quarantined reservation and an optional fresh replacement."""
    checked_loc = _typed_locator(reconciliation_locator, field_name="reconciliation_locator", expected_type=ReservationReconciliationRecord.SCHEMA)
    record = _load_verified_p1_model(
        store, checked_loc, ReservationReconciliationRecord,
        signature_verifier=signature_verifier, require_signed=require_signed, label="reservation_reconciliation_record",
    )
    reservation = _load_verified_p1_model(
        store, record.quarantined_reservation_locator, AuthorizationReservationRecord,
        signature_verifier=signature_verifier, require_signed=require_signed, label="quarantined_reservation",
    )
    _check_reservation_binding(record, reservation)
    replacement: AuthorizationReceipt | None = None
    if replacement_authorization is not None:
        if type(replacement_authorization) is not AuthorizationReceipt:
            raise ClosedValidationError("replacement_authorization: expected AuthorizationReceipt")
        replacement = _load_verified_p1_model(
            store, replacement_authorization, AuthorizationReceipt,
            signature_verifier=signature_verifier, require_signed=require_signed, label="replacement_authorization",
        )
        _check_replacement(replacement, record=record, reservation=reservation, reconciliation_locator=checked_loc)
    return VerifiedReservationReconciliation(
        record=record, reconciliation_locator=checked_loc, quarantined_reservation=reservation,
        replacement_authorization=replacement,
    )


# --- decomposition fork adjudication ----------------------------------------------------------------------


def _load_head(
    store: CellObjectStorePort, locator: ArtifactLocator, *, label: str,
    signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> dict[str, Any]:
    """Load a head and its active `decomposition_manifest/v1`; the manifest digest comes from the resolved bytes."""
    sig: dict[str, Any] = {"signature_verifier": signature_verifier, "require_signed": require_signed}
    head = _load_verified_p1_dict(
        store, locator, expected_schema=_DECOMP_HEAD_SCHEMA, core_keys=_DECOMP_HEAD_CORE_KEYS, label=label, **sig,
    )
    declared = ArtifactLocator.from_dict(head["active_manifest_locator"], expected_type=_DECOMP_MANIFEST_SCHEMA)
    manifest = _load_verified_p1_dict(
        store, declared, expected_schema=_DECOMP_MANIFEST_SCHEMA, core_keys=_DECOMP_MANIFEST_CORE_KEYS,
        label=f"{label}.active_manifest", **sig,
    )
    resolved = ArtifactLocator.for_canonical_bytes(_DECOMP_MANIFEST_SCHEMA, canonicalize_jcs(manifest))
    _validate_decomposition_head_fields(
        head, head_locator=locator, manifest_locator=resolved, expected_manifest_digest=resolved.content_digest,
    )
    _validate_decomposition_manifest_fields(manifest, manifest_locator=resolved, update_kind=head["update_kind"])
    if head["scope_digest"] != jcs_sha256(manifest["source_inventory"]["inventory_scope"]):
        raise ClosedValidationError(f"{label}.scope_digest: mismatch against active manifest inventory_scope")
    return head


def _head_identity(head: Mapping[str, Any]) -> bytes:
    return canonicalize_jcs([head[k] for k in _HEAD_SHARED_FIELDS])


def _check_tip_consistency(adjudication: DecompositionForkAdjudication, tips: tuple[dict[str, Any], ...], observed: Mapping[str, Any]) -> None:
    label = _FORK_LABEL
    if len({_head_identity(tip) for tip in tips}) != 1:
        raise ClosedValidationError(f"{label}.competing_tip_locators: tips must share repository/commit/tree/scope/previous head/epoch")
    expected = (adjudication.repository, adjudication.commit_sha, adjudication.source_tree_oid, adjudication.scope_digest)
    for head in (*tips, observed):
        if tuple(head[k] for k in _HEAD_SHARED_FIELDS[:4]) != expected:
            raise ClosedValidationError(f"{label}: head source/scope identity mismatch against adjudication")


def _check_observed_head_binding(
    adjudication: DecompositionForkAdjudication, tips: tuple[dict[str, Any], ...], observed: Mapping[str, Any],
) -> None:
    """Bind the observed head to the fork: it is a competing tip or the tips' shared immediate predecessor."""
    obs = adjudication.observed_head_locator
    if obs in adjudication.competing_tip_locators:
        # Same-epoch divergence: every tip shares head_epoch and previous_head_locator.
        first = (tips[0]["head_epoch"], canonicalize_jcs(tips[0]["previous_head_locator"]))
        if any((t["head_epoch"], canonicalize_jcs(t["previous_head_locator"])) != first for t in tips):
            raise ClosedValidationError(f"{_FORK_LABEL}.competing_tip_locators: same-epoch divergence required")
        return
    if not _jcs_equal(obs.to_dict(), tips[0]["previous_head_locator"]):
        raise ClosedValidationError(
            f"{_FORK_LABEL}.observed_head_locator: must be a competing tip or the tips' shared previous head"
        )
    for tip in tips:
        if not _jcs_equal(tip["previous_head_locator"], obs.to_dict()) or tip["head_epoch"] != observed["head_epoch"] + 1:
            raise ClosedValidationError(f"{_FORK_LABEL}.competing_tip_locators: skipped tip or epoch gap from observed head")


def _check_active_head(adjudication: DecompositionForkAdjudication, active_head_locator: ArtifactLocator) -> None:
    label = _FORK_LABEL
    if adjudication.observed_head_locator != active_head_locator:
        raise ClosedValidationError(f"{label}.observed_head_locator: must equal active_head_locator")
    if active_head_locator in adjudication.rejected_tip_locators:
        raise ClosedValidationError(f"{label}.rejected_tip_locators: a rejected tip must not be the active head")


def _verify_rebase_manifest(
    store: CellObjectStorePort, adjudication: DecompositionForkAdjudication, active_head: Mapping[str, Any],
    proposed_locator: ArtifactLocator, *, signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> None:
    label = "proposed_rebase_manifest"
    kw: dict[str, Any] = {"core_keys": _DECOMP_MANIFEST_CORE_KEYS, "expected_schema": _DECOMP_MANIFEST_SCHEMA,
                          "signature_verifier": signature_verifier, "require_signed": require_signed}
    proposed = _load_verified_p1_dict(store, proposed_locator, label=label, **kw)
    _validate_decomposition_manifest_fields(proposed, manifest_locator=proposed_locator, update_kind="rebase")
    active_man_loc = ArtifactLocator.from_dict(active_head["active_manifest_locator"], expected_type=_DECOMP_MANIFEST_SCHEMA)
    if not _jcs_equal(proposed["supersedes_manifest_locator"], active_man_loc.to_dict()):
        raise ClosedValidationError(f"{label}.supersedes_manifest_locator: must equal active head active_manifest_locator")
    if proposed["correction_reason"] != adjudication.adjudication_id:
        raise ClosedValidationError(f"{label}.correction_reason: must equal adjudication.adjudication_id")
    active_manifest = _load_verified_p1_dict(store, active_man_loc, label="active_decomposition_manifest", **kw)
    if not _jcs_equal(proposed["source_inventory"], active_manifest["source_inventory"]):
        raise ClosedValidationError(f"{label}.source_inventory: must preserve the active manifest source inventory")
    if jcs_sha256(proposed["source_inventory"]["inventory_scope"]) != adjudication.scope_digest:
        raise ClosedValidationError(f"{label}.source_inventory.inventory_scope: scope digest mismatch against adjudication")
    if _ts_us(proposed["generated_at"], field_name=f"{label}.generated_at") <= _ts_us(active_manifest["generated_at"], field_name="active_manifest.generated_at"):
        raise ClosedValidationError(f"{label}.generated_at: must be strictly after the active manifest")


def verify_decomposition_fork_adjudication(
    *, store: CellObjectStorePort, adjudication_locator: ArtifactLocator,
    active_head_locator: ArtifactLocator | None = None, proposed_rebase_manifest_locator: ArtifactLocator | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True,
) -> VerifiedForkAdjudication:
    """Verify a stored fork adjudication, its competing tips and an optional proposed rebase manifest."""
    checked_loc = _typed_locator(adjudication_locator, field_name="adjudication_locator", expected_type=DecompositionForkAdjudication.SCHEMA)
    adjudication = _load_verified_p1_model(
        store, checked_loc, DecompositionForkAdjudication,
        signature_verifier=signature_verifier, require_signed=require_signed, label=_FORK_LABEL,
    )
    sig = {"signature_verifier": signature_verifier, "require_signed": require_signed}
    tips = tuple(
        _load_head(store, tip, label=f"competing_tip[{idx}]", **sig)
        for idx, tip in enumerate(adjudication.competing_tip_locators)
    )
    observed = _load_head(store, adjudication.observed_head_locator, label="observed_head", **sig)
    _check_tip_consistency(adjudication, tips, observed)
    _check_observed_head_binding(adjudication, tips, observed)
    checked_active: ArtifactLocator | None = None
    if active_head_locator is not None:
        checked_active = _typed_locator(active_head_locator, field_name="active_head_locator", expected_type=_DECOMP_HEAD_SCHEMA)
        _check_active_head(adjudication, checked_active)
    checked_proposed: ArtifactLocator | None = None
    if proposed_rebase_manifest_locator is not None:
        if checked_active is None:
            raise ClosedValidationError("proposed_rebase_manifest_locator: requires active_head_locator")
        checked_proposed = _typed_locator(proposed_rebase_manifest_locator, field_name="proposed_rebase_manifest_locator", expected_type=_DECOMP_MANIFEST_SCHEMA)
        _verify_rebase_manifest(store, adjudication, observed, checked_proposed, **sig)
    return VerifiedForkAdjudication(
        adjudication=adjudication, adjudication_locator=checked_loc, observed_head=MappingProxyType(observed),
        competing_tip_heads=tuple(MappingProxyType(t) for t in tips), proposed_rebase_manifest_locator=checked_proposed,
    )


__all__ = [
    "VerifiedForkAdjudication", "VerifiedLiveReadActivation", "VerifiedReservationReconciliation",
    "verify_decomposition_fork_adjudication", "verify_live_read_activation_receipt",
    "verify_reservation_reconciliation",
]
