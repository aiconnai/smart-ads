"""Store-backed verifier for non-PR4 four-record anti-replay effect proofs (ADR-0001 §§12.3–12.5).

Non-PR4 actions (shadow mode, cutover, rollback, ...) are not rows of `EFFECT_ACTION_MATRIX`, so their
envelopes cannot be parsed through the PR4 dataclasses. This module loads all five P1 records through
`_load_verified_p1_dict` (exact core keys, Layer-3 locator digest, Layer-2 content digest, Ed25519 via
`P1SignatureVerifierPort`) and then enforces the full chain over the verified dictionaries.

`derive_report_lineage_read_locators` re-derives a `ReportExecution`'s operational-read evidence set from its
signed `DatasetSnapshot` generation lineage instead of trusting the report's own list.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from types import MappingProxyType
from typing import Any, Final

from smart_ads.analytics.reporting import ReportExecution
from smart_ads.application.predecessor_validators import _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, _strict_id, _strict_str, _typed_locator, _validate_nonce, sort_artifact_locators,
)
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import (
    ClosedValidationError, require_mapping, validate_ed25519_key_id, validate_opaque_ref, validate_sha256_prefixed,
)
from smart_ads.domain.catalog import ActivePartitionHead, DatasetSnapshot, GenerationManifest
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_LABEL: Final[str] = "non_pr4_effect_proof"
_PRE_A = ("cutover_execution", "readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision")
_EFFECT_SLOT_PIN_ROLES: Final[Mapping[tuple[str, str], str]] = MappingProxyType({
    ("cutover_execution", "authorization"): "cutover_authorizer", ("incident_rollback", "authorization"): "incident_rollback_authorizer",
    **{(a, "authorization"): "readiness_authorizer" for a in _PRE_A[1:]},
    ("cutover_execution", "execution"): "cutover_executor", ("incident_rollback", "execution"): "rollback_executor",
    ("readiness_attestation_sign", "execution"): "readiness_attestation_executor", ("deployment_config_apply", "execution"): "deployment_verifier",
    ("workload_identity_provision", "execution"): "workload_identity_verifier",
    **{(a, s): r for a in (*_PRE_A, "incident_rollback", "shadow_mode_enable", "rollback_toggle") for s, r in (("reservation", "reservation_service"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))},
})
_ROLE_CLASSES: Final[Mapping[str, type[Any]]] = MappingProxyType({
    "authorization": AuthorizationReceipt,
    "reservation": AuthorizationReservationRecord,
    "execution": ExecutionReceipt,
    "consumption": AuthorizationConsumptionRecord,
    "effect_proof": EffectProof,
})
_ROLES: Final[frozenset[str]] = frozenset(_ROLE_CLASSES)
_ROLE_ID_FIELDS: Final[Mapping[str, str]] = MappingProxyType({
    "authorization": "authorization_id", "reservation": "reservation_id", "execution": "execution_id",
    "consumption": "consumption_id", "effect_proof": "effect_proof_id",
})
_PROOF_LINKS: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "authorization_locator"), ("reservation", "reservation_locator"),
    ("execution", "execution_locator"), ("consumption", "consumption_locator"),
)
_RESERVATION_OK_STATUSES: Final[frozenset[str]] = frozenset({"reserved", "consumed"})


def _loc(record: Mapping[str, Any], key: str, expected_type: str | None, *, role: str) -> ArtifactLocator:
    try:
        return ArtifactLocator.from_dict(record[key], expected_type=expected_type)
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"{_LABEL}.{role}.{key}: {exc}") from None
    except (KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{_LABEL}.{role}.{key}: malformed locator: {exc!r}") from None


def _check_expected_key_ids(expected_key_ids: object, *, require_signed: object, allow_unpinned: object) -> Mapping[str, str]:
    """Signed chains must pin all five roles unless ``allow_unpinned``; any supplied map must be complete."""
    if type(allow_unpinned) is not bool:
        raise ClosedValidationError("allow_unpinned: expected bool")
    if expected_key_ids is None:
        if require_signed is not False and not allow_unpinned:
            raise ClosedValidationError("expected_key_ids: required for signed chains (pass allow_unpinned=True to opt out)")
        return MappingProxyType({})
    if not isinstance(expected_key_ids, Mapping):
        raise ClosedValidationError("expected_key_ids: expected mapping of role -> key id")
    checked: dict[str, str] = {}
    for role, key_id in expected_key_ids.items():
        if type(role) is not str or role not in _ROLES:
            raise ClosedValidationError(f"expected_key_ids: unsupported role {role!r}")
        checked[role] = validate_ed25519_key_id(key_id, field_name=f"expected_key_ids[{role!r}]")
    if set(checked) != _ROLES:
        raise ClosedValidationError(f"expected_key_ids: partial role map; must pin exactly {sorted(_ROLES)!r}")
    return MappingProxyType(checked)


def _check_optional_bounds(required_predecessor_types: object, max_verified_at_utc_us: object) -> frozenset[str] | None:
    if max_verified_at_utc_us is not None and type(max_verified_at_utc_us) is not int:
        raise ClosedValidationError("max_verified_at_utc_us: expected int or None")
    if required_predecessor_types is None:
        return None
    if isinstance(required_predecessor_types, (str, bytes)) or not isinstance(required_predecessor_types, Collection):
        raise ClosedValidationError("required_predecessor_types: expected collection of schema ids")
    return frozenset(_strict_str(t, field_name="required_predecessor_types[]") for t in required_predecessor_types)


def _check_authorization_fields(auth: Mapping[str, Any], required_types: frozenset[str] | None) -> None:
    """`AuthorizationReceipt` semantics the dict loader cannot see: principal, parameters digest, predecessors."""
    label = f"{_LABEL}.authorization"
    principal = _strict_str(auth["approving_principal_ref"], field_name=f"{label}.approving_principal_ref")
    validate_opaque_ref(principal, field_name=f"{label}.approving_principal_ref", expected_prefix="principal")
    validate_sha256_prefixed(auth["parameters_digest"], field_name=f"{label}.parameters_digest")
    raw = auth["predecessor_locators"]
    if type(raw) is not list:
        raise ClosedValidationError(f"{label}.predecessor_locators: expected JSON list")
    try:
        preds = tuple(ArtifactLocator.from_dict(item) for item in raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{label}.predecessor_locators: {exc}") from None
    field = f"{label}.predecessor_locators"
    if sort_artifact_locators(preds, allow_empty=True, field_name=field) != preds:
        raise ClosedValidationError(f"{field}: must be strictly sorted unique by JCS bytes")
    missing = sorted((required_types or frozenset()) - {loc.artifact_type for loc in preds})
    if missing:
        raise ClosedValidationError(f"{field}: missing required predecessor types {missing!r}")


def _check_expectations(
    expected_action: object, expected_dag_slot: object, expected_result_schema: object,
    expected_result_locator: object, subject_validator: object,
) -> tuple[str, str, str, ArtifactLocator | None]:
    action = _strict_id(expected_action, field_name="expected_action")
    if action in EFFECT_ACTION_MATRIX:
        raise ClosedValidationError(f"expected_action: {action!r} is a PR4 action; use verify_four_record_effect_proof")
    slot = _strict_id(expected_dag_slot, field_name="expected_dag_slot")
    result_schema = _strict_id(expected_result_schema, field_name="expected_result_schema")
    result_loc: ArtifactLocator | None = None
    if expected_result_locator is not None:
        result_loc = _typed_locator(expected_result_locator, field_name="expected_result_locator", expected_type=result_schema)
    if subject_validator is not None and not callable(subject_validator):
        raise ClosedValidationError("subject_validator: expected callable or None")
    return action, slot, result_schema, result_loc


def _load_role(
    store: CellObjectStorePort, locator: ArtifactLocator, role: str, *,
    signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> dict[str, Any]:
    cls = _ROLE_CLASSES[role]
    return _load_verified_p1_dict(
        store, locator, expected_schema=cls.SCHEMA, core_keys=cls.CORE_KEYS,
        signature_verifier=signature_verifier, require_signed=require_signed, label=f"{_LABEL}.{role}",
    )


def _load_chain(
    store: CellObjectStorePort, proof_locator: ArtifactLocator, *,
    signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> dict[str, dict[str, Any]]:
    kw: dict[str, Any] = {"signature_verifier": signature_verifier, "require_signed": require_signed}
    proof = _load_role(store, proof_locator, "effect_proof", **kw)
    records: dict[str, dict[str, Any]] = {"effect_proof": proof}
    for role, key in _PROOF_LINKS:
        link = _loc(proof, key, _ROLE_CLASSES[role].SCHEMA, role="effect_proof")
        records[role] = _load_role(store, link, role, **kw)
    return records


def _check_identities(records: Mapping[str, Mapping[str, Any]], *, action: str, slot: str) -> ArtifactLocator:
    run_loc = _loc(records["authorization"], "migration_run_context_locator", RUN_CONTEXT_SCHEMA, role="authorization")
    for role, rec in records.items():
        _strict_id(rec[_ROLE_ID_FIELDS[role]], field_name=f"{_LABEL}.{role}.{_ROLE_ID_FIELDS[role]}")
        if _strict_str(rec["action"], field_name=f"{_LABEL}.{role}.action") != action:
            raise ClosedValidationError(f"{_LABEL}.{role}.action: expected {action!r}")
        if _strict_str(rec["dag_slot"], field_name=f"{_LABEL}.{role}.dag_slot") != slot:
            raise ClosedValidationError(f"{_LABEL}.{role}.dag_slot: expected {slot!r}")
        if _loc(rec, "migration_run_context_locator", RUN_CONTEXT_SCHEMA, role=role) != run_loc:
            raise ClosedValidationError(f"{_LABEL}.{role}.migration_run_context_locator: run mismatch")
    return run_loc


def _check_nonce(records: Mapping[str, Mapping[str, Any]]) -> None:
    nonces = {
        _validate_nonce(records[role]["single_use_nonce"], field_name=f"{_LABEL}.{role}.single_use_nonce")
        for role in ("authorization", "reservation", "execution", "consumption")
    }
    if len(nonces) != 1:
        raise ClosedValidationError(f"{_LABEL}: single_use_nonce mismatch across chain")


def _proof_link_locators(records: Mapping[str, Mapping[str, Any]], proof_locator: ArtifactLocator) -> dict[str, ArtifactLocator]:
    proof = records["effect_proof"]
    links = {role: _loc(proof, key, _ROLE_CLASSES[role].SCHEMA, role="effect_proof") for role, key in _PROOF_LINKS}
    links["effect_proof"] = proof_locator
    return links


def _check_cross_locators(
    records: Mapping[str, Mapping[str, Any]], links: Mapping[str, ArtifactLocator], *, result_schema: str,
) -> ArtifactLocator:
    auth_loc, resv_loc, exec_loc = links["authorization"], links["reservation"], links["execution"]
    resv, ex, cons = records["reservation"], records["execution"], records["consumption"]
    auth_t, resv_t, exec_t = AuthorizationReceipt.SCHEMA, AuthorizationReservationRecord.SCHEMA, ExecutionReceipt.SCHEMA
    res_loc = _loc(records["effect_proof"], "action_result_locator", result_schema, role="effect_proof")
    observed = (
        _loc(resv, "authorization_locator", auth_t, role="reservation"), resv["authorization_receipt_digest"],
        _loc(ex, "authorization_locator", auth_t, role="execution"), _loc(ex, "reservation_locator", resv_t, role="execution"),
        _loc(ex, "action_result_locator", result_schema, role="execution"),
        _loc(cons, "authorization_locator", auth_t, role="consumption"), cons["authorization_receipt_digest"],
        _loc(cons, "reservation_locator", resv_t, role="consumption"), _loc(cons, "execution_locator", exec_t, role="consumption"),
    )
    expected = (
        auth_loc, auth_loc.content_digest, auth_loc, resv_loc, res_loc,
        auth_loc, auth_loc.content_digest, resv_loc, exec_loc,
    )
    if observed != expected:
        raise ClosedValidationError(f"{_LABEL}: four-record locator/digest chain mismatch")
    return res_loc


def _check_statuses(records: Mapping[str, Mapping[str, Any]]) -> None:
    resv = records["reservation"]
    status = _strict_str(resv["reservation_status"], field_name=f"{_LABEL}.reservation.reservation_status")
    if status not in _RESERVATION_OK_STATUSES or resv["in_doubt_reason"] is not None:
        raise ClosedValidationError(f"{_LABEL}.reservation.reservation_status: rejected {status!r} (in_doubt forbidden)")
    if _strict_str(records["execution"]["execution_status"], field_name=f"{_LABEL}.execution.execution_status") != "succeeded":
        raise ClosedValidationError(f"{_LABEL}.execution.execution_status: must equal 'succeeded'")
    if _strict_str(records["consumption"]["consumption_status"], field_name=f"{_LABEL}.consumption.consumption_status") != "consumed":
        raise ClosedValidationError(f"{_LABEL}.consumption.consumption_status: must equal 'consumed'")


def _check_subjects(records: Mapping[str, Mapping[str, Any]], *, run_loc: ArtifactLocator) -> Mapping[str, Any]:
    subject = require_mapping(records["authorization"]["subject"], label=f"{_LABEL}.authorization.subject")
    subj_jcs = canonicalize_jcs(subject)
    # Consumption carries no `subject` (exact core keys); it binds the subject indirectly through
    # `authorization_locator` + `authorization_receipt_digest`, checked in `_check_cross_locators`.
    for role in ("reservation", "execution"):
        other = require_mapping(records[role]["subject"], label=f"{_LABEL}.{role}.subject")
        if canonicalize_jcs(other) != subj_jcs:
            raise ClosedValidationError(f"{_LABEL}.{role}.subject: JCS bytes diverge from authorization.subject")
    if "migration_run_context_locator" in subject and _loc(subject, "migration_run_context_locator", RUN_CONTEXT_SCHEMA, role="authorization.subject") != run_loc:
        raise ClosedValidationError(f"{_LABEL}.authorization.subject.migration_run_context_locator: run mismatch")
    return subject


def _check_chronology(records: Mapping[str, Mapping[str, Any]], max_verified_at_utc_us: int | None) -> None:
    auth = records["authorization"]
    issued = _ts_us(auth["issued_at_utc"], field_name=f"{_LABEL}.authorization.issued_at_utc")
    valid_until = _ts_us(auth["valid_until_utc"], field_name=f"{_LABEL}.authorization.valid_until_utc")
    reserved = _ts_us(records["reservation"]["reserved_at_utc"], field_name=f"{_LABEL}.reservation.reserved_at_utc")
    executed = _ts_us(records["execution"]["executed_at_utc"], field_name=f"{_LABEL}.execution.executed_at_utc")
    consumed = _ts_us(records["consumption"]["consumed_at_utc"], field_name=f"{_LABEL}.consumption.consumed_at_utc")
    verified = _ts_us(records["effect_proof"]["verified_at_utc"], field_name=f"{_LABEL}.effect_proof.verified_at_utc")
    if issued >= valid_until:
        raise ClosedValidationError(f"{_LABEL}.authorization: issued_at_utc must precede valid_until_utc")
    if not (issued <= reserved <= executed <= consumed <= verified) or not (executed < valid_until):
        raise ClosedValidationError(f"{_LABEL}: causal chronology or authorization expiry violated")
    if max_verified_at_utc_us is not None and verified > max_verified_at_utc_us:
        raise ClosedValidationError(f"{_LABEL}.effect_proof.verified_at_utc: later than max_verified_at_utc_us")


def _record_integrity(record: Mapping[str, Any]) -> P1Integrity | None:
    if "integrity" not in record:
        return None
    return P1Integrity.from_dict(record["integrity"], require_signed=False)


def _check_key_bindings(
    records: Mapping[str, Mapping[str, Any]], expected_key_ids: Mapping[str, str], *,
    signature_verifier: P1SignatureVerifierPort | None = None, action: str = "",
) -> None:
    integrities = {role: _record_integrity(rec) for role, rec in records.items()}
    hist = getattr(signature_verifier, "is_authenticated_historical_role_key", None)
    for role, key_id in expected_key_ids.items():
        integ = integrities[role]
        if integ is None or integ.key_id != key_id:
            pin_role = _EFFECT_SLOT_PIN_ROLES.get((action, role))
            if not (callable(hist) and pin_role is not None and hist(integ, pin_role)):
                raise ClosedValidationError(f"{_LABEL}.{role}.integrity.key_id: expected pinned key {key_id!r}")
    registries = {integ.key_registry_snapshot_locator for integ in integrities.values() if integ is not None}
    if len(registries) > 1:
        raise ClosedValidationError(f"{_LABEL}: key_registry_snapshot_locator mismatch across chain")


def verify_non_pr4_four_record_effect_proof(
    *,
    store: CellObjectStorePort,
    effect_proof_locator: ArtifactLocator,
    expected_action: str,
    expected_dag_slot: str,
    expected_result_schema: str,
    expected_result_locator: ArtifactLocator | None = None,
    subject_validator: Callable[[Mapping[str, Any]], None] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
    expected_key_ids: Mapping[str, str] | None = None,
    required_predecessor_types: Collection[str] | None = None,
    allow_unpinned: bool = False,
    max_verified_at_utc_us: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any], ArtifactLocator]:
    """Load, Ed25519-verify, and cross-check a non-PR4 4-record effect chain; return `(proof, auth, result_locator)`.

    Signed chains require a complete 5-role ``expected_key_ids`` pin unless ``allow_unpinned=True``;
    ``max_verified_at_utc_us`` lets callers bound `verified_at_utc` by an authenticated clock upper bound.
    """
    action, slot, result_schema, want_res_loc = _check_expectations(
        expected_action, expected_dag_slot, expected_result_schema, expected_result_locator, subject_validator,
    )
    key_ids = _check_expected_key_ids(expected_key_ids, require_signed=require_signed, allow_unpinned=allow_unpinned)
    required_types = _check_optional_bounds(required_predecessor_types, max_verified_at_utc_us)
    proof_loc = _typed_locator(effect_proof_locator, field_name="effect_proof_locator", expected_type=EffectProof.SCHEMA)
    records = _load_chain(store, proof_loc, signature_verifier=signature_verifier, require_signed=require_signed)
    run_loc = _check_identities(records, action=action, slot=slot)
    _check_nonce(records)
    res_loc = _check_cross_locators(records, _proof_link_locators(records, proof_loc), result_schema=result_schema)
    if want_res_loc is not None and res_loc != want_res_loc:
        raise ClosedValidationError(f"{_LABEL}.action_result_locator: does not match expected_result_locator")
    _check_statuses(records)
    _check_authorization_fields(records["authorization"], required_types)
    subject = _check_subjects(records, run_loc=run_loc)
    _check_chronology(records, max_verified_at_utc_us)
    _check_key_bindings(records, key_ids, signature_verifier=signature_verifier, action=action)
    if subject_validator is not None:
        subject_validator(subject)
    return dict(records["effect_proof"]), dict(records["authorization"]), res_loc


def _walk_generation_chain(
    store: CellObjectStorePort, head: ActivePartitionHead, run_loc: ArtifactLocator,
    lineage: dict[bytes, GenerationManifest], **sig: Any,
) -> None:
    """Walk one head's parent chain (seq N .. 1) into ``lineage``; same rules as `reporting._walk_head_parent_chain`."""
    loc, seq = head.generation_manifest_locator, head.head_sequence_number
    while True:
        key = canonicalize_jcs(loc.to_dict())
        if key in lineage:
            raise ClosedValidationError("report_lineage.generation_manifests: cyclic or duplicate lineage manifest")
        gm = _load_verified_p1_model(store, loc, GenerationManifest, label="report_lineage.generation_manifest", **sig)
        if gm.partition_key != head.partition_key or gm.migration_run_context_locator != run_loc:
            raise ClosedValidationError("report_lineage.generation_manifests: partition or migration run mismatch")
        lineage[key] = gm
        parent = gm.parent_generation_manifest_locator
        if seq == 1:
            if parent is not None:
                raise ClosedValidationError("report_lineage.generation_manifests: seq-1 GenerationManifest must have parent=None")
            return
        if parent is None:
            raise ClosedValidationError("report_lineage.generation_manifests: seq > 1 GenerationManifest missing parent")
        loc, seq = parent, seq - 1


def derive_report_lineage_read_locators(
    *, store: CellObjectStorePort, report: ReportExecution, expected_run_loc: ArtifactLocator,
    signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> tuple[ArtifactLocator, ...]:
    """Re-derive the report's operational-read evidence set from its verified `DatasetSnapshot` lineage.

    Every partition head is walked to sequence 1; the union of the lineage manifests'
    `operational_read_evidence_locators` must equal `report.operational_read_evidence_locators` exactly.
    """
    if type(report) is not ReportExecution:
        raise ClosedValidationError("report: expected ReportExecution")
    run_loc = _typed_locator(expected_run_loc, field_name="expected_run_loc", expected_type=RUN_CONTEXT_SCHEMA)
    if report.migration_run_context_locator != run_loc:
        raise ClosedValidationError("report_execution.migration_run_context_locator: run mismatch")
    sig: dict[str, Any] = {"signature_verifier": signature_verifier, "require_signed": require_signed}
    snapshot = _load_verified_p1_model(store, report.dataset_snapshot_locator, DatasetSnapshot, label="report_lineage.dataset_snapshot", **sig)
    lineage: dict[bytes, GenerationManifest] = {}
    for head in snapshot.partition_heads:
        _walk_generation_chain(store, head, run_loc, lineage, **sig)
    unique = {canonicalize_jcs(loc.to_dict()): loc for gm in lineage.values() for loc in gm.operational_read_evidence_locators}
    derived = sort_artifact_locators(
        unique.values(), expected_type=OperationalReadEvidence.SCHEMA, field_name="report_lineage.operational_read_evidence_locators",
    )
    if report.operational_read_evidence_locators != derived:
        raise ClosedValidationError("report_execution.operational_read_evidence_locators: != snapshot lineage union")
    return derived


__all__ = ["derive_report_lineage_read_locators", "verify_non_pr4_four_record_effect_proof"]
