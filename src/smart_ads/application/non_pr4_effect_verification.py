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
from smart_ads.application.rollback_drill_checks import same_locator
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


def _verify_ret_transition_proof(
    ctx: Any, schema: str, p_loc: ArtifactLocator, outer_up: int | None,
    in_doubt_auths: set[tuple[bytes, str]], in_doubt_nonces: set[str],
) -> Any:
    from smart_ads.application.retention_service import verify_retention_release_proof, verify_retention_root_admission_proof
    from smart_ads.contracts.retention import RetentionReleaseProof, RetentionReleaseResult, RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootSetCasReceipt
    is_adm = schema == RetentionRootAdmissionProof.SCHEMA
    cls, res_cls = (RetentionRootAdmissionProof, RetentionRootAdmissionResult) if is_adm else (RetentionReleaseProof, RetentionReleaseResult)
    proof = ctx.model(p_loc, cls, label="retention_proof")
    same_locator(proof.locator(), p_loc, field_name="retention_proof.locator")
    ctx.require_signer(proof, "retention_authority", label="retention_proof", pins="retention_role_key_ids")
    (verify_retention_root_admission_proof if is_adm else verify_retention_release_proof)(proof, store=ctx.store, parquet_codec=ctx.parquet_codec, require_signed=ctx.require_signed)
    ef = ctx.model(proof.effect_proof_locator, EffectProof, label="retention_proof.effect_proof")
    ctx.require_signer(ef, "readiness_builder", label="retention_proof.effect_proof")
    auth = ctx.model(ef.authorization_locator, AuthorizationReceipt, label="retention_proof.authorization")
    ctx.require_signer(auth, "retention_authority", label="retention_proof.authorization", pins="retention_role_key_ids")
    for loc, m_cls, role, p_attr in (
        (proof.cas_receipt_locator, RetentionRootSetCasReceipt, "retention_root_set_service", "retention_role_key_ids"),
        (proof.admission_result_locator if is_adm else proof.release_result_locator, res_cls, "retention_executor", "retention_role_key_ids"),
        (ef.reservation_locator, AuthorizationReservationRecord, "reservation_service", "role_key_ids"),
        (ef.execution_locator, ExecutionReceipt, "retention_executor", "retention_role_key_ids"),
        (ef.consumption_locator, AuthorizationConsumptionRecord, "consumption_ledger", "role_key_ids"),
    ):
        ctx.require_signer(ctx.model(loc, m_cls, label=f"retention_proof.{role}"), role, label=f"retention_proof.{role}", pins=p_attr)
    if (canonicalize_jcs(ef.authorization_locator.to_dict()), auth.single_use_nonce) in in_doubt_auths or auth.single_use_nonce in in_doubt_nonces:
        raise ClosedValidationError("retention_proof: authorization or nonce quarantined in_doubt")
    if outer_up is not None and _ts_us(proof.verified_at_utc, field_name="retention_proof.verified_at_utc") > outer_up:
        raise ClosedValidationError("retention_proof.verified_at_utc: exceeds caller clock upper bound")
    return proof


def _scan_ret_cas_and_in_doubt(
    store: CellObjectStorePort, store_refs: Collection[str], cell_ref: str,
) -> tuple[set[tuple[bytes, str]], set[str], dict[tuple[bytes, bytes], list[tuple[str, ArtifactLocator]]], list[tuple[str, ArtifactLocator, ArtifactLocator, ArtifactLocator]]]:
    from smart_ads.contracts.jcs import loads_strict_json
    from smart_ads.contracts.retention import RetentionReleaseProof, RetentionRootAdmissionProof, RetentionRootSetHead
    id_auths, id_nonces, by_edge, all_p = set(), set(), {}, []
    for ref in store_refs:
        raw = store.get_bytes(ref)
        if not raw.startswith(b"{"): continue
        try: doc = loads_strict_json(raw)
        except (ClosedValidationError, UnicodeDecodeError, ValueError): continue
        if not isinstance(doc, Mapping) or type(sch := doc.get("$schema")) is not str: continue
        if sch == AuthorizationReservationRecord.SCHEMA and doc.get("reservation_status") == "in_doubt" and isinstance(al := doc.get("authorization_locator"), Mapping) and type(nc := doc.get("single_use_nonce")) is str:
            try: id_auths.add((canonicalize_jcs(ArtifactLocator.from_dict(al, expected_type=AuthorizationReceipt.SCHEMA).to_dict()), nc)); id_nonces.add(nc)
            except ClosedValidationError: continue
        elif sch in (RetentionRootAdmissionProof.SCHEMA, RetentionReleaseProof.SCHEMA) and doc.get("cell_ref") == cell_ref:
            try: b_loc, a_loc = ArtifactLocator.from_dict(doc.get("before_head_locator"), expected_type=RetentionRootSetHead.SCHEMA), ArtifactLocator.from_dict(doc.get("after_head_locator"), expected_type=RetentionRootSetHead.SCHEMA)
            except ClosedValidationError: continue
            p_loc = ArtifactLocator.for_canonical_bytes(sch, raw)
            by_edge.setdefault((canonicalize_jcs(b_loc.to_dict()), canonicalize_jcs(a_loc.to_dict())), []).append((sch, p_loc))
            all_p.append((sch, p_loc, b_loc, a_loc))
    return id_auths, id_nonces, by_edge, all_p


def verify_completion_retention_cas_proofs(
    ctx: Any, head: Any, head_loc: ArtifactLocator, chain_edges: Collection[tuple[ArtifactLocator, ArtifactLocator, Any]],
    store_refs: Collection[str], outer_up: int | None,
) -> None:
    """Verify every edge on the head lineage has a committed CAS proof and no off-lineage/newer proof exists."""
    from smart_ads.contracts.retention import RetentionRootSetHead
    id_auths, id_nonces, by_edge, all_p = _scan_ret_cas_and_in_doubt(ctx.store, store_refs, head.cell_ref)
    edge_keys = {(canonicalize_jcs(p.to_dict()), canonicalize_jcs(c.to_dict())) for p, c, _ in chain_edges}
    for p_loc, c_loc, _ in chain_edges:
        cands = by_edge.get((canonicalize_jcs(p_loc.to_dict()), canonicalize_jcs(c_loc.to_dict())), ())
        if not cands:
            raise ClosedValidationError("retention_root_set_head: missing verified committed CAS admission/release proof")
        for sch, pl in cands:
            _verify_ret_transition_proof(ctx, sch, pl, outer_up, id_auths, id_nonces)
    for sch, pl, b_loc, a_loc in all_p:
        if (canonicalize_jcs(b_loc.to_dict()), canonicalize_jcs(a_loc.to_dict())) in edge_keys: continue
        try:
            _verify_ret_transition_proof(ctx, sch, pl, None, id_auths, id_nonces)
            ctx.model(a_loc, RetentionRootSetHead, label="retention_tip_check.after_head")
        except ClosedValidationError: continue
        raise ClosedValidationError("retention_root_set_head: caller head is stale or forked vs authoritative committed head")


def _load_live_cert_step(
    ctx: Any, head_loc: ArtifactLocator, cutover: Any, *, expected_head_id: tuple[str, str, bytes] | None = None, label: str,
) -> tuple[ArtifactLocator, dict[str, Any], dict[str, Any], tuple[int, int, int, int], tuple[str, str, bytes]]:
    from smart_ads.application.readiness_manifest_slots import _CERTIFICATE_CORE_KEYS, _HEAD_CORE_KEYS, _TRANSITION_CORE_KEYS, verify_slot_gate3_selection, verify_slots_7b_pair
    from smart_ads.application.readiness_manifest_verification import ManifestReplayInputs, _verify_7b_recomputation
    h = ctx.load_dict(head_loc, "smart_ads/live_certification_head/v1", _HEAD_CORE_KEYS, label=f"{label}.obs_head")
    ctx.require_dict_signer(h, "certification_head_service", label=f"{label}.obs_head")
    trn_loc = ArtifactLocator.from_dict(h["transition_locator"], expected_type="smart_ads/live_certification_transition/v1")
    trn = ctx.load_dict(trn_loc, "smart_ads/live_certification_transition/v1", _TRANSITION_CORE_KEYS, label=f"{label}.obs_trn")
    ctx.require_dict_signer(trn, "certification_transition_authority", label=f"{label}.obs_trn")
    cert_loc = ArtifactLocator.from_dict(h["certificate_locator"], expected_type="smart_ads/live_certification_certificate/v1")
    cert = ctx.load_dict(cert_loc, "smart_ads/live_certification_certificate/v1", _CERTIFICATE_CORE_KEYS, label=f"{label}.obs_cert")
    ctx.require_dict_signer(cert, "certification_transition_authority", label=f"{label}.obs_cert")
    fp = validate_sha256_prefixed(h.get("certified_fingerprint_digest"), field_name=f"{label}.obs_head.certified_fingerprint_digest")
    for name, doc in (("head", h), ("trn", trn), ("cert", cert)):
        same_locator(ArtifactLocator.from_dict(doc["migration_run_context_locator"], expected_type=RUN_CONTEXT_SCHEMA), cutover.migration_run_context_locator, field_name=f"{label}.{name}.run")
        if doc["certified_fingerprint_digest"] != fp: raise ClosedValidationError(f"{label}.{name}.certified_fingerprint_digest: mismatch")
    same_locator(ArtifactLocator.from_dict(cert["transition_locator"], expected_type="smart_ads/live_certification_transition/v1"), trn_loc, field_name=f"{label}.obs_cert.transition_locator")
    g3_loc = ArtifactLocator.from_dict(trn["gate3_selection_locator"], expected_type="smart_ads/gate3_selection_receipt/v1")
    pair = verify_slots_7b_pair(ctx, expected_run=cutover.migration_run_context_locator, cand_proof_loc=ArtifactLocator.from_dict(trn["candidate_effect_proof_locator"], expected_type=EffectProof.SCHEMA), ref_proof_loc=ArtifactLocator.from_dict(trn["reference_effect_proof_locator"], expected_type=EffectProof.SCHEMA), cert_7b_loc=ArtifactLocator.from_dict(trn["certification_7b_locator"], expected_type="smart_ads/certification_7b_record/v1"), expected_gate3_loc=g3_loc, expected_fingerprint=fp)
    g3_chain = verify_slot_gate3_selection(ctx, g3_loc, expected_run=cutover.migration_run_context_locator, expected_cert_7b=pair.fingerprint_digest, expected_fingerprint=fp, cand_executed_us=pair.cand_executed_us, ref_executed_us=pair.ref_executed_us)
    _verify_7b_recomputation(ctx, pair, pair.cand_result_locator, pair.ref_result_locator, g3_chain.resolved_state, ManifestReplayInputs(None, None, b"", b"", None, cert_7b_algorithm_digests=getattr(ctx, "cert_7b_algorithm_digests", None)))  # type: ignore[arg-type]
    sel_rec = g3_chain.selection_receipt
    head_id = (sel_rec.authorized_certification_scope, sel_rec.canonical_query_digest, canonicalize_jcs(sel_rec.candidate_driver_contract_locator.to_dict()))
    if expected_head_id is not None and head_id != expected_head_id: raise ClosedValidationError(f"{label}.head_identity: mismatch")
    times = (_ts_us(trn["finalized_at_utc"], field_name=f"{label}.obs_trn.fin"), _ts_us(cert["issued_at_utc"], field_name=f"{label}.obs_cert.iss"), _ts_us(h["published_at_utc"], field_name=f"{label}.obs_head.pub"), _ts_us(cert["valid_until_utc"], field_name=f"{label}.obs_cert.unt"))
    if not (pair.cert_7b_ts_us <= times[0] <= times[1] <= times[2] < times[3]):
        raise ClosedValidationError(f"{label}.obs_head: certification timing order violated")
    return head_loc, h, trn, times, head_id


def resolve_and_verify_active_cert_head(
    ctx: Any, cutover: Any, inv: Any, observed_head_locator: object, *, has_cert_ev: bool, label: str,
) -> ArtifactLocator:
    """Resolve and authenticate the active live certification head invalidated by `inv`."""
    if observed_head_locator is None:
        if has_cert_ev and ctx.require_signed and not ctx.allow_unpinned:
            raise ClosedValidationError("observed_live_certification_head_locator: required when signed+pinned with certificate expiry invalidation")
        same_locator(inv.invalidated_live_certification_head_locator, cutover.live_certification_head_locator, field_name=f"{label}.head")
        return cutover.live_certification_head_locator
    obs_loc = _typed_locator(observed_head_locator, field_name="observed_live_certification_head_locator", expected_type="smart_ads/live_certification_head/v1")
    same_locator(inv.invalidated_live_certification_head_locator, obs_loc, field_name=f"{label}.head")
    cut_jcs, seen, steps, cur = canonicalize_jcs(cutover.live_certification_head_locator.to_dict()), set(), [], obs_loc
    for _ in range(64):
        if (ck := canonicalize_jcs(cur.to_dict())) in seen: raise ClosedValidationError(f"{label}.obs_head: cycle")
        seen.add(ck); step = _load_live_cert_step(ctx, cur, cutover, label=label); steps.append(step)
        if ck == cut_jcs: break
        if (prev := step[1].get("previous_head_locator")) is None:
            raise ClosedValidationError(f"{label}.observed_live_certification_head_locator: does not descend from cutover.live_certification_head_locator")
        cur = ArtifactLocator.from_dict(prev, expected_type="smart_ads/live_certification_head/v1")
    else: raise ClosedValidationError(f"{label}.obs_head: chain exceeds max depth")
    if steps[-1][1]["certified_fingerprint_digest"] != cutover.certified_fingerprint_digest:
        raise ClosedValidationError(f"{label}.cutover_head.certified_fingerprint_digest: mismatch")
    for (p_loc, p_h, _, p_tm, p_id), (_, c_h, c_trn, c_tm, c_id) in zip(reversed(steps[1:]), reversed(steps[:-1])):
        if c_h["head_epoch"] != p_h["head_epoch"] + 1 or c_trn.get("transition_kind") != "recertification" or c_id != p_id:
            raise ClosedValidationError(f"{label}.obs_head: invalid recertification step continuity or head identity")
        for obj in (c_h, c_trn):
            same_locator(ArtifactLocator.from_dict(obj.get("previous_head_locator"), expected_type="smart_ads/live_certification_head/v1"), p_loc, field_name=f"{label}.obs_head.previous")
        if not (c_tm[2] <= p_tm[3]):
            raise ClosedValidationError(f"{label}.obs_head: recertification published after predecessor expiry")
    return obs_loc


def check_no_timely_recertification(
    ctx: Any, active_head_loc: ArtifactLocator, active_head: Mapping[str, Any], cutover: Any, cert_until_us: int, *, label: str,
) -> None:
    """Fail if `store` holds a valid signed recertification successor published before `cert_until_us`."""
    from smart_ads.contracts.jcs import loads_strict_json
    iter_fn = getattr(ctx.store, "iter_object_refs", None)
    if not callable(iter_fn):
        raise ClosedValidationError(f"{label}: store must support iter_object_refs() to check timely recertification")
    _, _, _, _, active_id = _load_live_cert_step(ctx, active_head_loc, cutover, label=f"{label}.act")
    act_jcs, run_jcs = canonicalize_jcs(active_head_loc.to_dict()), canonicalize_jcs(cutover.migration_run_context_locator.to_dict())
    for ref in tuple(iter_fn()):
        raw = ctx.store.get_bytes(ref)
        if not (raw.startswith(b"{") and b'"smart_ads/live_certification_head/v1"' in raw): continue
        try: doc = loads_strict_json(raw)
        except (ClosedValidationError, UnicodeDecodeError, ValueError): continue
        if not isinstance(doc, Mapping) or doc.get("$schema") != "smart_ads/live_certification_head/v1" or not isinstance((ph := doc.get("previous_head_locator")), Mapping) or canonicalize_jcs(ph) != act_jcs or not isinstance((mr := doc.get("migration_run_context_locator")), Mapping) or canonicalize_jcs(mr) != run_jcs or doc.get("head_epoch") != active_head["head_epoch"] + 1:
            continue
        try:
            cand_loc = ArtifactLocator.for_canonical_bytes("smart_ads/live_certification_head/v1", raw)
            _, _, trn, (_, _, pub_u, unt_u), _ = _load_live_cert_step(ctx, cand_loc, cutover, expected_head_id=active_id, label=f"{label}.succ")
            if trn.get("transition_kind") != "recertification" or ArtifactLocator.from_dict(trn.get("previous_head_locator"), expected_type="smart_ads/live_certification_head/v1") != active_head_loc:
                continue
            timely = pub_u <= cert_until_us
        except ClosedValidationError: continue
        if timely:
            raise ClosedValidationError(f"{label}: covering certificate received timely recertification before expiry")


__all__ = ["derive_report_lineage_read_locators", "verify_non_pr4_four_record_effect_proof"]
