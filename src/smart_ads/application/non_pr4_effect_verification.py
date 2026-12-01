"""Store-backed verifier for non-PR4 four-record anti-replay effect proofs (ADR-0001 §§12.3–12.5).

Non-PR4 actions (shadow mode, cutover, rollback, ...) are not rows of `EFFECT_ACTION_MATRIX`, so their
envelopes cannot be parsed through the PR4 dataclasses. This module loads all five P1 records through
`_load_verified_p1_dict` (exact core keys, Layer-3 locator digest, Layer-2 content digest, Ed25519 via
`P1SignatureVerifierPort`) and then enforces the full chain over the verified dictionaries.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.predecessor_validators import _load_verified_p1_dict, _ts_us
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, _strict_id, _strict_str, _typed_locator, _validate_nonce,
)
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_ed25519_key_id
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_LABEL: Final[str] = "non_pr4_effect_proof"
_ROLE_CLASSES: Final[Mapping[str, type[Any]]] = MappingProxyType({
    "authorization": AuthorizationReceipt,
    "reservation": AuthorizationReservationRecord,
    "execution": ExecutionReceipt,
    "consumption": AuthorizationConsumptionRecord,
    "effect_proof": EffectProof,
})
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
    except Exception as exc:
        raise ClosedValidationError(f"{_LABEL}.{role}.{key}: malformed locator: {exc}") from None


def _check_expected_key_ids(expected_key_ids: object) -> Mapping[str, str]:
    if expected_key_ids is None:
        return MappingProxyType({})
    if not isinstance(expected_key_ids, Mapping):
        raise ClosedValidationError("expected_key_ids: expected mapping of role -> key id")
    checked: dict[str, str] = {}
    for role, key_id in expected_key_ids.items():
        if type(role) is not str or role not in _ROLE_CLASSES:
            raise ClosedValidationError(f"expected_key_ids: unsupported role {role!r}")
        checked[role] = validate_ed25519_key_id(key_id, field_name=f"expected_key_ids[{role!r}]")
    return MappingProxyType(checked)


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
    run_loc = _loc(records["authorization"], "migration_run_context_locator", _RUN_CONTEXT_SCHEMA, role="authorization")
    for role, rec in records.items():
        _strict_id(rec[_ROLE_ID_FIELDS[role]], field_name=f"{_LABEL}.{role}.{_ROLE_ID_FIELDS[role]}")
        if _strict_str(rec["action"], field_name=f"{_LABEL}.{role}.action") != action:
            raise ClosedValidationError(f"{_LABEL}.{role}.action: expected {action!r}")
        if _strict_str(rec["dag_slot"], field_name=f"{_LABEL}.{role}.dag_slot") != slot:
            raise ClosedValidationError(f"{_LABEL}.{role}.dag_slot: expected {slot!r}")
        if _loc(rec, "migration_run_context_locator", _RUN_CONTEXT_SCHEMA, role=role) != run_loc:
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
    for role in ("reservation", "execution", "consumption"):
        rec = records[role]
        if role == "consumption" and "subject" not in rec:
            continue
        other = require_mapping(rec.get("subject"), label=f"{_LABEL}.{role}.subject")
        if canonicalize_jcs(other) != subj_jcs:
            raise ClosedValidationError(f"{_LABEL}.{role}.subject: JCS bytes diverge from authorization.subject")
    if "migration_run_context_locator" in subject and _loc(subject, "migration_run_context_locator", _RUN_CONTEXT_SCHEMA, role="authorization.subject") != run_loc:
        raise ClosedValidationError(f"{_LABEL}.authorization.subject.migration_run_context_locator: run mismatch")
    return subject


def _check_chronology(records: Mapping[str, Mapping[str, Any]]) -> None:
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


def _record_integrity(record: Mapping[str, Any]) -> P1Integrity | None:
    if "integrity" not in record:
        return None
    return P1Integrity.from_dict(record["integrity"], require_signed=False)


def _check_key_bindings(records: Mapping[str, Mapping[str, Any]], expected_key_ids: Mapping[str, str]) -> None:
    integrities = {role: _record_integrity(rec) for role, rec in records.items()}
    for role, key_id in expected_key_ids.items():
        integ = integrities[role]
        if integ is None or integ.key_id != key_id:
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
) -> tuple[dict[str, Any], dict[str, Any], ArtifactLocator]:
    """Load, Ed25519-verify, and cross-check a non-PR4 4-record effect chain; return `(proof, auth, result_locator)`."""
    action, slot, result_schema, want_res_loc = _check_expectations(
        expected_action, expected_dag_slot, expected_result_schema, expected_result_locator, subject_validator,
    )
    key_ids = _check_expected_key_ids(expected_key_ids)
    proof_loc = _typed_locator(effect_proof_locator, field_name="effect_proof_locator", expected_type=EffectProof.SCHEMA)
    records = _load_chain(store, proof_loc, signature_verifier=signature_verifier, require_signed=require_signed)
    run_loc = _check_identities(records, action=action, slot=slot)
    _check_nonce(records)
    res_loc = _check_cross_locators(records, _proof_link_locators(records, proof_loc), result_schema=result_schema)
    if want_res_loc is not None and res_loc != want_res_loc:
        raise ClosedValidationError(f"{_LABEL}.action_result_locator: does not match expected_result_locator")
    _check_statuses(records)
    subject = _check_subjects(records, run_loc=run_loc)
    _check_chronology(records)
    _check_key_bindings(records, key_ids)
    if subject_validator is not None:
        subject_validator(subject)
    return dict(records["effect_proof"]), dict(records["authorization"]), res_loc


__all__ = ["verify_non_pr4_four_record_effect_proof"]
