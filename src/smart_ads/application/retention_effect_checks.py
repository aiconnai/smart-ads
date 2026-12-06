"""Non-PR4 effect-proof checks and checkpoint retained-proof parity for the retention closure (ADR-0001 §12.4).

Extracted from the retention service module. The S16 ``incident_rollback`` checks are preserved
verbatim (messages included); ``legacy_read_retirement`` gets the same strict result/clock validation
plus the ``reserved_at <= T_eff <= completed_at`` bound.

This module has no dependency on the retention service module (no import cycle). Constants come from
``retention_schema_registry``; S16/S17 contract classes are imported lazily so this module loads even
before those contracts exist.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.curation_pipeline import _load_p1
from smart_ads.application.retention_schema_registry import _OTHER_ADR_EFFECT_SPECS, _RUN_CONTEXT_SCHEMA
from smart_ads.contracts import (
    ArtifactLocator, ClosedValidationError, P1Integrity, canonicalize_jcs, p1_content_digest, parse_timestamp_utc_micros, require_mapping, validate_envelope_timestamp_utc, validate_opaque_ref, validate_sha256_prefixed,
)
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _require_json_list, _require_locator_digest_pair, _sorted_locator_tuple, _split_p1_envelope, _strict_id, _strict_str, _validate_nonce, verify_four_record_effect_proof,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.storage import CellObjectStorePort

_TIMESTAMP_KEYS: Final[tuple[str, ...]] = ("issued_at_utc", "valid_until_utc", "reserved_at_utc", "executed_at_utc", "consumed_at_utc", "verified_at_utc")
_ID_KEYS: Final[tuple[str, ...]] = ("authorization_id", "reservation_id", "execution_id", "consumption_id", "effect_proof_id", "linearization_id")


def _utc_micros(ts: str) -> int:
    return parse_timestamp_utc_micros(ts, allow_whole_seconds=True)


# --------------------------------------------------------------------------- envelope validation


def _has_non_terminal_status(m: Mapping[str, Any]) -> bool:
    if "reservation_status" in m and (_strict_str(m["reservation_status"], field_name="reservation_status") not in {"reserved", "consumed"} or m["in_doubt_reason"] is not None):
        return True
    if "execution_status" in m and _strict_str(m["execution_status"], field_name="execution_status") != "succeeded":
        return True
    return "consumption_status" in m and _strict_str(m["consumption_status"], field_name="consumption_status") != "consumed"


def _validate_non_pr4_effect_subject(m: Mapping[str, Any], cls: type[Any], *, subj_kind: str, run_loc: ArtifactLocator) -> None:
    subj = require_mapping(m["subject"], label=f"{cls.SCHEMA}.subject")
    if subj.get("subject_kind") != subj_kind or ArtifactLocator.from_dict(subj.get("migration_run_context_locator"), expected_type=_RUN_CONTEXT_SCHEMA) != run_loc:
        raise ClosedValidationError(f"{cls.SCHEMA}.subject: invalid subject_kind or run context")
    canonicalize_jcs(subj)


def _validate_non_pr4_effect_fields(m: Mapping[str, Any], cls: type[Any], *, subj_kind: str, result_type: str, exp_slot: str) -> None:
    if _strict_str(m["dag_slot"], field_name="dag_slot") != exp_slot:
        raise ClosedValidationError(f"{cls.SCHEMA}.dag_slot: expected {exp_slot!r}")
    run_loc = ArtifactLocator.from_dict(m["migration_run_context_locator"], expected_type=_RUN_CONTEXT_SCHEMA)
    for lk, exp_t in cls._LOCATOR_FIELDS.items():
        ArtifactLocator.from_dict(m[lk], expected_type=result_type if lk == "action_result_locator" else exp_t)
    for id_k in _ID_KEYS:
        if id_k in m:
            _strict_id(m[id_k], field_name=id_k)
    if "parameters_digest" in m:
        validate_sha256_prefixed(_strict_str(m["parameters_digest"], field_name="parameters_digest"), field_name="parameters_digest")
    if "approving_principal_ref" in m:
        validate_opaque_ref(_strict_str(m["approving_principal_ref"], field_name="approving_principal_ref"), field_name="approving_principal_ref", expected_prefix="principal")
    if "predecessor_locators" in m:
        preds = tuple(ArtifactLocator.from_dict(p) for p in _require_json_list(m, "predecessor_locators", label=cls.SCHEMA))
        _sorted_locator_tuple(preds, field_name="predecessor_locators", allow_empty=True)
    if "authorization_receipt_digest" in m:
        _require_locator_digest_pair(ArtifactLocator.from_dict(m["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA), m["authorization_receipt_digest"], expected_type=AuthorizationReceipt.SCHEMA, loc_field="authorization_locator", digest_field="authorization_receipt_digest")
    if "subject" in m:
        _validate_non_pr4_effect_subject(m, cls, subj_kind=subj_kind, run_loc=run_loc)
    if "single_use_nonce" in m:
        _validate_nonce(m["single_use_nonce"], field_name="single_use_nonce")
    if _has_non_terminal_status(m):
        raise ClosedValidationError(f"{cls.SCHEMA}: non-terminal or in_doubt effect status is forbidden")


def _validate_non_pr4_effect_envelope(raw_doc: Mapping[str, Any], cls: type[Any], *, require_signed: bool) -> Any:
    action = raw_doc.get("action")
    if type(action) is not str or action in EFFECT_ACTION_MATRIX or action not in _OTHER_ADR_EFFECT_SPECS:
        return cls.from_dict(raw_doc, require_signed=require_signed)
    subj_kind, result_type, exp_slot = _OTHER_ADR_EFFECT_SPECS[action]
    m, integ = _split_p1_envelope(raw_doc, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls.SCHEMA, require_signed=require_signed)
    if integ is not None and integ.is_signed and integ.content_digest != p1_content_digest(raw_doc):
        raise ClosedValidationError(f"{cls.SCHEMA}.integrity.content_digest: mismatch")
    _validate_non_pr4_effect_fields(m, cls, subj_kind=subj_kind, result_type=result_type, exp_slot=exp_slot)
    for ts_k in _TIMESTAMP_KEYS:
        if ts_k in m:
            validate_envelope_timestamp_utc(m[ts_k], field_name=ts_k)
    if "issued_at_utc" in m and _utc_micros(m["issued_at_utc"]) >= _utc_micros(m["valid_until_utc"]):
        raise ClosedValidationError(f"{cls.SCHEMA}: issued_at_utc must precede valid_until_utc")
    return dict(raw_doc)


# --------------------------------------------------------------------------- effect-proof chain


@dataclass(frozen=True, slots=True)
class _ChainLocators:
    auth: ArtifactLocator
    resv: ArtifactLocator
    exe: ArtifactLocator
    cons: ArtifactLocator
    result: ArtifactLocator


@dataclass(frozen=True, slots=True)
class _ResultCheckInput:
    """Everything an action-specific result verifier needs once the four-record chain has passed."""

    loc: ArtifactLocator
    store: CellObjectStorePort
    require_signed: bool
    res_loc: ArtifactLocator
    subject: Mapping[str, Any]
    run_ctx_loc: ArtifactLocator
    times: tuple[int, ...]  # issued, reserved, executed, consumed, verified (UTC microseconds)


def _verify_pr4_effect_proof(parsed: EffectProof, *, store: CellObjectStorePort, require_signed: bool) -> None:
    auth = _load_p1(store, parsed.authorization_locator, AuthorizationReceipt, field_name="effect_proof.authorization_locator", require_signed=require_signed)
    resv = _load_p1(store, parsed.reservation_locator, AuthorizationReservationRecord, field_name="effect_proof.reservation_locator", require_signed=require_signed)
    ex = _load_p1(store, parsed.execution_locator, ExecutionReceipt, field_name="effect_proof.execution_locator", require_signed=require_signed)
    cn = _load_p1(store, parsed.consumption_locator, AuthorizationConsumptionRecord, field_name="effect_proof.consumption_locator", require_signed=require_signed)
    verify_four_record_effect_proof(effect_proof=parsed, authorization=auth, reservation=resv, execution=ex, consumption=cn, expected_action=parsed.action, expected_dag_slot=parsed.dag_slot, expected_result_type=parsed.action_result_locator.artifact_type, require_signed=require_signed)


def _chain_locators(m: Mapping[str, Any], result_type: str) -> _ChainLocators:
    return _ChainLocators(
        auth=ArtifactLocator.from_dict(m["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA),
        resv=ArtifactLocator.from_dict(m["reservation_locator"], expected_type=AuthorizationReservationRecord.SCHEMA),
        exe=ArtifactLocator.from_dict(m["execution_locator"], expected_type=ExecutionReceipt.SCHEMA),
        cons=ArtifactLocator.from_dict(m["consumption_locator"], expected_type=AuthorizationConsumptionRecord.SCHEMA),
        result=ArtifactLocator.from_dict(m["action_result_locator"], expected_type=result_type),
    )


def _load_chain_records(store: CellObjectStorePort, locs: _ChainLocators, *, loc: ArtifactLocator, require_signed: bool) -> tuple[Mapping[str, Any], ...]:
    pairs = ((locs.auth, AuthorizationReceipt), (locs.resv, AuthorizationReservationRecord), (locs.exe, ExecutionReceipt), (locs.cons, AuthorizationConsumptionRecord))
    recs = [(_validate_non_pr4_effect_envelope(raw, sc, require_signed=require_signed), raw, sl, sc) for sl, sc in pairs for raw in (store.get_json_artifact(sl),)]
    if any(not isinstance(rec, Mapping) or ArtifactLocator.for_canonical_bytes(sc.SCHEMA, canonicalize_jcs(raw)) != sl for rec, raw, sl, sc in recs):
        raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: cross-family or digest-mismatched linked record")
    return tuple(pair[0] for pair in recs)


def _chain_times(recs: tuple[Mapping[str, Any], ...], m: Mapping[str, Any]) -> tuple[int, ...]:
    ad, rd, ed, cd = recs
    return (_utc_micros(ad["issued_at_utc"]), _utc_micros(rd["reserved_at_utc"]), _utc_micros(ed["executed_at_utc"]), _utc_micros(cd["consumed_at_utc"]), _utc_micros(m["verified_at_utc"]))


def _chain_identity_mismatch(m: Mapping[str, Any], recs: tuple[Mapping[str, Any], ...], exp_slot: str) -> bool:
    expected = (m["action"], exp_slot, ArtifactLocator.from_dict(m["migration_run_context_locator"]))
    return any((d["action"], d["dag_slot"], ArtifactLocator.from_dict(d["migration_run_context_locator"])) != expected for d in recs)


def _chain_nonce_mismatch(recs: tuple[Mapping[str, Any], ...]) -> bool:
    return len({d["single_use_nonce"] for d in recs}) != 1


def _chain_link_mismatch(recs: tuple[Mapping[str, Any], ...], locs: _ChainLocators) -> bool:
    _, rd, ed, cd = recs
    from_dict = ArtifactLocator.from_dict
    return (
        (from_dict(rd["authorization_locator"]), rd["authorization_receipt_digest"]) != (locs.auth, locs.auth.content_digest)
        or (from_dict(ed["authorization_locator"]), from_dict(ed["reservation_locator"]), from_dict(ed["action_result_locator"])) != (locs.auth, locs.resv, locs.result)
        or (from_dict(cd["authorization_locator"]), cd["authorization_receipt_digest"], from_dict(cd["reservation_locator"]), from_dict(cd["execution_locator"])) != (locs.auth, locs.auth.content_digest, locs.resv, locs.exe)
    )


def _chain_mismatch(m: Mapping[str, Any], recs: tuple[Mapping[str, Any], ...], locs: _ChainLocators, *, exp_slot: str, times: tuple[int, ...]) -> bool:
    ad, rd, ed, _ = recs
    subj_jcs = canonicalize_jcs(ad["subject"])
    reg_locs = {P1Integrity.from_dict(d["integrity"]).key_registry_snapshot_locator for d in (*recs, m) if "integrity" in d}
    return (
        len(reg_locs) > 1
        or _chain_identity_mismatch(m, recs, exp_slot)
        or _chain_nonce_mismatch(recs)
        or _chain_link_mismatch(recs, locs)
        or canonicalize_jcs(rd["subject"]) != subj_jcs or canonicalize_jcs(ed["subject"]) != subj_jcs
        or not all(times[i] <= times[i + 1] for i in range(4)) or times[2] >= _utc_micros(ad["valid_until_utc"])
    )


# --------------------------------------------------------------------------- action-specific results


def _verify_result_clock_bounds(c: _ResultCheckInput, result: Any, *, result_name: str) -> int:
    """Require ``c_lo <= completed_at <= c_up < executed_at``; return ``completed_at`` in microseconds."""
    from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
    clock = _load_p1(c.store, result.clock_attestation_locator, ClockAttestation, field_name="effect_proof.result.clock_attestation_locator", require_signed=c.require_signed)
    c_lo, c_up = clock.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
    completed_us = _utc_micros(result.completed_at_utc)
    if not (c_lo <= completed_us <= c_up) or c_up >= c.times[2]:
        raise ClosedValidationError(f"effect_proof[{c.loc.object_ref!r}]: {result_name} completed_at_utc outside clock interval or >= executed_at_utc")
    return completed_us


def _verify_incident_result(c: _ResultCheckInput) -> None:
    from smart_ads.contracts.incident_rollback import IncidentRollbackResult, validate_incident_rollback_target_subject
    inc_res = _load_p1(c.store, c.res_loc, IncidentRollbackResult, field_name="effect_proof.action_result_locator", require_signed=c.require_signed)
    if validate_incident_rollback_target_subject(c.subject, inc_res).migration_run_context_locator != c.run_ctx_loc:
        raise ClosedValidationError(f"effect_proof[{c.loc.object_ref!r}]: incident_rollback subject migration_run_context_locator mismatch")
    _verify_result_clock_bounds(c, inc_res, result_name="incident_rollback_result")


def _verify_retirement_result(c: _ResultCheckInput) -> None:
    from smart_ads.contracts.retirement import RetirementExecutionResult, validate_retirement_target_subject
    ret_res = _load_p1(c.store, c.res_loc, RetirementExecutionResult, field_name="effect_proof.action_result_locator", require_signed=c.require_signed)
    if validate_retirement_target_subject(c.subject, ret_res).migration_run_context_locator != c.run_ctx_loc:
        raise ClosedValidationError(f"effect_proof[{c.loc.object_ref!r}]: legacy_read_retirement subject migration_run_context_locator mismatch")
    completed_us = _verify_result_clock_bounds(c, ret_res, result_name="retirement_execution_result")
    t_eff_us = _utc_micros(ret_res.effective_retirement_at_utc)
    if not (c.times[1] <= t_eff_us <= completed_us):
        raise ClosedValidationError(f"effect_proof[{c.loc.object_ref!r}]: retirement_execution_result effective_retirement_at_utc outside reserved_at_utc..completed_at_utc")


_RESULT_VERIFIERS: Final[Mapping[str, Callable[[_ResultCheckInput], None]]] = MappingProxyType({
    "incident_rollback": _verify_incident_result,
    "legacy_read_retirement": _verify_retirement_result,
})


def _verify_visited_effect_proof(loc: ArtifactLocator, parsed: Any, *, store: CellObjectStorePort, require_signed: bool) -> None:
    if isinstance(parsed, EffectProof):
        _verify_pr4_effect_proof(parsed, store=store, require_signed=require_signed)
        return
    m = require_mapping(parsed, label="effect_proof")
    _, res_t, exp_slot = _OTHER_ADR_EFFECT_SPECS[m["action"]]
    locs = _chain_locators(m, res_t)
    recs = _load_chain_records(store, locs, loc=loc, require_signed=require_signed)
    times = _chain_times(recs, m)
    if _chain_mismatch(m, recs, locs, exp_slot=exp_slot, times=times):
        raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: non-PR4 four-record chain or chronology mismatch")
    verifier = _RESULT_VERIFIERS.get(m["action"])
    if verifier is not None:
        verifier(_ResultCheckInput(loc=loc, store=store, require_signed=require_signed, res_loc=locs.result, subject=recs[0]["subject"], run_ctx_loc=ArtifactLocator.from_dict(m["migration_run_context_locator"]), times=times))


# --------------------------------------------------------------------------- checkpoint retained proofs


@dataclass(frozen=True, slots=True)
class _RetainedProofFamily:
    """One action family whose result must be covered by a retained EffectProof or its terminal receipt."""

    action: str
    result_type: str
    receipt_type: str
    receipt_result_key: str
    receipt_proof_key: str
    receipt_label: str
    result_label: str


_INCIDENT_FAMILY: Final[_RetainedProofFamily] = _RetainedProofFamily(
    action="incident_rollback", result_type=_OTHER_ADR_EFFECT_SPECS["incident_rollback"][1],
    receipt_type="smart_ads/incident_rollback_receipt/v1",
    receipt_result_key="incident_rollback_result_locator", receipt_proof_key="incident_rollback_effect_proof_locator",
    receipt_label="IncidentRollbackReceipt", result_label="IncidentRollbackResult",
)
_RETIREMENT_FAMILY: Final[_RetainedProofFamily] = _RetainedProofFamily(
    action="legacy_read_retirement", result_type=_OTHER_ADR_EFFECT_SPECS["legacy_read_retirement"][1],
    receipt_type="smart_ads/retirement_verification_record/v1",
    receipt_result_key="retirement_execution_result_locator", receipt_proof_key="retirement_effect_proof_locator",
    receipt_label="RetirementVerificationRecord", result_label="RetirementExecutionResult",
)


def _cover_key(loc: ArtifactLocator) -> bytes:
    return canonicalize_jcs(loc.to_dict())


def _effect_proof_cover(store: CellObjectStorePort, loc: ArtifactLocator, *, label: str, families: tuple[_RetainedProofFamily, ...]) -> bytes:
    doc = store.get_json_artifact(loc)
    fam = next((f for f in families if doc.get("action") == f.action), None)
    if fam is None:
        allowed = " or ".join(repr(f.action) for f in families)
        raise ClosedValidationError(f"{label}: observed EffectProof must have action {allowed}")
    return _cover_key(ArtifactLocator.from_dict(doc.get("action_result_locator"), expected_type=fam.result_type))


def _receipt_cover(store: CellObjectStorePort, loc: ArtifactLocator, fam: _RetainedProofFamily, *, label: str) -> bytes:
    rdoc = store.get_json_artifact(loc)
    res_loc = ArtifactLocator.from_dict(rdoc.get(fam.receipt_result_key), expected_type=fam.result_type)
    ep_doc = store.get_json_artifact(ArtifactLocator.from_dict(rdoc.get(fam.receipt_proof_key), expected_type=EffectProof.SCHEMA))
    if ep_doc.get("action") != fam.action or ArtifactLocator.from_dict(ep_doc.get("action_result_locator"), expected_type=fam.result_type) != res_loc:
        raise ClosedValidationError(f"{label}: {fam.receipt_label} effect proof mismatch")
    return _cover_key(res_loc)


def _verify_checkpoint_retained_proofs(store: CellObjectStorePort, cp_obs: tuple[ArtifactLocator, ...], *, label: str, families: tuple[_RetainedProofFamily, ...]) -> None:
    by_receipt = {f.receipt_type: f for f in families}
    by_result = {f.result_type: f for f in families}
    covered: set[bytes] = set()
    for loc in cp_obs:
        if loc.artifact_type == EffectProof.SCHEMA:
            covered.add(_effect_proof_cover(store, loc, label=label, families=families))
        elif loc.artifact_type in by_receipt:
            covered.add(_receipt_cover(store, loc, by_receipt[loc.artifact_type], label=label))
    for loc in cp_obs:
        fam = by_result.get(loc.artifact_type)
        if fam is not None and _cover_key(loc) not in covered:
            raise ClosedValidationError(f"{label}: {fam.result_label} requires its retained EffectProof or {fam.receipt_label} locator")


def _verify_incident_checkpoint_retained_proofs(store: CellObjectStorePort, cp_obs: tuple[ArtifactLocator, ...], *, label: str) -> None:
    """S16 entry point: only ``incident_rollback`` proofs are accepted (backward compatible)."""
    _verify_checkpoint_retained_proofs(store, cp_obs, label=label, families=(_INCIDENT_FAMILY,))


def _verify_post_cutover_checkpoint_retained_proofs(store: CellObjectStorePort, cp_obs: tuple[ArtifactLocator, ...], *, label: str) -> None:
    """S16 + S17 entry point: ``incident_rollback`` and ``legacy_read_retirement`` proofs are accepted."""
    _verify_checkpoint_retained_proofs(store, cp_obs, label=label, families=(_INCIDENT_FAMILY, _RETIREMENT_FAMILY))


__all__ = [
    "_utc_micros", "_validate_non_pr4_effect_envelope", "_validate_non_pr4_effect_fields", "_verify_incident_checkpoint_retained_proofs",
    "_verify_post_cutover_checkpoint_retained_proofs", "_verify_visited_effect_proof",
]
