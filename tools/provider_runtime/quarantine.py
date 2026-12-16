"""Restoration quarantine state machine and signed reconciliation (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import json
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    require_exact_keys,
    validate_envelope_timestamp_utc,
    validate_non_empty_str,
    validate_opaque_ref,
    validate_sha256_prefixed,
)
from tools.provider_runtime.backends import is_integrity_or_guard_error, is_unique_violation
from tools.provider_runtime.ports import LedgerIntegrityError, RestorationQuarantineError
from tools.provider_runtime.tx_events import (
    KIND_QUARANTINE, TxEventRecorder, is_recordable_ref, record_tx_event, utc_from_micros,
)

_RECONCILIATION_SCHEMA: Final[str] = "smart_ads/restoration_reconciliation/v1"
_RECON_KEYS: Final[frozenset[str]] = frozenset({
    "$schema",
    "reconciliation_id",
    "quarantine_id",
    "restored_point_us",
    "lost_window_end_us",
    "export_complete",
    "external_export_digest",
    "quarantined_nonces",
    "superseded_reservation_refs",
    "approving_principal_ref",
    "reconciled_at_utc",
    "signature_digest",
})


def _validate_non_empty_id(value: object, *, label: str) -> str:
    checked = validate_non_empty_str(value, field_name=label)
    if checked != checked.strip() or any(ch.isspace() or ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in checked):
        raise ClosedValidationError(f"{label}: expected non-empty whitespace/control-free str")
    return checked


def _validate_reason_code(value: object, *, label: str) -> str:
    if type(value) is not str or not value or not all("a" <= c <= "z" or "0" <= c <= "9" or c == "_" for c in value):
        raise ClosedValidationError(f"{label}: expected lowercase identifier")
    return value


def _validate_nonce(value: object, *, label: str) -> str:
    if type(value) is not str or not (1 <= len(value) <= 128) or any(not (0x21 <= ord(ch) <= 0x7E) for ch in value):
        raise ClosedValidationError(f"{label}: expected 1..128 printable non-whitespace ASCII chars")
    return value


def _validate_us(value: object, *, label: str) -> int:
    if type(value) is not int or not (0 <= value <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError(f"{label}: expected non-negative JCS-safe int")
    return value


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    """Persisted restoration quarantine row."""

    quarantine_id: str
    state: str
    restored_point_us: int
    lost_window_end_us: int
    reason_code: str
    reconciliation_digest: str | None


@dataclass(frozen=True, slots=True)
class RestorationQuarantineStatus:
    """Snapshot of active and lifted restoration quarantines and quarantined nonces."""

    active: QuarantineRecord | None
    lifted: tuple[QuarantineRecord, ...]
    quarantined_nonce_count: int


@dataclass(frozen=True, slots=True)
class SignedReconciliation:
    """Signed reconciliation authorizing lift of a restoration quarantine (ADR-0002 §3.7)."""

    reconciliation_id: str
    quarantine_id: str
    restored_point_us: int
    lost_window_end_us: int
    export_complete: bool
    external_export_digest: str | None
    quarantined_nonces: tuple[str, ...]
    superseded_reservation_refs: tuple[str, ...]
    approving_principal_ref: str
    reconciled_at_utc: str
    signature_digest: str

    def __post_init__(self) -> None:
        _validate_non_empty_id(self.reconciliation_id, label="reconciliation.reconciliation_id")
        _validate_non_empty_id(self.quarantine_id, label="reconciliation.quarantine_id")
        restored = _validate_us(self.restored_point_us, label="reconciliation.restored_point_us")
        lost_end = _validate_us(self.lost_window_end_us, label="reconciliation.lost_window_end_us")
        if lost_end < restored:
            raise ClosedValidationError("reconciliation: lost_window_end_us < restored_point_us")
        if type(self.export_complete) is not bool:
            raise ClosedValidationError("reconciliation.export_complete: bool required")
        if self.external_export_digest is not None:
            validate_sha256_prefixed(self.external_export_digest, field_name="reconciliation.external_export_digest")
        if type(self.quarantined_nonces) is not tuple:
            raise ClosedValidationError("reconciliation.quarantined_nonces: tuple required")
        checked_nonces = tuple(_validate_nonce(n, label="reconciliation.nonce") for n in self.quarantined_nonces)
        if tuple(sorted(set(checked_nonces))) != checked_nonces:
            raise ClosedValidationError("reconciliation.quarantined_nonces: must be strictly sorted and unique")
        if type(self.superseded_reservation_refs) is not tuple:
            raise ClosedValidationError("reconciliation.superseded_reservation_refs: tuple required")
        checked_refs = tuple(_validate_non_empty_id(r, label="reconciliation.ref") for r in self.superseded_reservation_refs)
        if tuple(sorted(set(checked_refs))) != checked_refs:
            raise ClosedValidationError("reconciliation.superseded_reservation_refs: must be strictly sorted and unique")
        validate_opaque_ref(self.approving_principal_ref, field_name="reconciliation.approving_principal_ref", expected_prefix="principal")
        validate_envelope_timestamp_utc(self.reconciled_at_utc, field_name="reconciliation.reconciled_at_utc")
        validate_sha256_prefixed(self.signature_digest, field_name="reconciliation.signature_digest")

    @classmethod
    def from_dict(cls, data: object) -> SignedReconciliation:
        m = require_exact_keys(data, _RECON_KEYS, label="restoration_reconciliation")
        if m["$schema"] != _RECONCILIATION_SCHEMA:
            raise ClosedValidationError("restoration_reconciliation: schema mismatch")
        if not isinstance(m["quarantined_nonces"], list) or not isinstance(m["superseded_reservation_refs"], list):
            raise ClosedValidationError("restoration_reconciliation: nonce/ref arrays must be lists")
        return cls(
            reconciliation_id=m["reconciliation_id"],
            quarantine_id=m["quarantine_id"],
            restored_point_us=m["restored_point_us"],
            lost_window_end_us=m["lost_window_end_us"],
            export_complete=m["export_complete"],
            external_export_digest=m["external_export_digest"],
            quarantined_nonces=tuple(m["quarantined_nonces"]),
            superseded_reservation_refs=tuple(m["superseded_reservation_refs"]),
            approving_principal_ref=m["approving_principal_ref"],
            reconciled_at_utc=m["reconciled_at_utc"],
            signature_digest=m["signature_digest"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "$schema": _RECONCILIATION_SCHEMA,
            "reconciliation_id": self.reconciliation_id,
            "quarantine_id": self.quarantine_id,
            "restored_point_us": self.restored_point_us,
            "lost_window_end_us": self.lost_window_end_us,
            "export_complete": self.export_complete,
            "external_export_digest": self.external_export_digest,
            "quarantined_nonces": list(self.quarantined_nonces),
            "superseded_reservation_refs": list(self.superseded_reservation_refs),
            "approving_principal_ref": self.approving_principal_ref,
            "reconciled_at_utc": self.reconciled_at_utc,
            "signature_digest": self.signature_digest,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical_json()).hexdigest()


@runtime_checkable
class ReconciliationVerifierPort(Protocol):
    """Cryptographically verifies a signed restoration reconciliation artifact."""

    def verify_reconciliation(self, reconciliation: SignedReconciliation) -> bool: ...


def _parse_lifted_reconciliation(
    qid: str, restored_us: int, lost_end_us: int, rec_digest: Any, rec_json: Any,
) -> SignedReconciliation:
    if rec_json is None or rec_digest is None:
        raise LedgerIntegrityError("reservation_ledger: lifted quarantine missing reconciliation")
    raw = bytes(rec_json)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != rec_digest:
        raise LedgerIntegrityError("reservation_ledger: quarantine reconciliation bytes do not verify")
    try:
        recon = SignedReconciliation.from_dict(json.loads(raw.decode("utf-8")))
    except (ValueError, TypeError, KeyError, UnicodeDecodeError, ClosedValidationError):
        raise LedgerIntegrityError("reservation_ledger: quarantine reconciliation bytes do not parse") from None
    if recon.canonical_json() != raw or (recon.quarantine_id, recon.restored_point_us, recon.lost_window_end_us) != (
        qid, restored_us, lost_end_us,
    ):
        raise LedgerIntegrityError("reservation_ledger: quarantine reconciliation column mismatch")
    return recon


def _load_and_verify_quarantine_rows(
    cx: Any,
) -> tuple[QuarantineRecord | None, tuple[QuarantineRecord, ...], tuple[SignedReconciliation, ...]]:
    rows = cx.execute(
        "SELECT quarantine_id, state, restored_point_us, lost_window_end_us, reason_code,"
        " reconciliation_digest, reconciliation_json"
        " FROM restoration_quarantine ORDER BY quarantine_id",
    ).fetchall()
    active: QuarantineRecord | None = None
    lifted: list[QuarantineRecord] = []
    reconciliations: list[SignedReconciliation] = []
    for qid, state, restored_us, lost_end_us, reason, rec_digest, rec_json in rows:
        if state == "active":
            if active is not None or rec_digest is not None or rec_json is not None:
                raise LedgerIntegrityError("reservation_ledger: invalid active quarantine row")
            active = QuarantineRecord(qid, state, restored_us, lost_end_us, reason, None)
        elif state == "lifted":
            recon = _parse_lifted_reconciliation(qid, restored_us, lost_end_us, rec_digest, rec_json)
            reconciliations.append(recon)
            lifted.append(QuarantineRecord(qid, state, restored_us, lost_end_us, reason, rec_digest))
        else:
            raise LedgerIntegrityError("reservation_ledger: unknown quarantine state")
    return active, tuple(lifted), tuple(reconciliations)


def _acquire_pg_shared_xact_lock(cx: Any, dialect_name: str, advisory_lock_key: int | None) -> None:
    if dialect_name == "postgresql" and advisory_lock_key is not None:
        cx.execute("SELECT pg_catalog.pg_advisory_xact_lock_shared(?)", (advisory_lock_key,))


def _enforce_quarantine_against_auth(
    cx: Any, *, authorization: AuthorizationReceipt, authorization_digest: str,
) -> None:
    active, lifted, reconciliations = _load_and_verify_quarantine_rows(cx)
    if active is not None:
        raise RestorationQuarantineError("restoration_quarantine_active")
    hit = cx.execute(
        "SELECT 1 FROM quarantined_nonce WHERE nonce = ? OR authorization_digest = ?",
        (authorization.single_use_nonce, authorization_digest),
    ).fetchone()
    if hit is not None:
        raise RestorationQuarantineError("nonce_quarantined")
    for recon in reconciliations:
        if authorization.single_use_nonce in recon.quarantined_nonces:
            raise RestorationQuarantineError("nonce_quarantined")
    issued_us = parse_timestamp_utc_micros(authorization.issued_at_utc, allow_whole_seconds=True)
    valid_until_us = parse_timestamp_utc_micros(authorization.valid_until_utc, allow_whole_seconds=True)
    for rec in lifted:
        if issued_us <= rec.lost_window_end_us and valid_until_us > rec.restored_point_us:
            raise RestorationQuarantineError("authorization_in_quarantined_window")


def check_quarantine_before_reserve(
    cx: Any,
    dialect_name: str,
    *,
    authorization: AuthorizationReceipt,
    authorization_digest: str,
    advisory_lock_key: int | None,
) -> None:
    """Enforce R-04 restoration quarantine, quarantined nonces, and lost-window overlap in TX."""
    _acquire_pg_shared_xact_lock(cx, dialect_name, advisory_lock_key)
    _enforce_quarantine_against_auth(cx, authorization=authorization, authorization_digest=authorization_digest)


def _verify_and_parse_stored_auth(raw_obj: Any, *, authorization_digest: str, nonce: str) -> AuthorizationReceipt:
    if not isinstance(raw_obj, (bytes, bytearray, memoryview)):
        raise LedgerIntegrityError("reservation_ledger: stored authorization bytes do not verify")
    raw = bytes(raw_obj)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != authorization_digest:
        raise LedgerIntegrityError("reservation_ledger: stored authorization bytes do not verify")
    try:
        auth = AuthorizationReceipt.from_dict(json.loads(raw.decode("utf-8")))
    except (ValueError, TypeError, KeyError, UnicodeDecodeError, ClosedValidationError):
        raise LedgerIntegrityError("reservation_ledger: stored authorization_json does not parse") from None
    if canonicalize_jcs(auth.to_dict()) != raw or auth.single_use_nonce != nonce:
        raise LedgerIntegrityError("reservation_ledger: stored authorization row inconsistent")
    return auth


def check_quarantine_for_existing_key(
    cx: Any,
    dialect_name: str,
    row_lock_suffix: str,
    *,
    authorization_digest: str,
    nonce: str,
    advisory_lock_key: int | None,
) -> None:
    """Enforce R-04 quarantine checks on an existing reservation row before advancing/finalizing."""
    _acquire_pg_shared_xact_lock(cx, dialect_name, advisory_lock_key)
    row = cx.execute(
        f"SELECT authorization_json FROM reservation WHERE authorization_digest = ? AND nonce = ?{row_lock_suffix}",
        (authorization_digest, nonce),
    ).fetchone()
    if row is None:
        active, _, _ = _load_and_verify_quarantine_rows(cx)
        if active is not None:
            raise RestorationQuarantineError("restoration_quarantine_active")
        return
    auth = _verify_and_parse_stored_auth(row[0], authorization_digest=authorization_digest, nonce=nonce)
    _enforce_quarantine_against_auth(cx, authorization=auth, authorization_digest=authorization_digest)


def _validate_nonce_pairs(pairs: Iterable[tuple[str, str | None]]) -> tuple[tuple[str, str | None], ...]:
    by_nonce: dict[str, str | None] = {}
    for item in pairs:
        if type(item) is not tuple or len(item) != 2:
            raise ClosedValidationError("export_diff_nonces: expected (nonce, auth_digest) tuples")
        nonce = _validate_nonce(item[0], label="export_diff_nonces.nonce")
        auth_digest = None if item[1] is None else validate_sha256_prefixed(item[1], field_name="auth_digest")
        if nonce in by_nonce:
            existing = by_nonce[nonce]
            if existing is not None and auth_digest is not None and existing != auth_digest:
                raise ClosedValidationError("export_diff_nonces: conflicting authorization_digest for nonce")
            by_nonce[nonce] = existing if existing is not None else auth_digest
        else:
            by_nonce[nonce] = auth_digest
    return tuple(sorted(by_nonce.items()))


def _insert_quarantined_nonce(cx: Any, qid: str, nonce: str, auth_digest: str | None, source: str) -> None:
    existing = cx.execute("SELECT authorization_digest FROM quarantined_nonce WHERE nonce = ?", (nonce,)).fetchone()
    if existing is not None and existing[0] is not None and auth_digest is not None and existing[0] != auth_digest:
        raise ClosedValidationError("quarantine: conflicting authorization_digest for quarantined nonce")
    cx.execute(
        "INSERT INTO quarantined_nonce (nonce, quarantine_id, authorization_digest, source)"
        " VALUES (?, ?, ?, ?) ON CONFLICT (nonce) DO UPDATE SET authorization_digest = excluded.authorization_digest"
        " WHERE quarantined_nonce.authorization_digest IS NULL AND excluded.authorization_digest IS NOT NULL",
        (nonce, qid, auth_digest, source),
    )


def validate_new_quarantine_id(value: object, *, tx_event_recorder: TxEventRecorder | None) -> str:
    """Validate a NEW quarantine id; with a recorder bound it must also be a recordable event reference."""
    qid = _validate_non_empty_id(value, label="quarantine_id")
    if tx_event_recorder is not None and not is_recordable_ref(qid):
        raise ClosedValidationError("quarantine_id: cannot be recorded as an event reference")
    return qid


def quarantine_event_ref(qid: str) -> str:
    """Return ``qid``, or a deterministic digest reference for an already active id the log would refuse."""
    if is_recordable_ref(qid):
        return qid
    try:
        raw = qid.encode("utf-8")
    except UnicodeEncodeError:
        raise ClosedValidationError("quarantine_id: lone surrogate has no event reference") from None
    return f"quarantine_ref:sha256:{hashlib.sha256(raw).hexdigest()}"


def enter_quarantine_in_tx(
    cx: Any,
    *,
    quarantine_id: str,
    restored_point_us: int,
    lost_window_end_us: int,
    reason_code: str,
    export_diff_nonces: Iterable[tuple[str, str | None]],
    tx_event_recorder: TxEventRecorder | None = None,
    authenticated_clock_us: int | None = None,
) -> QuarantineRecord:
    """Insert an active restoration quarantine, known lost-window nonces and its ``quarantine_entered`` event."""
    qid = validate_new_quarantine_id(quarantine_id, tx_event_recorder=tx_event_recorder)
    restored = _validate_us(restored_point_us, label="restored_point_us")
    lost_end = _validate_us(lost_window_end_us, label="lost_window_end_us")
    if lost_end < restored:
        raise ClosedValidationError("quarantine: lost_window_end_us < restored_point_us")
    reason = _validate_reason_code(reason_code, label="reason_code")
    checked_pairs = _validate_nonce_pairs(export_diff_nonces)
    event_us = lost_end if authenticated_clock_us is None else _validate_us(
        authenticated_clock_us, label="authenticated_clock_us")
    if cx.execute("SELECT 1 FROM restoration_quarantine WHERE state = 'active'").fetchone() is not None:
        raise RestorationQuarantineError("quarantine_already_active")
    if cx.execute("SELECT 1 FROM restoration_quarantine WHERE quarantine_id = ?", (qid,)).fetchone() is not None:
        raise ClosedValidationError("quarantine: duplicate quarantine_id")
    try:
        cx.execute(
            "INSERT INTO restoration_quarantine (quarantine_id, state, restored_point_us,"
            " lost_window_end_us, reason_code) VALUES (?, 'active', ?, ?, ?)",
            (qid, restored, lost_end, reason),
        )
    except Exception as exc:
        if is_unique_violation(exc):
            raise RestorationQuarantineError("quarantine_already_active") from None
        if is_integrity_or_guard_error(exc):
            raise ClosedValidationError("quarantine: rejected by schema constraints") from None
        raise
    for nonce, auth_digest in checked_pairs:
        _insert_quarantined_nonce(cx, qid, nonce, auth_digest, "export_diff")
    record_tx_event(
        cx, tx_event_recorder, runtime_kind=KIND_QUARANTINE, event_type="quarantine_entered",
        entity_ref=qid, nonce=None, recorded_at_utc=utc_from_micros(event_us),
    )
    return QuarantineRecord(qid, "active", restored, lost_end, reason, None)


def _verify_reconciliation_sig(
    verifier: ReconciliationVerifierPort, reconciliation: SignedReconciliation,
) -> None:
    try:
        verified = verifier.verify_reconciliation(reconciliation) is True
    except Exception:  # noqa: BLE001 - redact signer/verifier details
        verified = False
    if not verified:
        raise RestorationQuarantineError("reconciliation_signature_invalid") from None


def prepare_verified_lift(
    *,
    quarantine_id: str,
    reconciliation: SignedReconciliation,
    verifier: ReconciliationVerifierPort,
    authenticated_clock_us: int,
) -> tuple[str, SignedReconciliation, int, bytes, str]:
    """Validate and cryptographically verify reconciliation outside locks/transactions (ADR-0002 §3.1)."""
    qid = _validate_non_empty_id(quarantine_id, label="quarantine_id")
    if not isinstance(reconciliation, SignedReconciliation):
        raise ClosedValidationError("reconciliation: SignedReconciliation required")
    if not isinstance(verifier, ReconciliationVerifierPort):
        raise ClosedValidationError("verifier: ReconciliationVerifierPort required")
    clock_us = _validate_us(authenticated_clock_us, label="authenticated_clock_us")
    if reconciliation.quarantine_id != qid or reconciliation.lost_window_end_us > clock_us:
        raise RestorationQuarantineError("reconciliation_window_mismatch")
    _verify_reconciliation_sig(verifier, reconciliation)
    rec_bytes = reconciliation.canonical_json()
    rec_digest = "sha256:" + hashlib.sha256(rec_bytes).hexdigest()
    return qid, reconciliation, clock_us, rec_bytes, rec_digest


def lift_quarantine_in_tx(
    cx: Any,
    *,
    qid: str,
    reconciliation: SignedReconciliation,
    rec_bytes: bytes,
    rec_digest: str,
    tx_event_recorder: TxEventRecorder | None = None,
    authenticated_clock_us: int | None = None,
) -> QuarantineRecord:
    """Persist a pre-verified signed reconciliation, move active quarantine to lifted and record the event."""
    row = cx.execute(
        "SELECT quarantine_id, state, restored_point_us, lost_window_end_us, reason_code"
        " FROM restoration_quarantine WHERE quarantine_id = ? AND state = 'active'",
        (qid,),
    ).fetchone()
    if row is None:
        raise RestorationQuarantineError("quarantine_not_active")
    if reconciliation.restored_point_us != row[2] or reconciliation.lost_window_end_us < row[3]:
        raise RestorationQuarantineError("reconciliation_window_mismatch")
    moved = cx.execute(
        "UPDATE restoration_quarantine SET state = 'lifted', lost_window_end_us = ?,"
        " reconciliation_digest = ?, reconciliation_json = ?"
        " WHERE quarantine_id = ? AND state = 'active'",
        (reconciliation.lost_window_end_us, rec_digest, rec_bytes, qid),
    ).rowcount
    if moved != 1:
        raise RestorationQuarantineError("quarantine_not_active")
    for nonce in reconciliation.quarantined_nonces:
        _insert_quarantined_nonce(cx, qid, nonce, None, "reconciliation")
    event_us = reconciliation.lost_window_end_us if authenticated_clock_us is None else authenticated_clock_us
    record_tx_event(
        cx, tx_event_recorder, runtime_kind=KIND_QUARANTINE, event_type="quarantine_lifted",
        entity_ref=quarantine_event_ref(qid), nonce=None, recorded_at_utc=utc_from_micros(event_us),
    )
    return QuarantineRecord(qid, "lifted", row[2], reconciliation.lost_window_end_us, row[4], rec_digest)


def read_quarantine_status_in_tx(cx: Any) -> RestorationQuarantineStatus:
    """Read and digest-verify all restoration_quarantine rows plus quarantined nonce count."""
    active, lifted, _ = _load_and_verify_quarantine_rows(cx)
    count_row = cx.execute("SELECT COUNT(*) FROM quarantined_nonce").fetchone()
    return RestorationQuarantineStatus(active, lifted, int(count_row[0]) if count_row else 0)
