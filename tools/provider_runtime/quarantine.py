"""Restoration quarantine state machine, signed reconciliation, and SQLite DDL (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
import json
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    validate_envelope_timestamp_utc,
    validate_opaque_ref,
    validate_sha256_prefixed,
)
from tools.provider_runtime.backends import is_integrity_or_guard_error, is_unique_violation
from tools.provider_runtime.ports import LedgerIntegrityError, RestorationQuarantineError

_RECONCILIATION_SCHEMA: Final[str] = "smart_ads/restoration_reconciliation/v1"

SQLITE_CORE_STMTS: Final[tuple[str, ...]] = (
    """CREATE TABLE IF NOT EXISTS reservation (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  reservation_digest TEXT NOT NULL UNIQUE,
  reservation_json BLOB NOT NULL,
  authorization_json BLOB NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','consumed','in_doubt')),
  phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 3),
  in_doubt_reason TEXT CHECK (in_doubt_reason IN
    ('pre_dispatch_freshness_failure','pre_mutation_conflict_or_drift','ambiguous_external_effect')),
  failure_code TEXT,
  response_digest TEXT,
  authority_epoch INTEGER NOT NULL,
  authority_digest TEXT NOT NULL,
  selection_digest TEXT NOT NULL,
  fingerprint_digest TEXT NOT NULL,
  clock_lower_us INTEGER NOT NULL,
  clock_now_us INTEGER NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  UNIQUE (nonce),
  CHECK ((state = 'in_doubt') = (in_doubt_reason IS NOT NULL))
)""",
    """CREATE TABLE IF NOT EXISTS consumption (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  execution_digest TEXT NOT NULL,
  execution_json BLOB NOT NULL,
  consumption_digest TEXT NOT NULL,
  consumption_json BLOB NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  FOREIGN KEY (authorization_digest, nonce) REFERENCES reservation (authorization_digest, nonce)
)""",
    """CREATE TRIGGER IF NOT EXISTS reservation_guard BEFORE UPDATE ON reservation
BEGIN
  SELECT RAISE(ABORT, 'reservation_terminal_immutable') WHERE OLD.state <> 'reserved';
  SELECT RAISE(ABORT, 'reservation_identity_immutable') WHERE
    NEW.authorization_digest <> OLD.authorization_digest OR NEW.nonce <> OLD.nonce
    OR NEW.reservation_digest <> OLD.reservation_digest
    OR NEW.reservation_json <> OLD.reservation_json
    OR NEW.authorization_json <> OLD.authorization_json
    OR NEW.authority_digest <> OLD.authority_digest OR NEW.selection_digest <> OLD.selection_digest
    OR NEW.authority_epoch <> OLD.authority_epoch OR NEW.clock_lower_us <> OLD.clock_lower_us
    OR NEW.clock_now_us <> OLD.clock_now_us
    OR NEW.fingerprint_digest <> OLD.fingerprint_digest;
  SELECT RAISE(ABORT, 'reservation_phase_skip') WHERE NEW.phase > OLD.phase + 1;
  SELECT RAISE(ABORT, 'reservation_phase_regression') WHERE NEW.phase < OLD.phase;
  SELECT RAISE(ABORT, 'consumed_requires_phase_3_and_consumption_row') WHERE NEW.state = 'consumed'
    AND (OLD.phase <> 3 OR NOT EXISTS (SELECT 1 FROM consumption c
      WHERE c.authorization_digest = NEW.authorization_digest AND c.nonce = NEW.nonce));
END""",
    "CREATE TRIGGER IF NOT EXISTS reservation_no_delete BEFORE DELETE ON reservation\n"
    "BEGIN SELECT RAISE(ABORT, 'reservation_rows_are_never_deleted'); END",
    "CREATE TRIGGER IF NOT EXISTS consumption_append_only BEFORE UPDATE ON consumption\n"
    "BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END",
    "CREATE TRIGGER IF NOT EXISTS consumption_no_delete BEFORE DELETE ON consumption\n"
    "BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END",
)
SQLITE_SCHEMA: Final[str] = ";\n".join(SQLITE_CORE_STMTS) + ";\n"

SQLITE_CLOCK_DDL: Final[tuple[str, ...]] = (
    "ALTER TABLE reservation ADD COLUMN dispatch_now_us INTEGER",
    "ALTER TABLE reservation ADD COLUMN dispatch_lower_us INTEGER",
    """CREATE TRIGGER dispatch_clock_guard BEFORE UPDATE ON reservation
    BEGIN
      SELECT RAISE(ABORT, 'dispatch_clock_immutable') WHERE
        (NEW.dispatch_now_us IS NOT OLD.dispatch_now_us OR NEW.dispatch_lower_us IS NOT OLD.dispatch_lower_us)
        AND NOT (OLD.phase = 2 AND NEW.phase = 3);
      SELECT RAISE(ABORT, 'invalid_dispatch_clock') WHERE
        ((OLD.phase = 2 AND NEW.phase = 3) OR NEW.state = 'consumed') AND
        (typeof(NEW.dispatch_now_us) <> 'integer' OR typeof(NEW.dispatch_lower_us) <> 'integer'
         OR NEW.dispatch_now_us < OLD.clock_now_us OR NEW.dispatch_lower_us < OLD.clock_lower_us
         OR NEW.dispatch_lower_us > NEW.dispatch_now_us);
    END""",
)

SQLITE_QUARANTINE_DDL: Final[tuple[str, ...]] = (
    """CREATE TABLE restoration_quarantine (
  quarantine_id TEXT PRIMARY KEY,
  state TEXT NOT NULL CHECK (state IN ('active', 'lifted')),
  restored_point_us INTEGER NOT NULL CHECK (restored_point_us >= 0),
  lost_window_end_us INTEGER NOT NULL CHECK (lost_window_end_us >= restored_point_us),
  reason_code TEXT NOT NULL,
  reconciliation_digest TEXT,
  reconciliation_json BLOB,
  CHECK ((state = 'lifted') = (reconciliation_digest IS NOT NULL AND reconciliation_json IS NOT NULL))
)""",
    "CREATE UNIQUE INDEX one_active_restoration_quarantine ON restoration_quarantine (state) WHERE state = 'active'",
    """CREATE TABLE quarantined_nonce (
  nonce TEXT PRIMARY KEY,
  quarantine_id TEXT NOT NULL REFERENCES restoration_quarantine (quarantine_id),
  authorization_digest TEXT,
  source TEXT NOT NULL CHECK (source IN ('export_diff', 'reconciliation'))
)""",
    """CREATE TRIGGER restoration_quarantine_guard BEFORE UPDATE ON restoration_quarantine
BEGIN
  SELECT RAISE(ABORT, 'quarantine_terminal_immutable') WHERE OLD.state <> 'active';
  SELECT RAISE(ABORT, 'quarantine_identity_immutable') WHERE
    NEW.quarantine_id <> OLD.quarantine_id OR NEW.restored_point_us <> OLD.restored_point_us
    OR NEW.reason_code <> OLD.reason_code;
  SELECT RAISE(ABORT, 'quarantine_window_regression') WHERE NEW.lost_window_end_us < OLD.lost_window_end_us;
  SELECT RAISE(ABORT, 'quarantine_invalid_transition') WHERE NEW.state <> 'lifted';
END""",
    "CREATE TRIGGER restoration_quarantine_no_delete BEFORE DELETE ON restoration_quarantine\n"
    "BEGIN SELECT RAISE(ABORT, 'restoration_quarantine_append_only'); END",
    "CREATE TRIGGER quarantined_nonce_append_only BEFORE UPDATE ON quarantined_nonce\n"
    "BEGIN SELECT RAISE(ABORT, 'quarantined_nonce_is_append_only'); END",
    "CREATE TRIGGER quarantined_nonce_no_delete BEFORE DELETE ON quarantined_nonce\n"
    "BEGIN SELECT RAISE(ABORT, 'quarantined_nonce_is_append_only'); END",
    """CREATE TRIGGER reservation_quarantine_guard BEFORE INSERT ON reservation
BEGIN
  SELECT RAISE(ABORT, 'restoration_quarantine_active') WHERE EXISTS (
    SELECT 1 FROM restoration_quarantine WHERE state = 'active'
  );
  SELECT RAISE(ABORT, 'nonce_quarantined') WHERE EXISTS (
    SELECT 1 FROM quarantined_nonce WHERE nonce = NEW.nonce OR authorization_digest = NEW.authorization_digest
  );
END""",
)


def _validate_non_empty_id(value: object, *, label: str) -> str:
    if type(value) is not str or not value or value != value.strip() or any(ch.isspace() for ch in value):
        raise ClosedValidationError(f"{label}: expected non-empty whitespace-free str")
    return value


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


def check_quarantine_before_reserve(
    cx: Any, dialect_name: str, *, authorization: AuthorizationReceipt, authorization_digest: str,
) -> None:
    """Enforce R-04 restoration quarantine, quarantined nonces, and lost-window overlap in TX."""
    if dialect_name == "postgresql":
        cx.execute("LOCK TABLE restoration_quarantine IN SHARE MODE")
    rows = cx.execute(
        "SELECT quarantine_id, state, restored_point_us, lost_window_end_us"
        " FROM restoration_quarantine ORDER BY quarantine_id",
    ).fetchall()
    for _, state, _, _ in rows:
        if state == "active":
            raise RestorationQuarantineError("restoration_quarantine_active")
    hit = cx.execute(
        "SELECT 1 FROM quarantined_nonce WHERE nonce = ? OR authorization_digest = ?",
        (authorization.single_use_nonce, authorization_digest),
    ).fetchone()
    if hit is not None:
        raise RestorationQuarantineError("nonce_quarantined")
    issued_us = parse_timestamp_utc_micros(authorization.issued_at_utc, allow_whole_seconds=True)
    valid_until_us = parse_timestamp_utc_micros(authorization.valid_until_utc, allow_whole_seconds=True)
    for _, _, restored_us, lost_end_us in rows:
        if issued_us <= lost_end_us and valid_until_us > restored_us:
            raise RestorationQuarantineError("authorization_in_quarantined_window")


def enter_quarantine_in_tx(
    cx: Any,
    *,
    quarantine_id: str,
    restored_point_us: int,
    lost_window_end_us: int,
    reason_code: str,
    export_diff_nonces: Iterable[tuple[str, str | None]],
) -> QuarantineRecord:
    """Insert an active restoration quarantine and any known lost-window nonces."""
    qid = _validate_non_empty_id(quarantine_id, label="quarantine_id")
    restored = _validate_us(restored_point_us, label="restored_point_us")
    lost_end = _validate_us(lost_window_end_us, label="lost_window_end_us")
    if lost_end < restored:
        raise ClosedValidationError("quarantine: lost_window_end_us < restored_point_us")
    reason = _validate_reason_code(reason_code, label="reason_code")
    checked_pairs = _validate_nonce_pairs(export_diff_nonces)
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
        cx.execute(
            "INSERT INTO quarantined_nonce (nonce, quarantine_id, authorization_digest, source)"
            " VALUES (?, ?, ?, 'export_diff') ON CONFLICT (nonce) DO NOTHING",
            (nonce, qid, auth_digest),
        )
    return QuarantineRecord(qid, "active", restored, lost_end, reason, None)


def _validate_nonce_pairs(pairs: Iterable[tuple[str, str | None]]) -> tuple[tuple[str, str | None], ...]:
    out: list[tuple[str, str | None]] = []
    for item in pairs:
        if type(item) is not tuple or len(item) != 2:
            raise ClosedValidationError("export_diff_nonces: expected (nonce, auth_digest) tuples")
        nonce = _validate_nonce(item[0], label="export_diff_nonces.nonce")
        auth_digest = None if item[1] is None else validate_sha256_prefixed(item[1], field_name="auth_digest")
        out.append((nonce, auth_digest))
    return tuple(out)


def _verify_reconciliation_sig(
    verifier: ReconciliationVerifierPort, reconciliation: SignedReconciliation,
) -> None:
    try:
        verified = verifier.verify_reconciliation(reconciliation) is True
    except Exception:  # noqa: BLE001 - redact signer/verifier details
        verified = False
    if not verified:
        raise RestorationQuarantineError("reconciliation_signature_invalid") from None


def lift_quarantine_in_tx(
    cx: Any,
    *,
    quarantine_id: str,
    reconciliation: SignedReconciliation,
    verifier: ReconciliationVerifierPort,
    authenticated_clock_us: int,
) -> QuarantineRecord:
    """Verify signed reconciliation and move active quarantine to lifted."""
    qid = _validate_non_empty_id(quarantine_id, label="quarantine_id")
    if not isinstance(reconciliation, SignedReconciliation):
        raise ClosedValidationError("reconciliation: SignedReconciliation required")
    if not isinstance(verifier, ReconciliationVerifierPort):
        raise ClosedValidationError("verifier: ReconciliationVerifierPort required")
    clock_us = _validate_us(authenticated_clock_us, label="authenticated_clock_us")
    row = cx.execute(
        "SELECT quarantine_id, state, restored_point_us, lost_window_end_us, reason_code"
        " FROM restoration_quarantine WHERE quarantine_id = ? AND state = 'active'",
        (qid,),
    ).fetchone()
    if row is None:
        raise RestorationQuarantineError("quarantine_not_active")
    if (
        reconciliation.quarantine_id != qid
        or reconciliation.restored_point_us != row[2]
        or reconciliation.lost_window_end_us < row[3]
        or reconciliation.lost_window_end_us > clock_us
    ):
        raise RestorationQuarantineError("reconciliation_window_mismatch")
    _verify_reconciliation_sig(verifier, reconciliation)
    rec_bytes = reconciliation.canonical_json()
    rec_digest = "sha256:" + hashlib.sha256(rec_bytes).hexdigest()
    moved = cx.execute(
        "UPDATE restoration_quarantine SET state = 'lifted', lost_window_end_us = ?,"
        " reconciliation_digest = ?, reconciliation_json = ?"
        " WHERE quarantine_id = ? AND state = 'active'",
        (reconciliation.lost_window_end_us, rec_digest, rec_bytes, qid),
    ).rowcount
    if moved != 1:
        raise RestorationQuarantineError("quarantine_not_active")
    for nonce in reconciliation.quarantined_nonces:
        cx.execute(
            "INSERT INTO quarantined_nonce (nonce, quarantine_id, authorization_digest, source)"
            " VALUES (?, ?, NULL, 'reconciliation') ON CONFLICT (nonce) DO NOTHING",
            (nonce, qid),
        )
    return QuarantineRecord(qid, "lifted", row[2], reconciliation.lost_window_end_us, row[4], rec_digest)


def read_quarantine_status_in_tx(cx: Any) -> RestorationQuarantineStatus:
    """Read and digest-verify all restoration_quarantine rows plus quarantined nonce count."""
    rows = cx.execute(
        "SELECT quarantine_id, state, restored_point_us, lost_window_end_us, reason_code,"
        " reconciliation_digest, reconciliation_json"
        " FROM restoration_quarantine ORDER BY quarantine_id",
    ).fetchall()
    active: QuarantineRecord | None = None
    lifted: list[QuarantineRecord] = []
    for qid, state, restored_us, lost_end_us, reason, rec_digest, rec_json in rows:
        if state == "lifted":
            if rec_json is None or rec_digest is None:
                raise LedgerIntegrityError("reservation_ledger: lifted quarantine missing reconciliation")
            raw = bytes(rec_json)
            if "sha256:" + hashlib.sha256(raw).hexdigest() != rec_digest:
                raise LedgerIntegrityError("reservation_ledger: quarantine reconciliation bytes do not verify")
            json.loads(raw)
        rec = QuarantineRecord(qid, state, restored_us, lost_end_us, reason, rec_digest)
        if state == "active":
            active = rec
        else:
            lifted.append(rec)
    count_row = cx.execute("SELECT COUNT(*) FROM quarantined_nonce").fetchone()
    return RestorationQuarantineStatus(active, tuple(lifted), int(count_row[0]) if count_row else 0)
