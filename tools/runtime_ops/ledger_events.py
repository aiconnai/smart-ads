"""Append-only hash-chained ``ledger_event`` persistence, verification, and export diff (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any, Final

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_envelope_timestamp_utc, validate_sha256_prefixed
from tools.runtime_ops.table_digest import (
    RestoreVerificationError,
    RuntimeOpsError,
    _quiet_close,
    _quiet_rollback,
    _validate_autocommit_conn,
    _validate_pg_ident,
)

_EVENT_DOMAIN: Final[str] = "smart_ads/runtime_ops/ledger_event/v1"
_SQL_PATH: Final[Path] = Path(__file__).resolve().parent / "sql" / "001_ledger_event.sql"
_RUNTIME_KINDS: Final[frozenset[str]] = frozenset({"d4", "catalog", "provider", "quarantine"})
_EVENT_TYPES: Final[frozenset[str]] = frozenset({
    "d4_floor_cas",
    "catalog_cut_committed",
    "catalog_snapshot_published",
    "reservation_created",
    "reservation_claimed",
    "reservation_dispatch_started",
    "reservation_response_received",
    "reservation_consumed",
    "reservation_in_doubt",
    "quarantine_entered",
    "quarantine_lifted",
})
_EXPECTED_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("event_seq", "bigint", "NO"),
    ("runtime_kind", "text", "NO"),
    ("event_type", "text", "NO"),
    ("entity_ref", "text", "NO"),
    ("nonce", "text", "YES"),
    ("recorded_at_utc", "text", "NO"),
    ("prev_event_digest", "text", "YES"),
    ("event_digest", "text", "NO"),
)
_EXPECTED_TRIGGERS: Final[frozenset[tuple[str, str, int, str]]] = frozenset({
    ("ledger_event", "ledger_event_chain_guard", 7, "ledger_event_chain_guard_fn"),
    ("ledger_event", "ledger_event_append_only", 19, "ledger_event_append_only_fn"),
    ("ledger_event", "ledger_event_no_delete", 11, "ledger_event_append_only_fn"),
    ("ledger_event", "ledger_event_no_truncate", 34, "ledger_event_append_only_fn"),
})
_SENSITIVE_MARKERS: Final[tuple[str, ...]] = ("postgres://", "postgresql://", "password=", "secret=", "token=")


class LedgerEventError(RestoreVerificationError):
    """Hash chain, append-only schema, or export diff verification failed."""


def _validate_ref(value: Any, *, field_name: str) -> str:
    if type(value) is not str or not value or value != value.strip() or any(ch.isspace() for ch in value):
        raise ClosedValidationError(f"runtime_ops.ledger_event: invalid {field_name}")
    lower = value.lower()
    if any(m in lower for m in _SENSITIVE_MARKERS):
        raise ClosedValidationError(f"runtime_ops.ledger_event: sensitive marker forbidden in {field_name}")
    return value


def _validate_nonce(value: Any) -> str | None:
    if value is None:
        return None
    if type(value) is not str or not (1 <= len(value) <= 128) or any(not (0x21 <= ord(c) <= 0x7E) for c in value):
        raise ClosedValidationError("runtime_ops.ledger_event: invalid nonce")
    return value


def compute_ledger_event_digest(
    *,
    event_seq: int,
    runtime_kind: str,
    event_type: str,
    entity_ref: str,
    nonce: str | None,
    recorded_at_utc: str,
    prev_event_digest: str | None,
) -> str:
    """Compute canonical domain-separated SHA-256 digest for one ledger event."""
    payload = {
        "domain": _EVENT_DOMAIN,
        "event_seq": event_seq,
        "runtime_kind": runtime_kind,
        "event_type": event_type,
        "entity_ref": entity_ref,
        "nonce": nonce,
        "recorded_at_utc": recorded_at_utc,
        "prev_event_digest": prev_event_digest,
    }
    return "sha256:" + hashlib.sha256(canonicalize_jcs(payload)).hexdigest()


@dataclass(frozen=True, slots=True)
class LedgerEventRecord:
    """One append-only hash-chained ledger transition record."""

    event_seq: int
    runtime_kind: str
    event_type: str
    entity_ref: str
    nonce: str | None
    recorded_at_utc: str
    prev_event_digest: str | None
    event_digest: str

    def __post_init__(self) -> None:
        if type(self.event_seq) is not int or not (1 <= self.event_seq <= MAX_JCS_SAFE_INT):
            raise ClosedValidationError("runtime_ops.ledger_event: invalid event_seq")
        if self.runtime_kind not in _RUNTIME_KINDS or self.event_type not in _EVENT_TYPES:
            raise ClosedValidationError("runtime_ops.ledger_event: unknown runtime_kind or event_type")
        _validate_ref(self.entity_ref, field_name="entity_ref")
        _validate_nonce(self.nonce)
        validate_envelope_timestamp_utc(self.recorded_at_utc, field_name="ledger_event.recorded_at_utc")
        if (self.event_seq == 1) != (self.prev_event_digest is None):
            raise ClosedValidationError("runtime_ops.ledger_event: prev_event_digest mismatch with event_seq")
        if self.prev_event_digest is not None:
            validate_sha256_prefixed(self.prev_event_digest, field_name="ledger_event.prev_event_digest")
        validate_sha256_prefixed(self.event_digest, field_name="ledger_event.event_digest")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_seq": self.event_seq,
            "runtime_kind": self.runtime_kind,
            "event_type": self.event_type,
            "entity_ref": self.entity_ref,
            "nonce": self.nonce,
            "recorded_at_utc": self.recorded_at_utc,
            "prev_event_digest": self.prev_event_digest,
            "event_digest": self.event_digest,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())


@dataclass(frozen=True, slots=True)
class ExportDiffReport:
    """Lost-window difference between periodic external export and restored DB chain."""

    common_prefix_seq: int
    missing_from_restored: tuple[LedgerEventRecord, ...]
    extra_in_restored: tuple[LedgerEventRecord, ...]
    diverged_at_seq: int | None
    lost_window_nonces: tuple[str, ...]
    lost_window_entity_refs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "common_prefix_seq": self.common_prefix_seq,
            "missing_from_restored": [e.to_dict() for e in self.missing_from_restored],
            "extra_in_restored": [e.to_dict() for e in self.extra_in_restored],
            "diverged_at_seq": self.diverged_at_seq,
            "lost_window_nonces": list(self.lost_window_nonces),
            "lost_window_entity_refs": list(self.lost_window_entity_refs),
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())


def read_ledger_event_sql() -> str:
    """Return the packaged PostgreSQL 18 DDL script for ``ledger_event``."""
    return _SQL_PATH.read_text(encoding="utf-8")


def _extract_fn_bodies() -> dict[str, str]:
    script = read_ledger_event_sql()
    bodies: dict[str, str] = {}
    pos = 0
    while True:
        idx = script.find("CREATE FUNCTION ", pos)
        if idx == -1:
            return bodies
        start = idx + len("CREATE FUNCTION ")
        name = script[start : script.find("(", start)].strip()
        as_idx = script.find("AS $$", start)
        end_idx = -1 if as_idx == -1 else script.find("$$ LANGUAGE plpgsql", as_idx + 5)
        if as_idx == -1 or end_idx == -1:
            raise LedgerEventError("runtime_ops.ledger_event: malformed SQL script")
        bodies[name] = " ".join(script[as_idx + 5 : end_idx].split())
        pos = end_idx + 1


def install_ledger_event_schema(connect: Callable[[], Any]) -> None:
    """Install ``ledger_event`` table and append-only triggers in the active schema."""
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                cur.execute(read_ledger_event_sql())
                cur.execute("COMMIT")
            except BaseException:
                _quiet_rollback(cur)
                raise
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact SQL/driver errors
        raise RuntimeOpsError("runtime_ops.ledger_event: migration_failed") from None
    finally:
        _quiet_close(conn)


def _check_ledger_event_objects(cur: Any, schema_name: str) -> None:
    cur.execute(
        "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = 'ledger_event' ORDER BY ordinal_position",
        (schema_name,),
    )
    if tuple(cur.fetchall()) != _EXPECTED_COLS:
        raise LedgerEventError("runtime_ops.ledger_event: schema missing or tampered")
    bodies = _extract_fn_bodies()
    cur.execute(
        "SELECT cls.relname, trg.tgname, trg.tgenabled::text, trg.tgtype, proc.proname, "
        "proc.prosecdef, lang.lanname, proc.proconfig, proc.prosrc "
        "FROM pg_catalog.pg_trigger trg JOIN pg_catalog.pg_class cls ON cls.oid = trg.tgrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "JOIN pg_catalog.pg_proc proc ON proc.oid = trg.tgfoid "
        "JOIN pg_catalog.pg_language lang ON lang.oid = proc.prolang "
        "WHERE ns.nspname = %s AND cls.relname = 'ledger_event' AND NOT trg.tgisinternal "
        "AND trg.tgqual IS NULL AND COALESCE(pg_catalog.array_length(trg.tgattr, 1), 0) = 0 "
        "AND proc.pronamespace = cls.relnamespace AND proc.pronargs = 0",
        (schema_name,),
    )
    rows = cur.fetchall()
    seen = {
        (r[0], r[1], int(r[3]), r[4])
        for r in rows
        if r[2] == "A" and r[5] is False and r[6] == "plpgsql"
        and tuple(r[7] or ()) == ("search_path=pg_catalog, pg_temp",)
        and " ".join(r[8].split()) == bodies.get(r[4])
    }
    if len(rows) != len(_EXPECTED_TRIGGERS) or seen != _EXPECTED_TRIGGERS:
        raise LedgerEventError("runtime_ops.ledger_event: triggers missing or tampered")


def verify_ledger_event_schema(connect: Callable[[], Any]) -> str:
    """Verify ``ledger_event`` columns and append-only triggers; return schema name."""
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '15s'")
                cur.execute("SELECT pg_catalog.current_schema()")
                schema_name = cur.fetchone()[0]
                if not isinstance(schema_name, str) or not schema_name or schema_name.startswith("pg_temp"):
                    raise LedgerEventError("runtime_ops.ledger_event: invalid active schema")
                _check_ledger_event_objects(cur, schema_name)
                cur.execute("COMMIT")
                return schema_name
            except BaseException:
                _quiet_rollback(cur)
                raise
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise RuntimeOpsError("runtime_ops.ledger_event: storage_unavailable") from None
    finally:
        _quiet_close(conn)


def _insert_next_ledger_event(
    cur: Any,
    schema_name: str,
    *,
    runtime_kind: str,
    event_type: str,
    entity_ref: str,
    nonce: str | None,
    recorded_at_utc: str,
) -> LedgerEventRecord:
    _validate_pg_ident(schema_name)
    cur.execute("SET LOCAL search_path = pg_catalog")
    cur.execute(f'LOCK TABLE "{schema_name}"."ledger_event" IN EXCLUSIVE MODE')  # noqa: S608
    cur.execute(f'SELECT event_seq, event_digest FROM "{schema_name}"."ledger_event" ORDER BY event_seq DESC LIMIT 1')  # noqa: S608
    prev = cur.fetchone()
    seq = 1 if prev is None else int(prev[0]) + 1
    prev_digest = None if prev is None else str(prev[1])
    digest = compute_ledger_event_digest(
        event_seq=seq, runtime_kind=runtime_kind, event_type=event_type,
        entity_ref=entity_ref, nonce=nonce, recorded_at_utc=recorded_at_utc, prev_event_digest=prev_digest,
    )
    cur.execute(
        f'INSERT INTO "{schema_name}"."ledger_event" '  # noqa: S608
        "(event_seq, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc, prev_event_digest, event_digest) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (seq, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc, prev_digest, digest),
    )
    return LedgerEventRecord(seq, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc, prev_digest, digest)


def append_ledger_event(
    connect: Callable[[], Any],
    *,
    runtime_kind: str,
    event_type: str,
    entity_ref: str,
    recorded_at_utc: str,
    nonce: str | None = None,
) -> LedgerEventRecord:
    """Append one hash-chained event under table EXCLUSIVE lock."""
    if runtime_kind not in _RUNTIME_KINDS or event_type not in _EVENT_TYPES:
        raise ClosedValidationError("runtime_ops.ledger_event: unknown runtime_kind or event_type")
    checked_ref = _validate_ref(entity_ref, field_name="entity_ref")
    checked_nonce = _validate_nonce(nonce)
    validate_envelope_timestamp_utc(recorded_at_utc, field_name="ledger_event.recorded_at_utc")
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '15s'")
                cur.execute("SELECT pg_catalog.current_schema()")
                record = _insert_next_ledger_event(
                    cur, cur.fetchone()[0], runtime_kind=runtime_kind, event_type=event_type,
                    entity_ref=checked_ref, nonce=checked_nonce, recorded_at_utc=recorded_at_utc,
                )
                cur.execute("COMMIT")
                return record
            except BaseException:
                _quiet_rollback(cur)
                raise
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/SQL errors
        raise RuntimeOpsError("runtime_ops.ledger_event: storage_unavailable") from None
    finally:
        _quiet_close(conn)


def _read_events_after_seq(
    cur: Any, after_seq: int,
) -> tuple[str | None, tuple[LedgerEventRecord, ...]]:
    cur.execute("SELECT pg_catalog.current_schema()")
    schema_name = _validate_pg_ident(cur.fetchone()[0])
    cur.execute("SET LOCAL search_path = pg_catalog")
    prev_digest: str | None = None
    if after_seq > 0:
        cur.execute(f'SELECT event_digest FROM "{schema_name}"."ledger_event" WHERE event_seq = %s', (after_seq,))  # noqa: S608
        prev_row = cur.fetchone()
        if prev_row is None:
            raise LedgerEventError("runtime_ops.ledger_event: after_seq anchor missing")
        prev_digest = str(prev_row[0])
    cur.execute(
        f'SELECT event_seq, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc, prev_event_digest, event_digest '  # noqa: S608
        f'FROM "{schema_name}"."ledger_event" WHERE event_seq > %s ORDER BY event_seq ASC',
        (after_seq,),
    )
    return prev_digest, tuple(LedgerEventRecord(*r) for r in cur.fetchall())


def export_ledger_events(connect: Callable[[], Any], *, after_seq: int = 0) -> tuple[LedgerEventRecord, ...]:
    """Read and hash-verify ``ledger_event`` rows after ``after_seq`` inside REPEATABLE READ."""
    if type(after_seq) is not int or not (0 <= after_seq <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError("runtime_ops.ledger_event: invalid after_seq")
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                prev_digest, events = _read_events_after_seq(cur, after_seq)
                cur.execute("COMMIT")
            except BaseException:
                _quiet_rollback(cur)
                raise
            verify_ledger_event_chain(events, expected_start_seq=after_seq + 1, expected_prev_digest=prev_digest)
            return events
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise RuntimeOpsError("runtime_ops.ledger_event: storage_unavailable") from None
    finally:
        _quiet_close(conn)


def verify_ledger_event_chain(
    events: Sequence[LedgerEventRecord], *, expected_start_seq: int = 1, expected_prev_digest: str | None = None,
) -> str | None:
    """Verify hash linkage and per-row digests; return tip ``event_digest`` or ``expected_prev_digest``."""
    if isinstance(events, (str, bytes, bytearray)):
        raise ClosedValidationError("runtime_ops.ledger_event: events must be a sequence")
    seq = expected_start_seq
    prev = expected_prev_digest
    for event in events:
        if not isinstance(event, LedgerEventRecord):
            raise LedgerEventError("runtime_ops.ledger_event: LedgerEventRecord required")
        if event.event_seq != seq or event.prev_event_digest != prev:
            raise LedgerEventError("runtime_ops.ledger_event: broken hash chain or sequence gap")
        expected = compute_ledger_event_digest(
            event_seq=event.event_seq, runtime_kind=event.runtime_kind, event_type=event.event_type,
            entity_ref=event.entity_ref, nonce=event.nonce,
            recorded_at_utc=event.recorded_at_utc, prev_event_digest=event.prev_event_digest,
        )
        if event.event_digest != expected:
            raise LedgerEventError("runtime_ops.ledger_event: event digest mismatch")
        seq += 1
        prev = event.event_digest
    return prev


def diff_external_export(
    exported_events: Sequence[LedgerEventRecord], restored_events: Sequence[LedgerEventRecord],
) -> ExportDiffReport:
    """Verify both chains and compute lost-window difference (ADR-0002 §3.7 item 4)."""
    exp = tuple(exported_events)
    res = tuple(restored_events)
    verify_ledger_event_chain(exp)
    verify_ledger_event_chain(res)
    prefix = 0
    diverged_at: int | None = None
    for left, right in zip(exp, res):
        if left != right:
            diverged_at = left.event_seq
            break
        prefix = left.event_seq
    missing = exp[prefix:]
    extra = res[prefix:]
    delta = missing + extra
    nonces = tuple(sorted({e.nonce for e in delta if e.nonce is not None}))
    refs = tuple(sorted({e.entity_ref for e in delta}))
    return ExportDiffReport(prefix, missing, extra, diverged_at, nonces, refs)


__all__ = [
    "ExportDiffReport",
    "LedgerEventError",
    "LedgerEventRecord",
    "append_ledger_event",
    "compute_ledger_event_digest",
    "diff_external_export",
    "export_ledger_events",
    "install_ledger_event_schema",
    "read_ledger_event_sql",
    "verify_ledger_event_chain",
    "verify_ledger_event_schema",
]
