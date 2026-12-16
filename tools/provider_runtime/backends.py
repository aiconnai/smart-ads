"""SQLite and PostgreSQL 18 dialects, versioned migrations and schema verification (NON-PRODUCTION).

Standard library plus repository contract imports only: no database driver (e.g. ``psycopg``) is
imported here; callers inject an autocommit connection factory.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
from pathlib import Path
import sqlite3
from typing import Any, Final

from smart_ads.contracts.scalars import ClosedValidationError
from tools.provider_runtime.ports import LedgerIntegrityError

ConnectionFactory = Callable[[], Any]

SQL_DIR: Final[Path] = Path(__file__).resolve().parent / "sql"
PG_MIGRATIONS: Final[tuple[tuple[int, str], ...]] = (
    (20260101, "001_initial_reservation_ledger.sql"),
    (20261212, "002_dispatch_clock_columns.sql"),
    (20261214, "003_restoration_quarantine.sql"),
)
RETRYABLE_SQLSTATES: Final[frozenset[str]] = frozenset({"40001", "40P01"})
_ALLOWED_PG_FILES: Final[frozenset[str]] = frozenset(name for _, name in PG_MIGRATIONS)
_EXPECTED_PG_RESERVATION_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("authorization_digest", "text", "NO"),
    ("nonce", "text", "NO"),
    ("reservation_digest", "text", "NO"),
    ("reservation_json", "bytea", "NO"),
    ("authorization_json", "bytea", "NO"),
    ("state", "text", "NO"),
    ("phase", "integer", "NO"),
    ("in_doubt_reason", "text", "YES"),
    ("failure_code", "text", "YES"),
    ("response_digest", "text", "YES"),
    ("authority_epoch", "bigint", "NO"),
    ("authority_digest", "text", "NO"),
    ("selection_digest", "text", "NO"),
    ("fingerprint_digest", "text", "NO"),
    ("clock_lower_us", "bigint", "NO"),
    ("clock_now_us", "bigint", "NO"),
    ("dispatch_now_us", "bigint", "YES"),
    ("dispatch_lower_us", "bigint", "YES"),
)
_EXPECTED_PG_CONSUMPTION_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("authorization_digest", "text", "NO"),
    ("nonce", "text", "NO"),
    ("execution_digest", "text", "NO"),
    ("execution_json", "bytea", "NO"),
    ("consumption_digest", "text", "NO"),
    ("consumption_json", "bytea", "NO"),
)
_EXPECTED_PG_MIGRATIONS_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("version", "bigint", "NO"),
)
_EXPECTED_PG_QUARANTINE_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("quarantine_id", "text", "NO"),
    ("state", "text", "NO"),
    ("restored_point_us", "bigint", "NO"),
    ("lost_window_end_us", "bigint", "NO"),
    ("reason_code", "text", "NO"),
    ("reconciliation_digest", "text", "YES"),
    ("reconciliation_json", "bytea", "YES"),
)
_EXPECTED_PG_QUARANTINED_NONCE_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("nonce", "text", "NO"),
    ("quarantine_id", "text", "NO"),
    ("authorization_digest", "text", "YES"),
    ("source", "text", "NO"),
)
_EXPECTED_PG_CONSTRAINTS: Final[frozenset[tuple[str, str, str]]] = frozenset({
    ("consumption", "f", "FOREIGN KEY (authorization_digest, nonce) REFERENCES reservation(authorization_digest, nonce)"),
    ("consumption", "p", "PRIMARY KEY (authorization_digest, nonce)"),
    ("quarantined_nonce", "c", "CHECK (source = ANY (ARRAY['export_diff'::text, 'reconciliation'::text]))"),
    ("quarantined_nonce", "f", "FOREIGN KEY (quarantine_id) REFERENCES restoration_quarantine(quarantine_id)"),
    ("quarantined_nonce", "p", "PRIMARY KEY (nonce)"),
    ("reservation", "c", "CHECK ((state = 'in_doubt'::text) = (in_doubt_reason IS NOT NULL))"),
    ("reservation", "c", "CHECK (in_doubt_reason = ANY (ARRAY['pre_dispatch_freshness_failure'::text, "
     "'pre_mutation_conflict_or_drift'::text, 'ambiguous_external_effect'::text]))"),
    ("reservation", "c", "CHECK (phase >= 0 AND phase <= 3)"),
    ("reservation", "c", "CHECK (state = ANY (ARRAY['reserved'::text, 'consumed'::text, 'in_doubt'::text]))"),
    ("reservation", "p", "PRIMARY KEY (authorization_digest, nonce)"),
    ("reservation", "u", "UNIQUE (nonce)"),
    ("reservation", "u", "UNIQUE (reservation_digest)"),
    ("reservation_schema_migrations", "p", "PRIMARY KEY (version)"),
    ("restoration_quarantine", "c", "CHECK (state = 'active'::text AND reconciliation_digest IS NULL AND "
     "reconciliation_json IS NULL OR state = 'lifted'::text AND reconciliation_digest IS NOT NULL AND "
     "reconciliation_json IS NOT NULL)"),
    ("restoration_quarantine", "c", "CHECK (lost_window_end_us >= restored_point_us)"),
    ("restoration_quarantine", "c", "CHECK (restored_point_us >= 0)"),
    ("restoration_quarantine", "c", "CHECK (state = ANY (ARRAY['active'::text, 'lifted'::text]))"),
    ("restoration_quarantine", "p", "PRIMARY KEY (quarantine_id)"),
})
_EXPECTED_PG_TRIGGERS: Final[frozenset[tuple[str, str, int, str]]] = frozenset({
    ("reservation", "reservation_guard", 19, "reservation_guard_fn"),
    ("reservation", "reservation_no_delete", 11, "reservation_no_delete_fn"),
    ("reservation", "reservation_no_truncate", 34, "reservation_no_delete_fn"),
    ("reservation", "dispatch_clock_guard", 19, "dispatch_clock_guard_fn"),
    ("reservation", "reservation_quarantine_guard", 7, "reservation_quarantine_guard_fn"),
    ("reservation", "reservation_update_quarantine_guard", 19, "reservation_update_quarantine_guard_fn"),
    ("consumption", "consumption_append_only", 19, "consumption_append_only_fn"),
    ("consumption", "consumption_no_delete", 11, "consumption_append_only_fn"),
    ("consumption", "consumption_no_truncate", 34, "consumption_append_only_fn"),
    ("consumption", "consumption_quarantine_guard", 7, "consumption_quarantine_guard_fn"),
    ("restoration_quarantine", "restoration_quarantine_guard", 19, "restoration_quarantine_guard_fn"),
    ("restoration_quarantine", "restoration_quarantine_no_delete", 11, "restoration_quarantine_no_delete_fn"),
    ("restoration_quarantine", "restoration_quarantine_no_truncate", 34, "restoration_quarantine_no_delete_fn"),
    ("quarantined_nonce", "quarantined_nonce_append_only", 19, "quarantined_nonce_append_only_fn"),
    ("quarantined_nonce", "quarantined_nonce_no_delete", 11, "quarantined_nonce_append_only_fn"),
    ("quarantined_nonce", "quarantined_nonce_no_truncate", 34, "quarantined_nonce_append_only_fn"),
})
_EXPECTED_FUNC_CONFIG: Final[tuple[str, ...]] = ("search_path=pg_catalog, pg_temp",)


@dataclass(frozen=True, slots=True)
class LedgerDialect:
    """Driver-neutral placeholder and transaction syntax."""

    name: str
    placeholder: str
    begin_write: str
    begin_read: str
    row_lock_suffix: str

    def sql(self, query: str) -> str:
        """Translate ``?`` placeholders into this dialect's parameter marker."""
        if self.placeholder == "?":
            return query
        return query.replace("?", self.placeholder)


SQLITE_DIALECT: Final[LedgerDialect] = LedgerDialect(
    name="sqlite", placeholder="?", begin_write="BEGIN IMMEDIATE", begin_read="BEGIN", row_lock_suffix="",
)
POSTGRESQL_DIALECT: Final[LedgerDialect] = LedgerDialect(
    name="postgresql",
    placeholder="%s",
    begin_write="BEGIN ISOLATION LEVEL READ COMMITTED",
    begin_read="BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ",
    row_lock_suffix=" FOR UPDATE",
)


def read_pg_migration_sql(name: str) -> str:
    """Return one packaged PostgreSQL migration SQL script (UTF-8)."""
    if name not in _ALLOWED_PG_FILES:
        raise LedgerIntegrityError("reservation_ledger: unknown migration SQL file")
    return (SQL_DIR / name).read_text(encoding="utf-8")


def validate_pg_connection(conn: Any) -> Any:
    """Validate an injected autocommit PostgreSQL DB-API 2.0 connection."""
    cursor_fn = getattr(conn, "cursor", None)
    close_fn = getattr(conn, "close", None)
    autocommit = getattr(conn, "autocommit", None)
    if not callable(cursor_fn) or not callable(close_fn) or autocommit is not True:
        if callable(close_fn):
            try:
                close_fn()
            except Exception:  # noqa: BLE001
                pass
        raise ClosedValidationError("reservation_ledger: autocommit PostgreSQL connection required")
    return conn


def advisory_lock_key(schema_name: str) -> int:
    """Deterministic signed 64-bit advisory lock key scoped to a PostgreSQL schema."""
    digest = hashlib.sha256(f"smart_ads/provider_runtime/lease/v1|{schema_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def migration_lock_key(schema_name: str) -> int:
    """Deterministic signed 64-bit advisory transaction lock key for migrations."""
    digest = hashlib.sha256(f"smart_ads/provider_runtime/migrate/v1|{schema_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def is_driver_error(exc: BaseException) -> bool:
    """True when ``exc`` originates from a DB driver or carries a SQLSTATE."""
    if isinstance(exc, ClosedValidationError):
        return False
    mod = type(exc).__module__
    return sqlstate_of(exc) is not None or mod.startswith(("psycopg", "sqlite3"))


def pg_exec(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    """Execute one PostgreSQL statement on an autocommit connection and return first row if any."""
    cur = conn.cursor()
    try:
        cur.execute(sql, params) if params else cur.execute(sql)
        if cur.description is None:
            return None
        row = cur.fetchone()
        return None if row is None else tuple(row)
    finally:
        cur.close()


def pg_commit(conn: Any) -> None:
    """Commit and require the server to answer ``COMMIT``.

    PostgreSQL answers ``ROLLBACK``, without an error, when the transaction was already aborted, for example by
    an SQL error that an injected recorder swallowed. An unknown answer is never reported as success.
    """
    cur = conn.cursor()
    try:
        cur.execute("COMMIT")
        tag = getattr(cur, "statusmessage", None)
    finally:
        cur.close()
    if not isinstance(tag, str) or tag.strip().upper() != "COMMIT":
        raise LedgerIntegrityError("reservation_ledger: commit_not_confirmed")


def quiet_pg_rollback(cur: Any) -> None:
    """Best-effort ROLLBACK that never masks a root failure or ``BaseException``."""
    try:
        cur.execute("ROLLBACK")
    except Exception:  # noqa: BLE001 - preserve root error/cancellation
        pass


def pg_unlock_and_close(conn: Any, lock_key: int, *, shared: bool) -> None:
    """Release one session advisory lock and always close ``conn`` (even on ``BaseException``)."""
    fn = "pg_advisory_unlock_shared" if shared else "pg_advisory_unlock"
    try:
        pg_exec(conn, f"SELECT pg_catalog.{fn}(%s)", (lock_key,))
    except Exception:  # noqa: BLE001 - connection may already be dead under F-01
        pass
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def sqlstate_of(exc: BaseException) -> str | None:
    """Extract SQLSTATE/pgcode string from a DB driver exception if available."""
    state = getattr(exc, "sqlstate", None)
    if isinstance(state, str) and state:
        return state
    pgcode = getattr(exc, "pgcode", None)
    return pgcode if isinstance(pgcode, str) and pgcode else None


def retryable_sqlstate(exc: BaseException) -> str | None:
    """Return ``40001`` (serialization failure) or ``40P01`` (deadlock) when ``exc`` carries one of them."""
    state = sqlstate_of(exc)
    return state if state in RETRYABLE_SQLSTATES else None


def is_unique_violation(exc: BaseException) -> bool:
    """True when ``exc`` indicates a unique/PK conflict (SQLite or PostgreSQL ``23505``)."""
    if isinstance(exc, sqlite3.IntegrityError):
        return getattr(exc, "sqlite_errorcode", None) in (
            sqlite3.SQLITE_CONSTRAINT_UNIQUE,
            sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY,
        )
    return sqlstate_of(exc) == "23505"


def is_integrity_or_guard_error(exc: BaseException) -> bool:
    """True when ``exc`` is an integrity/check/trigger violation (SQLite or PG ``22*``/``23*``)."""
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    state = sqlstate_of(exc)
    return state is not None and (state.startswith("23") or state.startswith("22"))


class CursorResult:
    """Fully fetched statement result."""

    def __init__(self, rows: list[tuple[Any, ...]], rowcount: int) -> None:
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class TxAdapter:
    """``?``-placeholder statement adapter over one open SQLite or PostgreSQL transaction."""

    def __init__(self, conn: Any, dialect: LedgerDialect) -> None:
        self._conn = conn
        self._dialect = dialect

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> CursorResult:
        bound = self._dialect.sql(query)
        cur = self._conn.execute(bound, params) if self._dialect.name == "sqlite" else self._conn.cursor()
        try:
            if self._dialect.name != "sqlite":
                cur.execute(bound, params) if params else cur.execute(bound)
            rows = [tuple(r) for r in cur.fetchall()] if cur.description is not None else []
            return CursorResult(rows, cur.rowcount)
        finally:
            cur.close()

    def raw_cursor(self) -> Any:
        """Open a driver cursor on the connection that owns this still-open transaction."""
        return self._conn.cursor()


def _norm_ws(text: str) -> str:
    return " ".join(text.split())


def _extract_pg_function_bodies() -> dict[str, str]:
    bodies: dict[str, str] = {}
    for _, fname in PG_MIGRATIONS:
        script = read_pg_migration_sql(fname)
        pos = 0
        while True:
            fn_idx = script.find("CREATE FUNCTION ", pos)
            if fn_idx == -1:
                break
            name_start = fn_idx + len("CREATE FUNCTION ")
            fn_name = script[name_start : script.find("(", name_start)].strip()
            as_idx = script.find("AS $$", name_start)
            end_idx = -1 if as_idx == -1 else script.find("$$ LANGUAGE plpgsql", as_idx + 5)
            if as_idx == -1 or end_idx == -1:
                raise LedgerIntegrityError("reservation_ledger: malformed migration SQL")
            bodies[fn_name] = _norm_ws(script[as_idx + 5 : end_idx])
            pos = end_idx + 1
    return bodies


def _query_all(cur: Any, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    cur.execute(sql, params) if params else cur.execute(sql)
    return list(cur.fetchall())


def _current_pg_schema(cur: Any) -> str:
    rows = _query_all(cur, "SELECT pg_catalog.current_schema()")
    name = rows[0][0] if rows else None
    if not isinstance(name, str) or not name or name.startswith("pg_temp"):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    return name


def _resolve_pg_core_schema(cur: Any, *, allow_uninstalled: bool) -> str:
    schema_name = _current_pg_schema(cur)
    reg_rows = _query_all(
        cur,
        "SELECT t.name, n.nspname, c.relkind::text, c.relpersistence::text "
        "FROM (VALUES ('reservation_schema_migrations'), ('reservation'), ('consumption')) AS t(name) "
        "LEFT JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(t.name) "
        "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
    )
    if allow_uninstalled and all(r[1] is None for r in reg_rows):
        return schema_name
    if any(r[1] != schema_name or r[2] != "r" or r[3] != "p" for r in reg_rows):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    return schema_name


def _resolve_pg_quarantine_schema(cur: Any, schema_name: str, *, require_quarantine: bool) -> None:
    q_rows = _query_all(
        cur,
        "SELECT t.name, n.nspname, c.relkind::text, c.relpersistence::text "
        "FROM (VALUES ('restoration_quarantine'), ('quarantined_nonce')) AS t(name) "
        "LEFT JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(t.name) "
        "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
    )
    if require_quarantine:
        if any(r[1] != schema_name or r[2] != "r" or r[3] != "p" for r in q_rows):
            raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    elif any(r[1] is not None for r in q_rows):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")


def _installed_pg_versions(cur: Any) -> list[int]:
    reg = _query_all(cur, "SELECT pg_catalog.to_regclass('reservation_schema_migrations')")[0][0]
    if reg is None:
        return []
    return [int(r[0]) for r in _query_all(cur, "SELECT version FROM reservation_schema_migrations ORDER BY version")]


def apply_pg_migrations(connect: ConnectionFactory, *, target_version: int = 20261214) -> tuple[int, ...]:
    """Apply pending versioned PostgreSQL migrations atomically up to ``target_version``."""
    known = {v for v, _ in PG_MIGRATIONS}
    if target_version not in known:
        raise ClosedValidationError("reservation_ledger: unknown migration target_version")
    try:
        conn = validate_pg_connection(connect())
    except ClosedValidationError:
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN details
        raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
    applied: list[int] = []
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                schema_name = _current_pg_schema(cur)
                cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (migration_lock_key(schema_name),))
                _resolve_pg_core_schema(cur, allow_uninstalled=True)
                installed = _installed_pg_versions(cur)
                if not set(installed) <= known:
                    raise LedgerIntegrityError("reservation_ledger: unknown installed migration version")
                _resolve_pg_quarantine_schema(cur, schema_name, require_quarantine=(20261214 in installed))
                for version, filename in PG_MIGRATIONS:
                    if version <= target_version and version not in installed:
                        cur.execute(read_pg_migration_sql(filename))
                        applied.append(version)
                pg_commit(conn)
                return tuple(applied)
            except BaseException:
                quiet_pg_rollback(cur)
                raise
        finally:
            cur.close()
    except LedgerIntegrityError:
        raise
    except Exception:  # noqa: BLE001 - redact SQL/driver error text
        raise LedgerIntegrityError("reservation_ledger: migration_failed") from None
    finally:
        conn.close()


def _check_pg_quarantine_index(cur: Any, schema_name: str) -> None:
    idx_rows = _query_all(
        cur,
        "SELECT idx.indisunique, idx.indisvalid, idx.indisready, idx.indislive, "
        "idx.indisexclusion, idx.indexprs IS NULL, idx.indnkeyatts, idx.indnatts, am.amname, "
        "att.attnum IS NOT NULL AND idx.indkey[0] = att.attnum, "
        "pg_catalog.pg_get_indexdef(cls_i.oid), pg_catalog.pg_get_expr(idx.indpred, idx.indrelid, true) "
        "FROM pg_catalog.pg_index idx "
        "JOIN pg_catalog.pg_class cls_t ON cls_t.oid = idx.indrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls_t.relnamespace "
        "JOIN pg_catalog.pg_class cls_i ON cls_i.oid = idx.indexrelid "
        "JOIN pg_catalog.pg_am am ON am.oid = cls_i.relam "
        "LEFT JOIN pg_catalog.pg_attribute att ON att.attrelid = cls_t.oid "
        "AND att.attname = 'state' AND NOT att.attisdropped "
        "WHERE ns.nspname = %s AND cls_t.relname = 'restoration_quarantine' "
        "AND cls_i.relname = 'one_active_restoration_quarantine'",
        (schema_name,),
    )
    if (
        len(idx_rows) != 1
        or any(idx_rows[0][i] is not True for i in (0, 1, 2, 3, 5, 9))
        or idx_rows[0][4] is not False
        or idx_rows[0][6] != 1
        or idx_rows[0][7] != 1
        or idx_rows[0][8] != "btree"
        or not _norm_ws(idx_rows[0][10] or "").endswith(" USING btree (state) WHERE (state = 'active'::text)")
        or _norm_ws(idx_rows[0][11] or "") != "state = 'active'::text"
    ):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")


def _check_pg_columns_and_constraints(cur: Any, schema_name: str) -> None:
    expected_cols = {
        "reservation": _EXPECTED_PG_RESERVATION_COLS,
        "consumption": _EXPECTED_PG_CONSUMPTION_COLS,
        "reservation_schema_migrations": _EXPECTED_PG_MIGRATIONS_COLS,
        "restoration_quarantine": _EXPECTED_PG_QUARANTINE_COLS,
        "quarantined_nonce": _EXPECTED_PG_QUARANTINED_NONCE_COLS,
    }
    for tbl, cols in expected_cols.items():
        got_cols = tuple(
            _query_all(
                cur,
                "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position",
                (schema_name, tbl),
            )
        )
        if got_cols != cols:
            raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    cons = _query_all(
        cur,
        "SELECT cls.relname, con.contype::text, pg_catalog.pg_get_constraintdef(con.oid, true), con.convalidated, "
        "(con.contype <> 'f' OR (ref.relnamespace = cls.relnamespace AND ("
        "(cls.relname = 'consumption' AND ref.relname = 'reservation') OR "
        "(cls.relname = 'quarantined_nonce' AND ref.relname = 'restoration_quarantine')))) "
        "FROM pg_catalog.pg_constraint con "
        "JOIN pg_catalog.pg_class cls ON cls.oid = con.conrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "LEFT JOIN pg_catalog.pg_class ref ON ref.oid = con.confrelid "
        "WHERE ns.nspname = %s AND cls.relname IN ('reservation', 'consumption', "
        "'reservation_schema_migrations', 'restoration_quarantine', 'quarantined_nonce') "
        "AND con.contype IN ('p', 'u', 'f', 'c', 'n')",
        (schema_name,),
    )
    if any(r[3] is not True or r[4] is not True for r in cons):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    non_nn = [r for r in cons if r[1] != "n"]
    normalized = {(r[0], r[1], _norm_ws(r[2])) for r in non_nn}
    if len(non_nn) != len(normalized) or normalized != _EXPECTED_PG_CONSTRAINTS:
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    _check_pg_quarantine_index(cur, schema_name)


def _check_pg_triggers_and_functions(cur: Any, schema_name: str) -> None:
    bodies = _extract_pg_function_bodies()
    rows = _query_all(
        cur,
        "SELECT cls.relname, trg.tgname, trg.tgenabled::text, trg.tgtype, trg.tgqual IS NULL, "
        "COALESCE(pg_catalog.array_length(trg.tgattr, 1), 0), proc.pronamespace = cls.relnamespace, proc.proname, "
        "proc.pronargs, proc.prosecdef, lang.lanname, proc.proconfig, proc.prosrc "
        "FROM pg_catalog.pg_trigger trg "
        "JOIN pg_catalog.pg_class cls ON cls.oid = trg.tgrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "JOIN pg_catalog.pg_proc proc ON proc.oid = trg.tgfoid "
        "JOIN pg_catalog.pg_language lang ON lang.oid = proc.prolang "
        "WHERE ns.nspname = %s AND cls.relname IN ('reservation', 'consumption', 'restoration_quarantine', 'quarantined_nonce') "
        "AND NOT trg.tgisinternal",
        (schema_name,),
    )
    if len(rows) != len(_EXPECTED_PG_TRIGGERS):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    seen_trigs: set[tuple[str, str, int, str]] = set()
    for r in rows:
        if (
            r[2] != "A" or r[4] is not True or r[5] != 0 or r[6] is not True
            or r[8] != 0 or r[9] is not False or r[10] != "plpgsql"
            or tuple(r[11] or ()) != _EXPECTED_FUNC_CONFIG
            or _norm_ws(r[12]) != bodies.get(r[7])
        ):
            raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
        seen_trigs.add((r[0], r[1], int(r[3]), r[7]))
    fn_placeholders = ",".join("%s" for _ in bodies)
    fn_count = _query_all(
        cur,
        f"SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc proc "  # noqa: S608
        f"JOIN pg_catalog.pg_namespace ns ON ns.oid = proc.pronamespace "
        f"WHERE ns.nspname = %s AND proc.proname IN ({fn_placeholders})",
        (schema_name, *bodies.keys()),
    )[0][0]
    if seen_trigs != _EXPECTED_PG_TRIGGERS or fn_count != len(bodies):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")


def verify_pg_schema(connect: ConnectionFactory) -> str:
    """Verify PostgreSQL migration markers, columns, constraints, triggers and functions; return schema."""
    try:
        conn = validate_pg_connection(connect())
    except ClosedValidationError:
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '15s'")
                schema_name = _resolve_pg_core_schema(cur, allow_uninstalled=False)
                _resolve_pg_quarantine_schema(cur, schema_name, require_quarantine=True)
                if _installed_pg_versions(cur) != [v for v, _ in PG_MIGRATIONS]:
                    raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
                _check_pg_columns_and_constraints(cur, schema_name)
                _check_pg_triggers_and_functions(cur, schema_name)
                cur.execute("COMMIT")
                return schema_name
            except BaseException:
                quiet_pg_rollback(cur)
                raise
        finally:
            cur.close()
    except LedgerIntegrityError:
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
    finally:
        conn.close()


__all__ = [
    "ConnectionFactory",
    "CursorResult",
    "LedgerDialect",
    "PG_MIGRATIONS",
    "POSTGRESQL_DIALECT",
    "RETRYABLE_SQLSTATES",
    "SQLITE_DIALECT",
    "SQL_DIR",
    "TxAdapter",
    "advisory_lock_key",
    "apply_pg_migrations",
    "is_driver_error",
    "is_integrity_or_guard_error",
    "is_unique_violation",
    "migration_lock_key",
    "pg_commit",
    "pg_exec",
    "pg_unlock_and_close",
    "quiet_pg_rollback",
    "read_pg_migration_sql",
    "retryable_sqlstate",
    "sqlstate_of",
    "validate_pg_connection",
    "verify_pg_schema",
]
