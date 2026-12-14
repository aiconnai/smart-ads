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
)
_ALLOWED_PG_FILES: Final[frozenset[str]] = frozenset(name for _, name in PG_MIGRATIONS)
_EXPECTED_PG_RESERVATION_COLS: Final[tuple[tuple[str, str], ...]] = (
    ("authorization_digest", "text"),
    ("nonce", "text"),
    ("reservation_digest", "text"),
    ("reservation_json", "bytea"),
    ("authorization_json", "bytea"),
    ("state", "text"),
    ("phase", "integer"),
    ("in_doubt_reason", "text"),
    ("failure_code", "text"),
    ("response_digest", "text"),
    ("authority_epoch", "bigint"),
    ("authority_digest", "text"),
    ("selection_digest", "text"),
    ("fingerprint_digest", "text"),
    ("clock_lower_us", "bigint"),
    ("clock_now_us", "bigint"),
    ("dispatch_now_us", "bigint"),
    ("dispatch_lower_us", "bigint"),
)
_EXPECTED_PG_CONSUMPTION_COLS: Final[tuple[tuple[str, str], ...]] = (
    ("authorization_digest", "text"),
    ("nonce", "text"),
    ("execution_digest", "text"),
    ("execution_json", "bytea"),
    ("consumption_digest", "text"),
    ("consumption_json", "bytea"),
)
_EXPECTED_PG_TRIGGERS: Final[frozenset[tuple[str, str, str]]] = frozenset({
    ("reservation", "reservation_guard", "reservation_guard_fn"),
    ("reservation", "reservation_no_delete", "reservation_no_delete_fn"),
    ("reservation", "reservation_no_truncate", "reservation_no_delete_fn"),
    ("reservation", "dispatch_clock_guard", "dispatch_clock_guard_fn"),
    ("consumption", "consumption_append_only", "consumption_append_only_fn"),
    ("consumption", "consumption_no_delete", "consumption_append_only_fn"),
    ("consumption", "consumption_no_truncate", "consumption_append_only_fn"),
})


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


def sqlstate_of(exc: BaseException) -> str | None:
    """Extract SQLSTATE/pgcode string from a DB driver exception if available."""
    state = getattr(exc, "sqlstate", None)
    if isinstance(state, str) and state:
        return state
    pgcode = getattr(exc, "pgcode", None)
    return pgcode if isinstance(pgcode, str) and pgcode else None


def is_unique_violation(exc: BaseException) -> bool:
    """True when ``exc`` indicates a unique/PK conflict (SQLite or PostgreSQL ``23505``)."""
    return isinstance(exc, sqlite3.IntegrityError) or sqlstate_of(exc) == "23505"


def is_integrity_or_guard_error(exc: BaseException) -> bool:
    """True when ``exc`` is an integrity/check/trigger violation (SQLite or PG ``22*``/``23*``)."""
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    state = sqlstate_of(exc)
    return state is not None and (state.startswith("23") or state.startswith("22"))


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
            end_idx = script.find("$$ LANGUAGE plpgsql", as_idx + 5)
            bodies[fn_name] = _norm_ws(script[as_idx + 5 : end_idx])
            pos = end_idx + 1
    return bodies


def _query_all(cur: Any, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    cur.execute(sql, params) if params else cur.execute(sql)
    return list(cur.fetchall())


def _installed_pg_versions(cur: Any) -> list[int]:
    reg = _query_all(cur, "SELECT to_regclass('reservation_schema_migrations')")[0][0]
    if reg is None:
        return []
    return [int(r[0]) for r in _query_all(cur, "SELECT version FROM reservation_schema_migrations ORDER BY version")]


def apply_pg_migrations(connect: ConnectionFactory, *, target_version: int = 20261212) -> tuple[int, ...]:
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
        with conn.cursor() as cur:
            cur.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                installed = _installed_pg_versions(cur)
                if not set(installed) <= known:
                    raise LedgerIntegrityError("reservation_ledger: unknown installed migration version")
                for version, filename in PG_MIGRATIONS:
                    if version <= target_version and version not in installed:
                        cur.execute(read_pg_migration_sql(filename))
                        applied.append(version)
                cur.execute("COMMIT")
                return tuple(applied)
            except BaseException:
                cur.execute("ROLLBACK")
                raise
    except LedgerIntegrityError:
        raise
    except Exception:  # noqa: BLE001 - redact SQL/driver error text
        raise LedgerIntegrityError("reservation_ledger: migration_failed") from None
    finally:
        conn.close()


def _check_pg_tables_and_triggers(cur: Any, schema_name: str) -> None:
    expected_cols = {
        "reservation": _EXPECTED_PG_RESERVATION_COLS,
        "consumption": _EXPECTED_PG_CONSUMPTION_COLS,
    }
    for tbl, cols in expected_cols.items():
        got_cols = tuple(
            (r[0], r[1])
            for r in _query_all(
                cur,
                "SELECT column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position",
                (schema_name, tbl),
            )
        )
        if got_cols != cols:
            raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    got_trigs = {
        (r[0], r[1], r[2]): r[3]
        for r in _query_all(
            cur,
            "SELECT cls.relname, trg.tgname, proc.proname, trg.tgenabled::text "
            "FROM pg_catalog.pg_trigger trg "
            "JOIN pg_catalog.pg_class cls ON cls.oid = trg.tgrelid "
            "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
            "JOIN pg_catalog.pg_proc proc ON proc.oid = trg.tgfoid "
            "WHERE ns.nspname = %s AND cls.relname IN ('reservation', 'consumption') AND NOT trg.tgisinternal",
            (schema_name,),
        )
    }
    if set(got_trigs) != _EXPECTED_PG_TRIGGERS or any(en != "A" for en in got_trigs.values()):
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
    bodies = _extract_pg_function_bodies()
    got_bodies = {
        r[0]: _norm_ws(r[1])
        for r in _query_all(
            cur,
            "SELECT proc.proname, proc.prosrc FROM pg_catalog.pg_proc proc "
            "JOIN pg_catalog.pg_namespace ns ON ns.oid = proc.pronamespace "
            "WHERE ns.nspname = %s AND proc.proname IN (%s, %s, %s, %s)",
            (schema_name, *bodies.keys()),
        )
    }
    if got_bodies != bodies:
        raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")


def verify_pg_schema(connect: ConnectionFactory) -> str:
    """Verify PostgreSQL migration markers, columns, triggers and trigger bodies; return schema name."""
    try:
        conn = validate_pg_connection(connect())
    except ClosedValidationError:
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
    try:
        with conn.cursor() as cur:
            cur.execute("BEGIN READ ONLY")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '15s'")
                if _installed_pg_versions(cur) != [v for v, _ in PG_MIGRATIONS]:
                    raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
                rows = _query_all(
                    cur,
                    "SELECT n.nspname FROM pg_catalog.pg_class c "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.oid = to_regclass('reservation')",
                )
                if len(rows) != 1 or not rows[0][0]:
                    raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
                schema_name = str(rows[0][0])
                _check_pg_tables_and_triggers(cur, schema_name)
                cur.execute("COMMIT")
                return schema_name
            except BaseException:
                cur.execute("ROLLBACK")
                raise
    except LedgerIntegrityError:
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
    finally:
        conn.close()


__all__ = [
    "ConnectionFactory",
    "LedgerDialect",
    "PG_MIGRATIONS",
    "POSTGRESQL_DIALECT",
    "SQLITE_DIALECT",
    "SQL_DIR",
    "advisory_lock_key",
    "apply_pg_migrations",
    "is_integrity_or_guard_error",
    "is_unique_violation",
    "read_pg_migration_sql",
    "sqlstate_of",
    "validate_pg_connection",
    "verify_pg_schema",
]
