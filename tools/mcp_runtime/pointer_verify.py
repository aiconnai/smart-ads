"""PostgreSQL 18 schema, constraint, and trigger verifier for served snapshot pointers (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from smart_ads.contracts.scalars import ClosedValidationError

SQL_PATH: Final[Path] = Path(__file__).resolve().parent / "sql" / "001_served_snapshot_pointer.sql"

_EXPECTED_POINTER_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("cell_ref", "text", "NO"),
    ("served_epoch", "bigint", "NO"),
    ("snapshot_locator_json", "text", "NO"),
    ("snapshot_digest", "text", "NO"),
    ("registry_locator_json", "text", "NO"),
    ("registry_digest", "text", "NO"),
    ("inventories_json", "text", "NO"),
    ("inventories_digest", "text", "NO"),
    ("pointer_version", "bigint", "NO"),
    ("pointer_digest", "text", "NO"),
    ("promoted_at_utc", "text", "NO"),
)

_EXPECTED_HISTORY_COLS: Final[tuple[tuple[str, str, str], ...]] = (
    ("cell_ref", "text", "NO"),
    ("served_epoch", "bigint", "NO"),
    ("snapshot_digest", "text", "NO"),
    ("registry_digest", "text", "NO"),
    ("inventories_digest", "text", "NO"),
    ("pointer_version", "bigint", "NO"),
    ("pointer_digest", "text", "NO"),
    ("promoted_at_utc", "text", "NO"),
)

_EXPECTED_POINTER_CONSTRAINTS: Final[frozenset[tuple[str, str]]] = frozenset({
    ("p", "PRIMARY KEY (cell_ref)"),
    ("c", "CHECK (served_epoch >= 1)"),
    ("c", "CHECK (pointer_version >= 1)"),
})

_EXPECTED_HISTORY_CONSTRAINTS: Final[frozenset[tuple[str, str]]] = frozenset({
    ("p", "PRIMARY KEY (cell_ref, served_epoch)"),
    ("u", "UNIQUE (cell_ref, pointer_version)"),
    ("f", "FOREIGN KEY (cell_ref) REFERENCES served_snapshot_pointer(cell_ref)"),
    ("c", "CHECK (served_epoch >= 1)"),
    ("c", "CHECK (pointer_version >= 1)"),
})

_EXPECTED_TRIGGERS: Final[frozenset[tuple[str, str, int, str]]] = frozenset({
    ("served_snapshot_pointer", "served_pointer_monotonic_guard", 19, "served_pointer_monotonic_guard_fn"),
    ("served_snapshot_pointer", "served_pointer_no_delete", 11, "served_pointer_no_delete_fn"),
    ("served_snapshot_pointer", "served_pointer_no_truncate", 34, "served_pointer_no_delete_fn"),
    ("served_snapshot_history", "served_history_no_update", 19, "served_history_append_only_fn"),
    ("served_snapshot_history", "served_history_no_delete", 11, "served_history_append_only_fn"),
    ("served_snapshot_history", "served_history_no_truncate", 34, "served_history_append_only_fn"),
})


class PointerSchemaVerificationError(ClosedValidationError):
    """PostgreSQL served pointer schema, constraints, or triggers failed verification."""


def read_pointer_sql() -> str:
    """Return the PostgreSQL 18 DDL script for served snapshot pointer tables."""
    return SQL_PATH.read_text(encoding="utf-8")


def extract_pointer_fn_bodies() -> dict[str, str]:
    """Extract normalized PL/pgSQL function bodies from the packaged SQL script."""
    script = read_pointer_sql()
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
            raise PointerSchemaVerificationError("mcp_runtime.served_pointer: malformed SQL script")
        bodies[name] = " ".join(script[as_idx + 5 : end_idx].split())
        pos = end_idx + 1


def validate_pg_ident(name: Any) -> str:
    if type(name) is not str or not name or len(name) > 63:
        raise ClosedValidationError("mcp_runtime.served_pointer: invalid PostgreSQL identifier")
    first = name[0]
    if not ("a" <= first <= "z" or first == "_"):
        raise ClosedValidationError("mcp_runtime.served_pointer: invalid PostgreSQL identifier")
    for ch in name[1:]:
        if not ("a" <= ch <= "z" or "0" <= ch <= "9" or ch == "_"):
            raise ClosedValidationError("mcp_runtime.served_pointer: invalid PostgreSQL identifier")
    return name


def require_permanent_pg_schema(cur: Any) -> str:
    cur.execute("SELECT pg_catalog.current_schema()")
    row = cur.fetchone()
    schema_name = row[0] if row else None
    if not isinstance(schema_name, str) or not schema_name or schema_name.startswith("pg_temp") or schema_name == "pg_catalog":
        raise PointerSchemaVerificationError("mcp_runtime.served_pointer: permanent active schema required")
    return validate_pg_ident(schema_name)


def _check_table(
    cur: Any,
    schema_name: str,
    table_name: str,
    expected_cols: tuple[tuple[str, str, str], ...],
    expected_cons: frozenset[tuple[str, str]],
) -> None:
    cur.execute(
        "SELECT n.nspname, c.relkind::text, c.relpersistence::text "
        "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.oid = pg_catalog.to_regclass(%s)",
        (table_name,),
    )
    rel = cur.fetchone()
    if not rel or rel[0] != schema_name or rel[1] != "r" or rel[2] != "p":
        raise PointerSchemaVerificationError(f"mcp_runtime.served_pointer: {table_name} missing or tampered")
    cur.execute(
        "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position",
        (schema_name, table_name),
    )
    if tuple(cur.fetchall()) != expected_cols:
        raise PointerSchemaVerificationError(f"mcp_runtime.served_pointer: {table_name} columns tampered")
    cur.execute(
        "SELECT con.contype::text, pg_catalog.pg_get_constraintdef(con.oid, true), con.convalidated "
        "FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_class cls ON cls.oid = con.conrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "WHERE ns.nspname = %s AND cls.relname = %s AND con.contype IN ('p', 'u', 'f', 'c', 'n')",
        (schema_name, table_name),
    )
    cons = cur.fetchall()
    if any(r[2] is not True for r in cons):
        raise PointerSchemaVerificationError(f"mcp_runtime.served_pointer: {table_name} unvalidated constraint")
    non_nn = [r for r in cons if r[0] != "n"]
    normalized = {(r[0], " ".join(r[1].split())) for r in non_nn}
    if len(non_nn) != len(normalized) or normalized != expected_cons:
        raise PointerSchemaVerificationError(f"mcp_runtime.served_pointer: {table_name} constraints tampered")


def _check_triggers(cur: Any, schema_name: str) -> None:
    bodies = extract_pointer_fn_bodies()
    cur.execute(
        "SELECT cls.relname, trg.tgname, trg.tgenabled::text, trg.tgtype, trg.tgqual IS NULL, "
        "COALESCE(pg_catalog.array_length(trg.tgattr, 1), 0), trg.tgnargs, "
        "proc.pronamespace = cls.relnamespace, proc.proname, proc.pronargs, proc.prosecdef, "
        "lang.lanname, proc.proconfig, proc.prosrc "
        "FROM pg_catalog.pg_trigger trg JOIN pg_catalog.pg_class cls ON cls.oid = trg.tgrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "JOIN pg_catalog.pg_proc proc ON proc.oid = trg.tgfoid "
        "JOIN pg_catalog.pg_language lang ON lang.oid = proc.prolang "
        "WHERE ns.nspname = %s AND cls.relname IN ('served_snapshot_pointer', 'served_snapshot_history') "
        "AND NOT trg.tgisinternal",
        (schema_name,),
    )
    rows = cur.fetchall()
    seen: set[tuple[str, str, int, str]] = set()
    for r in rows:
        if (
            r[2] != "A" or r[4] is not True or r[5] != 0 or r[6] != 0
            or r[7] is not True or r[9] != 0 or r[10] is not False or r[11] != "plpgsql"
            or tuple(r[12] or ()) != ("search_path=pg_catalog, pg_temp",)
            or " ".join(r[13].split()) != bodies.get(r[8])
        ):
            raise PointerSchemaVerificationError("mcp_runtime.served_pointer: triggers missing or tampered")
        seen.add((r[0], r[1], int(r[3]), r[8]))
    placeholders = ",".join("%s" for _ in bodies)
    cur.execute(
        f"SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc p "  # noqa: S608
        f"JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
        f"WHERE n.nspname = %s AND p.proname IN ({placeholders})",
        (schema_name, *bodies.keys()),
    )
    if len(rows) != len(_EXPECTED_TRIGGERS) or seen != _EXPECTED_TRIGGERS or cur.fetchone()[0] != len(bodies):
        raise PointerSchemaVerificationError("mcp_runtime.served_pointer: triggers missing or tampered")


def verify_pointer_pg_schema_in_cursor(cur: Any) -> str:
    """Verify tables, constraints, and triggers in the current read transaction."""
    schema_name = require_permanent_pg_schema(cur)
    _check_table(cur, schema_name, "served_snapshot_pointer", _EXPECTED_POINTER_COLS, _EXPECTED_POINTER_CONSTRAINTS)
    _check_table(cur, schema_name, "served_snapshot_history", _EXPECTED_HISTORY_COLS, _EXPECTED_HISTORY_CONSTRAINTS)
    _check_triggers(cur, schema_name)
    return schema_name


def open_validated_autocommit_conn(
    connect: Callable[[], Any],
    error_cls: type[Exception],
    *,
    dialect_name: str,
) -> Any:
    try:
        conn = connect()
    except Exception:  # noqa: BLE001 - redact DSN and driver errors
        raise error_cls("mcp_runtime.served_pointer: storage_unavailable") from None
    cursor_fn = getattr(conn, "cursor", None)
    close_fn = getattr(conn, "close", None)
    if dialect_name == "postgresql":
        is_autocommit = getattr(conn, "autocommit", None) is True
    else:
        is_autocommit = getattr(conn, "isolation_level", object()) is None
    if not callable(cursor_fn) or not callable(close_fn) or not is_autocommit:
        if callable(close_fn):
            quiet_close(conn)
        raise ClosedValidationError("mcp_runtime.served_pointer: autocommit connection required")
    return conn


def quiet_close(obj: Any) -> None:
    try:
        obj.close()
    except Exception:  # noqa: BLE001
        pass


def quiet_rollback(cur: Any) -> None:
    try:
        cur.execute("ROLLBACK")
    except Exception:  # noqa: BLE001
        pass
