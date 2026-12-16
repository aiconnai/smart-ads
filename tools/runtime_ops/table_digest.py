"""Deterministic per-table digest and PostgreSQL 18 inventory verification (NON-PRODUCTION).

Computes canonical JCS + SHA-256 digests over ordered rows for the ``d4``, ``catalog``, ``provider``,
``ledger_event``, and ``mcp`` runtime schemas without importing database drivers or reading environment state.
Each runtime kind is expected to own its schema: any extra or missing table fails the inventory.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import hashlib
from typing import Any, Final

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, MIN_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed

_TABLE_DOMAIN: Final[str] = "smart_ads/runtime_ops/table_digest/v1"
_INVENTORY_DOMAIN: Final[str] = "smart_ads/runtime_ops/schema_inventory/v1"
_FETCH_BATCH_SIZE: Final[int] = 500


class RuntimeOpsError(ClosedValidationError):
    """Redacted failure raised by runtime verification or drill tooling."""


class RestoreVerificationError(RuntimeOpsError):
    """Restored database state, digest, or invariant failed verification."""


@dataclass(frozen=True, slots=True)
class TableSnapshotDigest:
    """Canonical digest and row count for one sorted table."""

    schema_name: str
    table_name: str
    row_count: int
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_name": self.schema_name,
            "table_name": self.table_name,
            "row_count": self.row_count,
            "digest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class SchemaInventoryDigest:
    """Combined per-table inventory digest for one runtime schema."""

    runtime_kind: str
    schema_name: str
    tables: tuple[TableSnapshotDigest, ...]
    combined_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "runtime_kind": self.runtime_kind,
            "schema_name": self.schema_name,
            "tables": [t.to_dict() for t in self.tables],
            "combined_digest": self.combined_digest,
        }


_OrderCol = tuple[str, bool]  # (column_name, apply_collate_c)
_TableSpec = tuple[str, tuple[_OrderCol, ...], tuple[str, ...]]
_RUNTIME_TABLE_SPECS: Final[dict[str, tuple[_TableSpec, ...]]] = {
    "d4": (
        (
            "installation",
            (("installation_authority", True), ("cell_id", True)),
            (
                "installation_authority", "cell_id", "head_register", "checkpoint_register",
                "decomposition_head_register", "allow_synthetic_dispositions", "config_bytes",
                "config_digest", "key_head_locator", "key_head_digest", "key_head_epoch",
                "checkpoint_locator", "floor_epoch", "floor_head_digest", "floor_seq",
                "decomposition_head_locator", "decomposition_floor_epoch", "last_clock_lower_utc",
            ),
        ),
    ),
    "catalog": (
        (
            "catalog_cell",
            (("cell_ref", True),),
            ("cell_ref", "genesis_digest", "head_digest", "head_epoch", "head_version", "chain_digest"),
        ),
        (
            "catalog_cut",
            (("cut_id", True),),
            (
                "cut_id", "cell_ref", "linearization_id", "receipt_digest", "genesis_digest",
                "old_digest", "old_epoch", "new_digest", "new_epoch", "generation_digest",
                "request_digest", "state", "chain_digest",
            ),
        ),
        ("catalog_genesis_consumption", (("genesis_digest", True),), ("genesis_digest", "cell_ref", "cut_id")),
        ("catalog_schema_meta", (("meta_key", True),), ("meta_key", "meta_value")),
        (
            "catalog_snapshot_publication",
            (("cut_id", True),),
            ("cut_id", "snapshot_json", "object_digest", "object_confirmed"),
        ),
    ),
    "provider": (
        (
            "consumption",
            (("authorization_digest", True), ("nonce", True)),
            ("authorization_digest", "nonce", "execution_digest", "execution_json", "consumption_digest", "consumption_json"),
        ),
        (
            "quarantined_nonce",
            (("nonce", True),),
            ("nonce", "quarantine_id", "authorization_digest", "source"),
        ),
        (
            "reservation",
            (("authorization_digest", True), ("nonce", True)),
            (
                "authorization_digest", "nonce", "reservation_digest", "reservation_json",
                "authorization_json", "state", "phase", "in_doubt_reason", "failure_code",
                "response_digest", "authority_epoch", "authority_digest", "selection_digest",
                "fingerprint_digest", "clock_lower_us", "clock_now_us", "dispatch_now_us", "dispatch_lower_us",
            ),
        ),
        ("reservation_schema_migrations", (("version", False),), ("version",)),
        (
            "restoration_quarantine",
            (("quarantine_id", True),),
            (
                "quarantine_id", "state", "restored_point_us", "lost_window_end_us",
                "reason_code", "reconciliation_digest", "reconciliation_json",
            ),
        ),
    ),
    "ledger_event": (
        (
            "ledger_event",
            (("event_seq", False),),
            (
                "event_seq", "runtime_kind", "event_type", "entity_ref", "nonce", "recorded_at_utc",
                "prev_event_digest", "event_digest",
            ),
        ),
    ),
    "mcp": (
        (
            "served_snapshot_history",
            (("cell_ref", True), ("served_epoch", False)),
            (
                "cell_ref", "served_epoch", "snapshot_digest", "registry_digest", "inventories_digest",
                "pointer_version", "pointer_digest", "promoted_at_utc",
            ),
        ),
        (
            "served_snapshot_pointer",
            (("cell_ref", True),),
            (
                "cell_ref", "served_epoch", "snapshot_locator_json", "snapshot_digest", "registry_locator_json",
                "registry_digest", "inventories_json", "inventories_digest", "pointer_version", "pointer_digest",
                "promoted_at_utc",
            ),
        ),
    ),
}


def _validate_pg_ident(name: str) -> str:
    if type(name) is not str or not name or len(name) > 63:
        raise ClosedValidationError("runtime_ops: invalid PostgreSQL identifier")
    first = name[0]
    if not ("a" <= first <= "z" or first == "_"):
        raise ClosedValidationError("runtime_ops: invalid PostgreSQL identifier")
    for ch in name[1:]:
        if not ("a" <= ch <= "z" or "0" <= ch <= "9" or ch == "_"):
            raise ClosedValidationError("runtime_ops: invalid PostgreSQL identifier")
    return name


def _encode_cell(value: Any) -> Any:
    if value is None or type(value) is bool or type(value) is str:
        return value
    if type(value) is int:
        if not (MIN_JCS_SAFE_INT <= value <= MAX_JCS_SAFE_INT):
            raise RestoreVerificationError("runtime_ops: integer outside safe JCS range")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"$bytes_hex": bytes(value).hex()}
    raise RestoreVerificationError("runtime_ops: unsupported column value type")


def compute_table_digest(table_name: str, rows: Iterable[Sequence[Any]]) -> tuple[int, str]:
    """Compute row count and domain-separated SHA-256 JCS digest over sorted rows."""
    _validate_pg_ident(table_name)
    hasher = hashlib.sha256(f"{_TABLE_DOMAIN}|{table_name}\n".encode("utf-8"))
    count = 0
    for row in rows:
        encoded = [_encode_cell(v) for v in row]
        hasher.update(canonicalize_jcs(encoded))
        hasher.update(b"\n")
        count += 1
    return count, "sha256:" + hasher.hexdigest()


def combine_table_digests(runtime_kind: str, tables: tuple[TableSnapshotDigest, ...]) -> str:
    """Compute a combined canonical SHA-256 digest over ordered table snapshots."""
    payload = {
        "domain": _INVENTORY_DOMAIN,
        "runtime_kind": runtime_kind,
        "tables": [{"table_name": t.table_name, "row_count": t.row_count, "digest": t.digest} for t in tables],
    }
    return "sha256:" + hashlib.sha256(canonicalize_jcs(payload)).hexdigest()


def _validate_autocommit_conn(connect: Callable[[], Any]) -> Any:
    try:
        conn = connect()
    except Exception:  # noqa: BLE001 - redact DSN and driver errors
        raise RuntimeOpsError("runtime_ops: storage_unavailable") from None
    cursor_fn = getattr(conn, "cursor", None)
    close_fn = getattr(conn, "close", None)
    if not callable(cursor_fn) or not callable(close_fn) or getattr(conn, "autocommit", None) is not True:
        if callable(close_fn):
            _quiet_close(conn)
        raise ClosedValidationError("runtime_ops: autocommit PostgreSQL connection required")
    return conn


def _quiet_close(obj: Any) -> None:
    try:
        obj.close()
    except Exception:  # noqa: BLE001
        pass


def _quiet_rollback(cur: Any) -> None:
    try:
        cur.execute("ROLLBACK")
    except Exception:  # noqa: BLE001
        pass


def _check_schema_relations(cur: Any, schema_name: str, expected_tables: set[str]) -> None:
    cur.execute(
        "SELECT cls.relname, cls.relkind::text, cls.relpersistence::text "
        "FROM pg_catalog.pg_class cls "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "WHERE ns.nspname = %s AND cls.relkind IN ('r', 'p', 'v', 'm', 'f')",
        (schema_name,),
    )
    rows = list(cur.fetchall())
    if {r[0] for r in rows} != expected_tables:
        raise RestoreVerificationError("runtime_ops: schema tables missing, extra, or non-persistent")
    if any(r[1] != "r" or r[2] != "p" for r in rows):
        raise RestoreVerificationError("runtime_ops: schema tables missing, extra, or non-persistent")


def _check_table_columns(cur: Any, schema_name: str, specs: tuple[_TableSpec, ...]) -> None:
    cur.execute(
        "SELECT cls.relname, att.attname "
        "FROM pg_catalog.pg_attribute att "
        "JOIN pg_catalog.pg_class cls ON cls.oid = att.attrelid "
        "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
        "WHERE ns.nspname = %s AND cls.relkind = 'r' AND att.attnum > 0 AND NOT att.attisdropped",
        (schema_name,),
    )
    actual: dict[str, set[str]] = {}
    for relname, attname in cur.fetchall():
        actual.setdefault(relname, set()).add(attname)
    for table_name, _, all_cols in specs:
        if actual.get(table_name) != set(all_cols):
            raise RestoreVerificationError("runtime_ops: table columns missing or drifted")


def _iter_cursor_rows(cur: Any) -> Iterable[Sequence[Any]]:
    fetchmany = getattr(cur, "fetchmany", None)
    if not callable(fetchmany):
        yield from cur.fetchall()
        return
    while True:
        batch = fetchmany(_FETCH_BATCH_SIZE)
        if not batch:
            break
        yield from batch


def compute_schema_inventory(
    connect: Callable[[], Any], *, runtime_kind: str, schema_name: str,
) -> SchemaInventoryDigest:
    """Inspect all allowlisted runtime tables in ``schema_name`` inside one REPEATABLE READ snapshot."""
    if runtime_kind not in _RUNTIME_TABLE_SPECS:
        raise ClosedValidationError("runtime_ops: unknown runtime_kind")
    checked_schema = _validate_pg_ident(schema_name)
    specs = _RUNTIME_TABLE_SPECS[runtime_kind]
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                cur.execute("SET LOCAL search_path = pg_catalog")
                _check_schema_relations(cur, checked_schema, {s[0] for s in specs})
                _check_table_columns(cur, checked_schema, specs)
                tables = tuple(_digest_one_table(cur, checked_schema, spec) for spec in specs)
                cur.execute("COMMIT")
                return SchemaInventoryDigest(runtime_kind, checked_schema, tables, combine_table_digests(runtime_kind, tables))
            except BaseException:
                _quiet_rollback(cur)
                raise
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/SQL details
        raise RuntimeOpsError("runtime_ops: storage_unavailable") from None
    finally:
        _quiet_close(conn)


def _digest_one_table(cur: Any, schema_name: str, spec: _TableSpec) -> TableSnapshotDigest:
    table_name, order_cols, all_cols = spec
    cols_sql = ", ".join(f'"{c}"' for c in all_cols)
    order_sql = ", ".join(f'"{c}" COLLATE "C"' if is_text else f'"{c}"' for c, is_text in order_cols)
    cur.execute(f'SELECT {cols_sql} FROM "{schema_name}"."{table_name}" ORDER BY {order_sql}')  # noqa: S608 - allowlisted idents
    count, digest = compute_table_digest(table_name, _iter_cursor_rows(cur))
    return TableSnapshotDigest(schema_name, table_name, count, digest)


def validate_schema_inventory(inv: Any) -> SchemaInventoryDigest:
    """Validate structure, table completeness, and combined digest of a ``SchemaInventoryDigest``."""
    if not isinstance(inv, SchemaInventoryDigest):
        raise ClosedValidationError("runtime_ops: SchemaInventoryDigest required")
    if inv.runtime_kind not in _RUNTIME_TABLE_SPECS:
        raise RestoreVerificationError("runtime_ops: unknown runtime_kind")
    _validate_pg_ident(inv.schema_name)
    if not isinstance(inv.tables, tuple):
        raise RestoreVerificationError("runtime_ops: inventory tables must be a tuple")
    expected_names = tuple(spec[0] for spec in _RUNTIME_TABLE_SPECS[inv.runtime_kind])
    got_names = tuple(t.table_name for t in inv.tables if isinstance(t, TableSnapshotDigest))
    if len(inv.tables) != len(expected_names) or got_names != expected_names:
        raise RestoreVerificationError("runtime_ops: inventory tables missing or out of order")
    for table in inv.tables:
        if table.schema_name != inv.schema_name:
            raise RestoreVerificationError("runtime_ops: table schema_name mismatch")
        if type(table.row_count) is not int or not (0 <= table.row_count <= MAX_JCS_SAFE_INT):
            raise RestoreVerificationError("runtime_ops: invalid table row_count")
        try:
            validate_sha256_prefixed(table.digest, field_name="table.digest")
        except ClosedValidationError:
            raise RestoreVerificationError("runtime_ops: invalid table digest") from None
    if inv.combined_digest != combine_table_digests(inv.runtime_kind, inv.tables):
        raise RestoreVerificationError("runtime_ops: combined inventory digest mismatch")
    return inv


def verify_inventory_parity(
    source: SchemaInventoryDigest, target: SchemaInventoryDigest, *, allow_schema_rename: bool = False,
) -> None:
    """Assert exact row counts and table digests match between ``source`` and ``target``."""
    if type(allow_schema_rename) is not bool:
        raise ClosedValidationError("runtime_ops: allow_schema_rename must be bool")
    src = validate_schema_inventory(source)
    tgt = validate_schema_inventory(target)
    if src.runtime_kind != tgt.runtime_kind:
        raise RestoreVerificationError("runtime_ops: runtime_kind mismatch")
    if not allow_schema_rename and src.schema_name != tgt.schema_name:
        raise RestoreVerificationError("runtime_ops: schema_name mismatch")
    if [(t.table_name, t.row_count, t.digest) for t in src.tables] != [
        (t.table_name, t.row_count, t.digest) for t in tgt.tables
    ]:
        raise RestoreVerificationError("runtime_ops: restored table count or digest mismatch")
    if src.combined_digest != tgt.combined_digest:
        raise RestoreVerificationError("runtime_ops: combined inventory digest mismatch")


def read_pg_system_identifier(connect: Callable[[], Any]) -> str:
    """Return the PostgreSQL cluster ``system_identifier`` string for two-instance exit drills."""
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '15s'")
                cur.execute("SET LOCAL search_path = pg_catalog")
                cur.execute("SELECT system_identifier::text FROM pg_catalog.pg_control_system()")
                row = cur.fetchone()
                cur.execute("COMMIT")
            except BaseException:
                _quiet_rollback(cur)
                raise
            if not row or not isinstance(row[0], str) or not row[0]:
                raise RuntimeOpsError("runtime_ops: missing system_identifier")
            return row[0]
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise RuntimeOpsError("runtime_ops: storage_unavailable") from None
    finally:
        _quiet_close(conn)


__all__ = [
    "RestoreVerificationError",
    "RuntimeOpsError",
    "SchemaInventoryDigest",
    "TableSnapshotDigest",
    "combine_table_digests",
    "compute_schema_inventory",
    "compute_table_digest",
    "read_pg_system_identifier",
    "validate_schema_inventory",
    "verify_inventory_parity",
]
