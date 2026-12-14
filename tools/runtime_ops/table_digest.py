"""Deterministic per-table digest and PostgreSQL 18 inventory verification (NON-PRODUCTION).

Computes canonical JCS + SHA-256 digests over ordered rows for ``d4``, ``catalog``, and
``provider`` runtime schemas without importing database drivers or reading environment state.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import hashlib
from typing import Any, Final

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError

_TABLE_DOMAIN: Final[str] = "smart_ads/runtime_ops/table_digest/v1"
_INVENTORY_DOMAIN: Final[str] = "smart_ads/runtime_ops/schema_inventory/v1"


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


_TableSpec = tuple[str, tuple[str, ...], tuple[str, ...]]
_RUNTIME_TABLE_SPECS: Final[dict[str, tuple[_TableSpec, ...]]] = {
    "d4": (
        (
            "installation",
            ("installation_authority", "cell_id"),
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
            ("cell_ref",),
            ("cell_ref", "genesis_digest", "head_digest", "head_epoch", "head_version", "chain_digest"),
        ),
        (
            "catalog_cut",
            ("cut_id",),
            (
                "cut_id", "cell_ref", "linearization_id", "receipt_digest", "genesis_digest",
                "old_digest", "old_epoch", "new_digest", "new_epoch", "generation_digest",
                "request_digest", "state", "chain_digest",
            ),
        ),
        ("catalog_genesis_consumption", ("genesis_digest",), ("genesis_digest", "cell_ref", "cut_id")),
        ("catalog_schema_meta", ("meta_key",), ("meta_key", "meta_value")),
        ("catalog_snapshot_publication", ("cut_id",), ("cut_id", "snapshot_json", "object_digest")),
    ),
    "provider": (
        (
            "consumption",
            ("authorization_digest", "nonce"),
            ("authorization_digest", "nonce", "execution_digest", "execution_json", "consumption_digest", "consumption_json"),
        ),
        (
            "reservation",
            ("authorization_digest", "nonce"),
            (
                "authorization_digest", "nonce", "reservation_digest", "reservation_json",
                "authorization_json", "state", "phase", "in_doubt_reason", "failure_code",
                "response_digest", "authority_epoch", "authority_digest", "selection_digest",
                "fingerprint_digest", "clock_lower_us", "clock_now_us", "dispatch_now_us", "dispatch_lower_us",
            ),
        ),
        ("reservation_schema_migrations", ("version",), ("version",)),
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
    if value is None or type(value) is bool or type(value) is int or type(value) is str:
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
            try:
                close_fn()
            except Exception:  # noqa: BLE001
                pass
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
                _check_schema_relations(cur, checked_schema, {s[0] for s in specs})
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
    cols_sql = ", ".join(all_cols)
    order_sql = ", ".join(order_cols)
    cur.execute(f"SELECT {cols_sql} FROM {schema_name}.{table_name} ORDER BY {order_sql}")  # noqa: S608 - allowlisted idents
    count, digest = compute_table_digest(table_name, cur.fetchall())
    return TableSnapshotDigest(schema_name, table_name, count, digest)


def verify_inventory_parity(
    source: SchemaInventoryDigest, target: SchemaInventoryDigest, *, allow_schema_rename: bool = False,
) -> None:
    """Assert exact row counts and table digests match between ``source`` and ``target``."""
    if source.runtime_kind != target.runtime_kind:
        raise RestoreVerificationError("runtime_ops: runtime_kind mismatch")
    if not allow_schema_rename and source.schema_name != target.schema_name:
        raise RestoreVerificationError("runtime_ops: schema_name mismatch")
    if [(t.table_name, t.row_count, t.digest) for t in source.tables] != [
        (t.table_name, t.row_count, t.digest) for t in target.tables
    ]:
        raise RestoreVerificationError("runtime_ops: restored table count or digest mismatch")
    if source.combined_digest != target.combined_digest:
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
                cur.execute("SELECT system_identifier::text FROM pg_catalog.pg_control_system()")
                row = cur.fetchone()
                cur.execute("COMMIT")
                if not row or not isinstance(row[0], str) or not row[0]:
                    raise RuntimeOpsError("runtime_ops: missing system_identifier")
                return row[0]
            except BaseException:
                _quiet_rollback(cur)
                raise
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
    "verify_inventory_parity",
]
