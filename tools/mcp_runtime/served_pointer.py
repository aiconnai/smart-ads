"""Durable active served-snapshot pointer with monotonic epoch guard (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import sqlite3
from typing import Any, Final

from smart_ads.contracts.jcs import ArtifactLocator, MAX_JCS_SAFE_INT, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    validate_envelope_timestamp_utc,
    validate_opaque_ref,
    validate_sha256_prefixed,
)
from smart_ads.domain.catalog import DatasetSnapshot
from smart_ads.domain.registry import PrivateRegistrySnapshot
from tools.mcp_runtime.pointer_verify import (
    PointerSchemaVerificationError,
    open_validated_autocommit_conn,
    quiet_close,
    quiet_rollback,
    read_pointer_sql,
    require_permanent_pg_schema,
    validate_pg_ident,
    verify_pointer_pg_schema_in_cursor,
)

ConnectionFactory = Callable[[], Any]
ScopeInventoryPair = tuple[tuple[str, str, str], tuple[ArtifactLocator, ...]]

_POINTER_DOMAIN: Final[str] = "smart_ads/mcp_runtime/served_snapshot_pointer/v1"
_INVENTORIES_DOMAIN: Final[str] = "smart_ads/mcp_runtime/served_snapshot_inventories/v1"

_SQLITE_DDL: Final[str] = """
CREATE TABLE served_snapshot_pointer (
    cell_ref TEXT PRIMARY KEY,
    served_epoch INTEGER NOT NULL CHECK (served_epoch >= 1),
    snapshot_locator_json TEXT NOT NULL,
    snapshot_digest TEXT NOT NULL,
    registry_locator_json TEXT NOT NULL,
    registry_digest TEXT NOT NULL,
    inventories_json TEXT NOT NULL,
    inventories_digest TEXT NOT NULL,
    pointer_version INTEGER NOT NULL CHECK (pointer_version >= 1),
    pointer_digest TEXT NOT NULL,
    promoted_at_utc TEXT NOT NULL
) STRICT;

CREATE TABLE served_snapshot_history (
    cell_ref TEXT NOT NULL REFERENCES served_snapshot_pointer(cell_ref),
    served_epoch INTEGER NOT NULL CHECK (served_epoch >= 1),
    snapshot_digest TEXT NOT NULL,
    registry_digest TEXT NOT NULL,
    inventories_digest TEXT NOT NULL,
    pointer_version INTEGER NOT NULL CHECK (pointer_version >= 1),
    pointer_digest TEXT NOT NULL,
    promoted_at_utc TEXT NOT NULL,
    PRIMARY KEY (cell_ref, served_epoch),
    UNIQUE (cell_ref, pointer_version)
) STRICT;

CREATE TRIGGER served_pointer_monotonic_guard
BEFORE UPDATE ON served_snapshot_pointer
FOR EACH ROW
WHEN NEW.cell_ref IS NOT OLD.cell_ref
   OR NEW.served_epoch <= OLD.served_epoch
   OR NEW.pointer_version <> OLD.pointer_version + 1
BEGIN
    SELECT RAISE(ABORT, 'served_pointer_monotonic_guard');
END;

CREATE TRIGGER served_pointer_no_delete
BEFORE DELETE ON served_snapshot_pointer
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'served_pointer_delete_forbidden');
END;

CREATE TRIGGER served_history_no_update
BEFORE UPDATE ON served_snapshot_history
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'served_history_is_append_only');
END;

CREATE TRIGGER served_history_no_delete
BEFORE DELETE ON served_snapshot_history
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'served_history_is_append_only');
END;
"""


class ServedPointerError(ClosedValidationError):
    """Durable served-snapshot pointer operation failed closed."""


class ServedPointerRegressionError(ServedPointerError):
    """Attempted to move served_epoch backwards or fork an existing served_epoch."""


class ServedPointerTamperError(ServedPointerError):
    """Persisted pointer row or history failed integrity verification."""


class ServedPointerNotInstalledError(ServedPointerError):
    """Served pointer schema is not installed in the target database."""


@dataclass(frozen=True, slots=True)
class PointerDialect:
    """Statement dialect for SQLite and PostgreSQL pointer backends."""

    name: str
    placeholder: str
    begin_write: str
    begin_read: str

    def sql(self, text: str) -> str:
        return text if self.placeholder == "?" else text.replace("?", self.placeholder)


SQLITE_POINTER_DIALECT: Final[PointerDialect] = PointerDialect(
    name="sqlite",
    placeholder="?",
    begin_write="BEGIN IMMEDIATE",
    begin_read="BEGIN",
)

POSTGRESQL_POINTER_DIALECT: Final[PointerDialect] = PointerDialect(
    name="postgresql",
    placeholder="%s",
    begin_write="BEGIN ISOLATION LEVEL READ COMMITTED",
    begin_read="BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ",
)


_SQLITE_TABLES: Final[frozenset[str]] = frozenset({"served_snapshot_pointer", "served_snapshot_history"})
_SQLITE_TRIGGERS: Final[frozenset[str]] = frozenset({
    "served_pointer_monotonic_guard",
    "served_pointer_no_delete",
    "served_history_no_update",
    "served_history_no_delete",
})
_REGRESSION_MARKERS: Final[tuple[str, ...]] = (
    "monotonic_guard",
    "served_pointer_cell_immutable",
    "served_pointer_epoch_non_monotonic",
    "served_pointer_version_drift",
)


def sqlite_pointer_connection_factory(path: Path | str, *, busy_timeout_seconds: float = 30.0) -> ConnectionFactory:
    """Return a factory of autocommit SQLite connections (WAL + synchronous=FULL + foreign_keys=ON)."""
    if not isinstance(path, (str, Path)) or not str(path):
        raise ClosedValidationError("sqlite_pointer_connection_factory: path must be a non-empty str or Path")
    if (
        type(busy_timeout_seconds) is not float
        or not math.isfinite(busy_timeout_seconds)
        or busy_timeout_seconds <= 0.0
    ):
        raise ClosedValidationError("sqlite_pointer_connection_factory: busy_timeout_seconds must be positive finite float")
    target = str(path)

    def connect() -> sqlite3.Connection:
        conn = sqlite3.connect(target, timeout=busy_timeout_seconds, isolation_level=None)
        try:
            cur = conn.cursor()
            try:
                for pragma in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"):
                    cur.execute(pragma)
                    cur.fetchall()
            finally:
                cur.close()
        except BaseException:
            quiet_close(conn)
            raise
        return conn

    return connect


def canonicalize_scope_inventories(
    scope_inventory_locators: Mapping[tuple[str, str, str], Sequence[ArtifactLocator]],
) -> tuple[ScopeInventoryPair, ...]:
    """Validate and deterministically sort ``(scope_key, tuple[ArtifactLocator, ...])`` pairs."""
    if not isinstance(scope_inventory_locators, Mapping):
        raise ClosedValidationError("scope_inventory_locators: expected Mapping")
    normalized: list[ScopeInventoryPair] = []
    for raw_key, raw_locs in scope_inventory_locators.items():
        if not isinstance(raw_key, tuple) or len(raw_key) != 3:
            raise ClosedValidationError("scope_inventory_locators: key must be (tenant_ref, binding_ref, resource_scope_ref)")
        t_ref = validate_opaque_ref(raw_key[0], field_name="scope.tenant_ref", expected_prefix="tenant")
        b_ref = validate_opaque_ref(raw_key[1], field_name="scope.binding_ref", expected_prefix="binding")
        s_ref = validate_opaque_ref(raw_key[2], field_name="scope.resource_scope_ref", expected_prefix="scope")
        if isinstance(raw_locs, (str, bytes)) or not isinstance(raw_locs, Sequence) or not raw_locs:
            raise ClosedValidationError("scope_inventory_locators: each scope requires a non-empty sequence of locators")
        seen: dict[str, ArtifactLocator] = {}
        for loc in raw_locs:
            if not isinstance(loc, ArtifactLocator):
                raise ClosedValidationError("scope_inventory_locators: expected ArtifactLocator")
            seen[canonicalize_jcs(loc.to_dict()).decode("utf-8")] = loc
        ordered_locs = tuple(seen[k] for k in sorted(seen))
        normalized.append(((t_ref, b_ref, s_ref), ordered_locs))
    normalized.sort(key=lambda item: item[0])
    return tuple(normalized)


def _inventories_payload_and_digest(pairs: tuple[ScopeInventoryPair, ...]) -> tuple[str, str]:
    items = [
        {"scope_key": list(scope_key), "locators": [loc.to_dict() for loc in locs]}
        for scope_key, locs in pairs
    ]
    json_str = canonicalize_jcs(items).decode("utf-8")
    digest = "sha256:" + hashlib.sha256(canonicalize_jcs({"domain": _INVENTORIES_DOMAIN, "items": items})).hexdigest()
    return json_str, digest


def _parse_inventories_json(raw_json: str) -> tuple[ScopeInventoryPair, ...]:
    parsed = loads_strict_json(raw_json.encode("utf-8"))
    if not isinstance(parsed, list):
        raise ServedPointerTamperError("mcp_runtime.served_pointer: malformed inventories_json")
    mapping: dict[tuple[str, str, str], tuple[ArtifactLocator, ...]] = {}
    for entry in parsed:
        if not isinstance(entry, dict) or set(entry) != {"scope_key", "locators"}:
            raise ServedPointerTamperError("mcp_runtime.served_pointer: malformed inventory entry")
        sk = entry["scope_key"]
        if not isinstance(sk, list) or len(sk) != 3 or not all(type(x) is str for x in sk):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: malformed inventory scope_key")
        locs_raw = entry["locators"]
        if not isinstance(locs_raw, list) or not locs_raw:
            raise ServedPointerTamperError("mcp_runtime.served_pointer: malformed inventory locators")
        key = (
            validate_opaque_ref(sk[0], field_name="scope.tenant_ref", expected_prefix="tenant"),
            validate_opaque_ref(sk[1], field_name="scope.binding_ref", expected_prefix="binding"),
            validate_opaque_ref(sk[2], field_name="scope.resource_scope_ref", expected_prefix="scope"),
        )
        mapping[key] = tuple(ArtifactLocator.from_dict(item) for item in locs_raw)
    return canonicalize_scope_inventories(mapping)


def compute_pointer_digest(
    *,
    cell_ref: str,
    served_epoch: int,
    snapshot_digest: str,
    registry_digest: str,
    inventories_digest: str,
    pointer_version: int,
    promoted_at_utc: str,
) -> str:
    """Compute canonical domain-separated SHA-256 digest binding all pointer fields."""
    payload = {
        "domain": _POINTER_DOMAIN,
        "cell_ref": cell_ref,
        "served_epoch": served_epoch,
        "snapshot_digest": snapshot_digest,
        "registry_digest": registry_digest,
        "inventories_digest": inventories_digest,
        "pointer_version": pointer_version,
        "promoted_at_utc": promoted_at_utc,
    }
    return "sha256:" + hashlib.sha256(canonicalize_jcs(payload)).hexdigest()


@dataclass(frozen=True, slots=True)
class ServedSnapshotPointer:
    """Verified durable pointer to the active served MCP snapshot bundle."""

    cell_ref: str
    served_epoch: int
    snapshot_locator: ArtifactLocator
    registry_locator: ArtifactLocator
    scope_inventory_locators: tuple[ScopeInventoryPair, ...]
    inventories_digest: str
    pointer_version: int
    pointer_digest: str
    promoted_at_utc: str

    def inventory_mapping(self) -> dict[tuple[str, str, str], tuple[ArtifactLocator, ...]]:
        return dict(self.scope_inventory_locators)

    def matches_content(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        registry_locator: ArtifactLocator,
        inventories_digest: str,
    ) -> bool:
        return (
            self.snapshot_locator == snapshot_locator
            and self.registry_locator == registry_locator
            and self.inventories_digest == inventories_digest
        )


@dataclass(frozen=True, slots=True)
class ServedPointerHistoryRow:
    """Immutable audit record of one promoted served-snapshot epoch."""

    cell_ref: str
    served_epoch: int
    snapshot_digest: str
    registry_digest: str
    inventories_digest: str
    pointer_version: int
    pointer_digest: str
    promoted_at_utc: str


def _pointer_lock_key(schema_name: str, cell_ref: str = "") -> int:
    dig = hashlib.sha256(f"{_POINTER_DOMAIN}|{schema_name}|{cell_ref}".encode("utf-8")).digest()
    return int.from_bytes(dig[:8], "big", signed=True)


def _decode_pointer_row(row: Sequence[Any]) -> ServedSnapshotPointer:
    if len(row) != 11:
        raise ServedPointerTamperError("mcp_runtime.served_pointer: unexpected column count")
    cell_ref, epoch, snap_json, snap_dig, reg_json, reg_dig, inv_json, inv_dig, version, ptr_dig, promoted_at = row
    try:
        checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")
        if type(epoch) is not int or not (1 <= epoch <= MAX_JCS_SAFE_INT):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: invalid served_epoch")
        if type(version) is not int or not (1 <= version <= MAX_JCS_SAFE_INT):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: invalid pointer_version")
        if not all(type(x) is str for x in (snap_json, reg_json, inv_json)):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: non-text JSON payload")
        snap_loc = ArtifactLocator.from_dict(loads_strict_json(snap_json.encode("utf-8")), expected_type=DatasetSnapshot.SCHEMA)
        reg_loc = ArtifactLocator.from_dict(loads_strict_json(reg_json.encode("utf-8")), expected_type=PrivateRegistrySnapshot.SCHEMA)
        pairs = _parse_inventories_json(inv_json)
        recomputed_inv_json, recomputed_inv_dig = _inventories_payload_and_digest(pairs)
        validate_sha256_prefixed(snap_dig, field_name="snapshot_digest")
        validate_sha256_prefixed(reg_dig, field_name="registry_digest")
        validate_sha256_prefixed(inv_dig, field_name="inventories_digest")
        validate_sha256_prefixed(ptr_dig, field_name="pointer_digest")
        checked_at = validate_envelope_timestamp_utc(promoted_at, field_name="promoted_at_utc")
    except ClosedValidationError as exc:
        raise ServedPointerTamperError(f"mcp_runtime.served_pointer: tampered row ({type(exc).__name__})") from None
    expected_ptr_dig = compute_pointer_digest(
        cell_ref=checked_cell, served_epoch=epoch, snapshot_digest=snap_loc.content_digest,
        registry_digest=reg_loc.content_digest, inventories_digest=recomputed_inv_dig,
        pointer_version=version, promoted_at_utc=checked_at,
    )
    if (
        canonicalize_jcs(snap_loc.to_dict()).decode("utf-8") != snap_json
        or canonicalize_jcs(reg_loc.to_dict()).decode("utf-8") != reg_json
        or snap_loc.content_digest != snap_dig or reg_loc.content_digest != reg_dig
        or recomputed_inv_json != inv_json or recomputed_inv_dig != inv_dig or expected_ptr_dig != ptr_dig
    ):
        raise ServedPointerTamperError("mcp_runtime.served_pointer: digest mismatch on pointer readback")
    return ServedSnapshotPointer(
        cell_ref=checked_cell, served_epoch=epoch, snapshot_locator=snap_loc, registry_locator=reg_loc,
        scope_inventory_locators=pairs, inventories_digest=recomputed_inv_dig, pointer_version=version,
        pointer_digest=expected_ptr_dig, promoted_at_utc=checked_at,
    )


def _decode_history_row(row: Sequence[Any]) -> ServedPointerHistoryRow:
    if len(row) != 8:
        raise ServedPointerTamperError("mcp_runtime.served_pointer: unexpected history column count")
    cell_ref, epoch, snap_dig, reg_dig, inv_dig, version, ptr_dig, promoted_at = row
    try:
        checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")
        if type(epoch) is not int or not (1 <= epoch <= MAX_JCS_SAFE_INT):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: invalid history served_epoch")
        if type(version) is not int or not (1 <= version <= MAX_JCS_SAFE_INT):
            raise ServedPointerTamperError("mcp_runtime.served_pointer: invalid history pointer_version")
        for label, val in (("snapshot_digest", snap_dig), ("registry_digest", reg_dig), ("inventories_digest", inv_dig), ("pointer_digest", ptr_dig)):
            validate_sha256_prefixed(val, field_name=label)
        checked_at = validate_envelope_timestamp_utc(promoted_at, field_name="promoted_at_utc")
    except ClosedValidationError:
        raise ServedPointerTamperError("mcp_runtime.served_pointer: malformed history row") from None
    expected_dig = compute_pointer_digest(
        cell_ref=checked_cell, served_epoch=epoch, snapshot_digest=snap_dig,
        registry_digest=reg_dig, inventories_digest=inv_dig,
        pointer_version=version, promoted_at_utc=checked_at,
    )
    if expected_dig != ptr_dig:
        raise ServedPointerTamperError("mcp_runtime.served_pointer: tampered history pointer_digest")
    return ServedPointerHistoryRow(checked_cell, epoch, snap_dig, reg_dig, inv_dig, version, ptr_dig, checked_at)


class ServedSnapshotPointerStore:
    """Dual-backend durable active served-snapshot pointer store (SQLite + PostgreSQL 18)."""

    def __init__(self, connect: ConnectionFactory, dialect: PointerDialect) -> None:
        if not callable(connect):
            raise ClosedValidationError("connect: expected ConnectionFactory callable")
        if type(dialect) is not PointerDialect or dialect.name not in {"sqlite", "postgresql"}:
            raise ClosedValidationError("dialect: expected SQLITE_POINTER_DIALECT or POSTGRESQL_POINTER_DIALECT")
        self._connect, self._dialect = connect, dialect

    def _run_tx(self, *, write: bool, schema_lock_cell: str | None, fn: Callable[[Any, str], Any]) -> Any:
        conn = open_validated_autocommit_conn(self._connect, ServedPointerError, dialect_name=self._dialect.name)
        try:
            cur = conn.cursor()
            try:
                cur.execute(self._dialect.begin_write if write else self._dialect.begin_read)
                try:
                    schema_name = self._prepare_tx(cur, write=write, schema_lock_cell=schema_lock_cell)
                    result = fn(cur, schema_name)
                    cur.execute("COMMIT")
                    return result
                except BaseException:
                    quiet_rollback(cur)
                    raise
            finally:
                quiet_close(cur)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact driver/DSN/SQL errors
            self._raise_redacted(exc)
        finally:
            quiet_close(conn)

    def _prepare_tx(self, cur: Any, *, write: bool, schema_lock_cell: str | None) -> str:
        if self._dialect.name != "postgresql":
            return ""
        cur.execute("SET LOCAL lock_timeout = '5s'")
        cur.execute("SET LOCAL statement_timeout = '30s'" if write else "SET LOCAL statement_timeout = '15s'")
        schema_name = require_permanent_pg_schema(cur)
        if schema_lock_cell is not None:
            cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (_pointer_lock_key(schema_name, schema_lock_cell),))
        return validate_pg_ident(schema_name)

    def _raise_redacted(self, exc: BaseException) -> None:
        msg = str(exc).lower()
        if "no such table" in msg or "undefinedtable" in type(exc).__name__.lower() or "does not exist" in msg:
            raise ServedPointerNotInstalledError("mcp_runtime.served_pointer: schema not installed") from None
        if any(marker in msg for marker in _REGRESSION_MARKERS):
            raise ServedPointerRegressionError("mcp_runtime.served_pointer: database trigger blocked regression") from None
        raise ServedPointerError(f"mcp_runtime.served_pointer: backend error ({type(exc).__name__})") from None

    def _install_sqlite(self, cur: Any) -> bool:
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('served_snapshot_pointer', 'served_snapshot_history')")
        tables = {r[0] for r in cur.fetchall()}
        cur.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
        triggers = {r[0] for r in cur.fetchall()} & _SQLITE_TRIGGERS
        if not tables and not triggers:
            for stmt in _split_sqlite_ddl(_SQLITE_DDL):
                cur.execute(stmt)
            return True
        if tables == _SQLITE_TABLES and triggers == _SQLITE_TRIGGERS:
            return False
        raise ServedPointerTamperError("mcp_runtime.served_pointer: partial or tampered sqlite schema")

    def _install_postgres(self, cur: Any, schema_name: str) -> bool:
        cur.execute("SELECT pg_catalog.set_config('search_path', %s, true)", (schema_name,))
        cur.execute(
            "SELECT c.relname FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = %s AND c.relname IN ('served_snapshot_pointer', 'served_snapshot_history')",
            (schema_name,),
        )
        present = {r[0] for r in cur.fetchall()}
        if not present:
            cur.execute(read_pointer_sql())
            return True
        if present == _SQLITE_TABLES:
            verify_pointer_pg_schema_in_cursor(cur)
            return False
        raise PointerSchemaVerificationError("mcp_runtime.served_pointer: partial schema detected")

    def install_schema(self) -> bool:
        """Install served_snapshot_pointer and served_snapshot_history if absent. Returns True if created."""
        def _apply(cur: Any, schema_name: str) -> bool:
            if self._dialect.name == "sqlite":
                return self._install_sqlite(cur)
            return self._install_postgres(cur, schema_name)

        return bool(self._run_tx(write=True, schema_lock_cell="__install__", fn=_apply))

    def verify_pg_schema(self) -> str:
        """Verify PostgreSQL 18 tables, constraints, and triggers; fails closed on drift."""
        if self._dialect.name != "postgresql":
            raise ClosedValidationError("verify_pg_schema requires POSTGRESQL_POINTER_DIALECT")
        return str(self._run_tx(write=False, schema_lock_cell=None, fn=lambda cur, _s: verify_pointer_pg_schema_in_cursor(cur)))

    def read_pointer(self, cell_ref: str) -> ServedSnapshotPointer | None:
        """Read and verify the active served-snapshot pointer for ``cell_ref``."""
        checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")

        def _read(cur: Any, schema_name: str) -> ServedSnapshotPointer | None:
            table = f'"{schema_name}"."served_snapshot_pointer"' if schema_name else "served_snapshot_pointer"
            sql = self._dialect.sql(
                f"SELECT cell_ref, served_epoch, snapshot_locator_json, snapshot_digest, "  # noqa: S608
                f"registry_locator_json, registry_digest, inventories_json, inventories_digest, "
                f"pointer_version, pointer_digest, promoted_at_utc FROM {table} WHERE cell_ref = ?"
            )
            cur.execute(sql, (checked_cell,))
            row = cur.fetchone()
            return None if row is None else _decode_pointer_row(row)

        return self._run_tx(write=False, schema_lock_cell=None, fn=_read)

    def advance_pointer(
        self,
        *,
        cell_ref: str,
        served_epoch: int,
        snapshot_locator: ArtifactLocator,
        registry_locator: ArtifactLocator,
        scope_inventory_locators: Mapping[tuple[str, str, str], Sequence[ArtifactLocator]],
        promoted_at_utc: str,
    ) -> ServedSnapshotPointer:
        """Atomically advance the active pointer iff ``served_epoch`` is strictly greater (or idempotent match)."""
        checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")
        if type(served_epoch) is not int or not (1 <= served_epoch <= MAX_JCS_SAFE_INT):
            raise ClosedValidationError("served_epoch: expected int >= 1")
        if (
            type(snapshot_locator) is not ArtifactLocator
            or snapshot_locator.artifact_type != DatasetSnapshot.SCHEMA
            or type(registry_locator) is not ArtifactLocator
            or registry_locator.artifact_type != PrivateRegistrySnapshot.SCHEMA
        ):
            raise ClosedValidationError("snapshot_locator and registry_locator must be typed ArtifactLocators")
        checked_at = validate_envelope_timestamp_utc(promoted_at_utc, field_name="promoted_at_utc")
        pairs = canonicalize_scope_inventories(scope_inventory_locators)
        inv_json, inv_dig = _inventories_payload_and_digest(pairs)
        snap_json = canonicalize_jcs(snapshot_locator.to_dict()).decode("utf-8")
        reg_json = canonicalize_jcs(registry_locator.to_dict()).decode("utf-8")

        def _advance(cur: Any, schema_name: str) -> ServedSnapshotPointer:
            return self._advance_in_cursor(
                cur, schema_name, checked_cell, served_epoch, snapshot_locator, snap_json,
                registry_locator, reg_json, pairs, inv_json, inv_dig, checked_at,
            )

        return self._run_tx(write=True, schema_lock_cell=checked_cell, fn=_advance)

    def _advance_in_cursor(
        self, cur: Any, schema_name: str, checked_cell: str, served_epoch: int,
        snapshot_locator: ArtifactLocator, snap_json: str, registry_locator: ArtifactLocator, reg_json: str,
        pairs: tuple[ScopeInventoryPair, ...], inv_json: str, inv_dig: str, checked_at: str,
    ) -> ServedSnapshotPointer:
        ptr_tbl = f'"{schema_name}"."served_snapshot_pointer"' if schema_name else "served_snapshot_pointer"
        hist_tbl = f'"{schema_name}"."served_snapshot_history"' if schema_name else "served_snapshot_history"
        suffix = " FOR UPDATE" if schema_name else ""
        cur.execute(
            self._dialect.sql(
                f"SELECT cell_ref, served_epoch, snapshot_locator_json, snapshot_digest, "  # noqa: S608
                f"registry_locator_json, registry_digest, inventories_json, inventories_digest, "
                f"pointer_version, pointer_digest, promoted_at_utc FROM {ptr_tbl} WHERE cell_ref = ?{suffix}"
            ),
            (checked_cell,),
        )
        existing_row = cur.fetchone()
        if existing_row is None:
            return self._insert_initial(
                cur, ptr_tbl, hist_tbl, checked_cell, served_epoch, snapshot_locator, snap_json,
                registry_locator, reg_json, pairs, inv_json, inv_dig, checked_at,
            )
        existing = _decode_pointer_row(existing_row)
        if served_epoch < existing.served_epoch:
            raise ServedPointerRegressionError("mcp_runtime.served_pointer: served_epoch regression blocked")
        if served_epoch == existing.served_epoch:
            if existing.matches_content(
                snapshot_locator=snapshot_locator, registry_locator=registry_locator, inventories_digest=inv_dig
            ):
                return existing
            raise ServedPointerRegressionError("mcp_runtime.served_pointer: same-epoch fork rejected")
        return self._update_monotonic(
            cur, ptr_tbl, hist_tbl, existing, served_epoch, snapshot_locator, snap_json,
            registry_locator, reg_json, pairs, inv_json, inv_dig, checked_at,
        )

    def _insert_initial(
        self, cur: Any, ptr_tbl: str, hist_tbl: str, cell_ref: str, epoch: int,
        snap_loc: ArtifactLocator, snap_json: str, reg_loc: ArtifactLocator, reg_json: str,
        pairs: tuple[ScopeInventoryPair, ...], inv_json: str, inv_dig: str, promoted_at: str,
    ) -> ServedSnapshotPointer:
        dig = compute_pointer_digest(
            cell_ref=cell_ref, served_epoch=epoch, snapshot_digest=snap_loc.content_digest,
            registry_digest=reg_loc.content_digest, inventories_digest=inv_dig,
            pointer_version=1, promoted_at_utc=promoted_at,
        )
        cur.execute(
            self._dialect.sql(
                f"INSERT INTO {ptr_tbl} (cell_ref, served_epoch, snapshot_locator_json, snapshot_digest, "  # noqa: S608
                "registry_locator_json, registry_digest, inventories_json, inventories_digest, "
                "pointer_version, pointer_digest, promoted_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            (cell_ref, epoch, snap_json, snap_loc.content_digest, reg_json, reg_loc.content_digest, inv_json, inv_dig, 1, dig, promoted_at),
        )
        cur.execute(
            self._dialect.sql(
                f"INSERT INTO {hist_tbl} (cell_ref, served_epoch, snapshot_digest, registry_digest, "  # noqa: S608
                "inventories_digest, pointer_version, pointer_digest, promoted_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            (cell_ref, epoch, snap_loc.content_digest, reg_loc.content_digest, inv_dig, 1, dig, promoted_at),
        )
        return ServedSnapshotPointer(cell_ref, epoch, snap_loc, reg_loc, pairs, inv_dig, 1, dig, promoted_at)

    def _update_monotonic(
        self, cur: Any, ptr_tbl: str, hist_tbl: str, existing: ServedSnapshotPointer, new_epoch: int,
        snap_loc: ArtifactLocator, snap_json: str, reg_loc: ArtifactLocator, reg_json: str,
        pairs: tuple[ScopeInventoryPair, ...], inv_json: str, inv_dig: str, promoted_at: str,
    ) -> ServedSnapshotPointer:
        next_ver = existing.pointer_version + 1
        dig = compute_pointer_digest(
            cell_ref=existing.cell_ref, served_epoch=new_epoch, snapshot_digest=snap_loc.content_digest,
            registry_digest=reg_loc.content_digest, inventories_digest=inv_dig,
            pointer_version=next_ver, promoted_at_utc=promoted_at,
        )
        cur.execute(
            self._dialect.sql(
                f"UPDATE {ptr_tbl} SET served_epoch = ?, snapshot_locator_json = ?, snapshot_digest = ?, "  # noqa: S608
                "registry_locator_json = ?, registry_digest = ?, inventories_json = ?, inventories_digest = ?, "
                "pointer_version = ?, pointer_digest = ?, promoted_at_utc = ? "
                "WHERE cell_ref = ? AND served_epoch = ? AND pointer_version = ?"
            ),
            (
                new_epoch, snap_json, snap_loc.content_digest, reg_json, reg_loc.content_digest,
                inv_json, inv_dig, next_ver, dig, promoted_at, existing.cell_ref, existing.served_epoch,
                existing.pointer_version,
            ),
        )
        if getattr(cur, "rowcount", None) != 1:
            raise ServedPointerError("mcp_runtime.served_pointer: concurrent modification conflict")
        cur.execute(
            self._dialect.sql(
                f"INSERT INTO {hist_tbl} (cell_ref, served_epoch, snapshot_digest, registry_digest, "  # noqa: S608
                "inventories_digest, pointer_version, pointer_digest, promoted_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            (existing.cell_ref, new_epoch, snap_loc.content_digest, reg_loc.content_digest, inv_dig, next_ver, dig, promoted_at),
        )
        return ServedSnapshotPointer(existing.cell_ref, new_epoch, snap_loc, reg_loc, pairs, inv_dig, next_ver, dig, promoted_at)

    def list_history(self, cell_ref: str) -> tuple[ServedPointerHistoryRow, ...]:
        """Return monotonically ordered verified promotion history for ``cell_ref``."""
        checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")

        def _list(cur: Any, schema_name: str) -> tuple[ServedPointerHistoryRow, ...]:
            hist_tbl = f'"{schema_name}"."served_snapshot_history"' if schema_name else "served_snapshot_history"
            ptr_tbl = f'"{schema_name}"."served_snapshot_pointer"' if schema_name else "served_snapshot_pointer"
            cur.execute(
                self._dialect.sql(
                    f"SELECT cell_ref, served_epoch, snapshot_digest, registry_digest, inventories_digest, "  # noqa: S608
                    f"pointer_version, pointer_digest, promoted_at_utc FROM {hist_tbl} "
                    "WHERE cell_ref = ? ORDER BY served_epoch ASC"
                ),
                (checked_cell,),
            )
            history = tuple(_decode_history_row(r) for r in cur.fetchall())
            cur.execute(
                self._dialect.sql(
                    f"SELECT cell_ref, served_epoch, snapshot_locator_json, snapshot_digest, "  # noqa: S608
                    f"registry_locator_json, registry_digest, inventories_json, inventories_digest, "
                    f"pointer_version, pointer_digest, promoted_at_utc FROM {ptr_tbl} WHERE cell_ref = ?"
                ),
                (checked_cell,),
            )
            ptr_row = cur.fetchone()
            _verify_history_sequence(history, None if ptr_row is None else _decode_pointer_row(ptr_row))
            return history

        return tuple(self._run_tx(write=False, schema_lock_cell=None, fn=_list))


def _verify_history_sequence(
    history: tuple[ServedPointerHistoryRow, ...],
    pointer: ServedSnapshotPointer | None,
) -> None:
    if pointer is None:
        if history:
            raise ServedPointerTamperError("mcp_runtime.served_pointer: history exists without active pointer")
        return
    if not history:
        raise ServedPointerTamperError("mcp_runtime.served_pointer: active pointer missing history")
    prev_epoch = 0
    for idx, entry in enumerate(history):
        if entry.pointer_version != idx + 1 or entry.served_epoch <= prev_epoch:
            raise ServedPointerTamperError("mcp_runtime.served_pointer: non-monotonic history sequence")
        prev_epoch = entry.served_epoch
    tail = history[-1]
    if (
        tail.served_epoch != pointer.served_epoch
        or tail.pointer_version != pointer.pointer_version
        or tail.pointer_digest != pointer.pointer_digest
    ):
        raise ServedPointerTamperError("mcp_runtime.served_pointer: pointer diverges from latest history entry")


def _split_sqlite_ddl(ddl: str) -> tuple[str, ...]:
    """Split multi-statement SQLite DDL while keeping trigger ``BEGIN ... END;`` blocks intact."""
    stmts: list[str] = []
    buf: list[str] = []
    in_trigger = False
    for line in ddl.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        buf.append(line)
        upper = stripped.upper()
        if upper.startswith("CREATE TRIGGER "):
            in_trigger = True
        if in_trigger:
            if upper == "END;":
                stmts.append("\n".join(buf))
                buf.clear()
                in_trigger = False
        elif stripped.endswith(";"):
            stmts.append("\n".join(buf))
            buf.clear()
    if buf:
        stmts.append("\n".join(buf))
    return tuple(stmts)
