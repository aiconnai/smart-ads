"""Provisioning helpers for the PostgreSQL D4 registers (NON-PRODUCTION).

These helpers use an INJECTED connection owned by the provisioning/administration role
(`smart_ads_d4_admin`, or a superuser for `apply_schema`). The runtime adapter never imports
this module. Chain and signature verification of the objects being installed or published is
the caller's responsibility: the SQL only enforces monotonicity and shape.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from tools.d4_runtime.errors import ProtectedRuntimeError, RuntimeUnavailableError, translate_db_error
from tools.d4_runtime.registers import Connection
from tools.governance.decomposition_d4_builders import B2InstallationPins
from tools.governance.jcs import canonicalize
from tools.governance.locator import digest

SQL_DIR: Final[Path] = Path(__file__).resolve().parent / "sql"
ROLES_FILE: Final[str] = "000_roles.sql"
SCHEMA_FILE: Final[str] = "001_schema.sql"
DECOMPOSITION_FILE: Final[str] = "002_decomposition_head.sql"
SCHEMA_COMMENT: Final[str] = "smart_ads D4 protected runtime (non-production)"

INSTALL_SQL: Final[str] = (
    "SELECT smart_ads_d4.install_installation(%s::text, %s::text, %s::text, %s::text, %s::text, "
    "%s::boolean, %s::bytea, %s::text, %s::text, %s::text, %s::bigint, %s::text, %s::bigint, "
    "%s::text, %s::text)"
)
PUBLISH_SQL: Final[str] = (
    "SELECT smart_ads_d4.publish_key_state(%s::text, %s::text, %s::text, %s::text, %s::text, "
    "%s::bigint, %s::text)"
)


def read_sql(name: str) -> str:
    """Return one packaged SQL file (UTF-8, LF)."""
    if name not in (ROLES_FILE, SCHEMA_FILE, DECOMPOSITION_FILE):
        raise ProtectedRuntimeError("runtime: unknown SQL file")
    return (SQL_DIR / name).read_text(encoding="utf-8")


def _locator_text(locator: dict[str, Any]) -> str:
    return canonicalize(locator).decode("utf-8")


def _run_admin(
    connection: Connection, sql: str, params: tuple[Any, ...] | None, *, redact: bool = True
) -> Any:
    """Execute one statement in a transaction; commit on success, roll back on any failure."""
    try:
        cur = connection.cursor()
        try:
            if params is None:
                cur.execute(sql)
            else:
                cur.execute(sql, params)
            row = cur.fetchone() if params is not None else None
        finally:
            cur.close()
        connection.commit()
        return row
    except Exception as exc:  # noqa: BLE001
        try:
            connection.rollback()
        except Exception:  # noqa: BLE001
            pass
        if not redact:
            raise
        raise translate_db_error(exc) from None


def apply_schema(
    connection: Connection, *, include_roles: bool = False, redact_errors: bool = True
) -> None:
    """Apply `001_schema.sql` (and optionally `000_roles.sql`) in ONE transaction.

    Not idempotent: it fails if the schema already exists. `connection` must be a superuser
    (or a role that may `SET ROLE smart_ads_d4_owner`) on a non-autocommit connection.
    `redact_errors=False` re-raises the driver's own DDL error for installers who need the
    server message; the default keeps messages fixed.
    """
    script = read_sql(SCHEMA_FILE)
    if include_roles:
        script = read_sql(ROLES_FILE) + "\n" + script
    _run_admin(connection, script, None, redact=redact_errors)


def apply_decomposition_schema(connection: Connection, *, redact_errors: bool = True) -> None:
    """Apply `002_decomposition_head.sql` (Stage-5 CAS) in ONE transaction, after `apply_schema`.

    Kept separate so that an existing 001 installation can be upgraded in place; stored rows are
    not changed. Not idempotent. Same connection requirements as `apply_schema`.
    """
    _run_admin(connection, read_sql(DECOMPOSITION_FILE), None, redact=redact_errors)


def install_installation(
    connection: Connection, *, pins: B2InstallationPins, config_bytes: bytes,
    head_locator: dict[str, Any], key_head_epoch: int, checkpoint_locator: dict[str, Any],
    floor_epoch: int, floor_head_digest: str | None, last_clock_lower_utc: str | None = None,
) -> None:
    """Insert the one-time installation row (floor version starts at `v:1`)."""
    if not isinstance(pins, B2InstallationPins) or type(config_bytes) is not bytes:
        raise ProtectedRuntimeError("runtime: invalid installation arguments")
    if digest(config_bytes) != pins.configuration_digest:
        raise ProtectedRuntimeError("runtime: configuration bytes do not match the pins")
    params = (
        pins.installation_authority, pins.cell_id, pins.head_register, pins.checkpoint_register,
        pins.decomposition_head_register, pins.allow_synthetic_dispositions, config_bytes,
        digest(config_bytes), _locator_text(head_locator), head_locator["content_digest"],
        key_head_epoch, _locator_text(checkpoint_locator), floor_epoch, floor_head_digest,
        last_clock_lower_utc,
    )
    _run_admin(connection, INSTALL_SQL, params)


def publish_key_state(
    connection: Connection, *, pins: B2InstallationPins, expected_head_locator: dict[str, Any],
    new_head_locator: dict[str, Any], new_head_epoch: int, new_checkpoint_locator: dict[str, Any],
) -> bool:
    """Compare-and-swap the key-state head/checkpoint forward; also moves the floor to it."""
    params = (
        pins.installation_authority, pins.cell_id, _locator_text(expected_head_locator),
        _locator_text(new_head_locator), new_head_locator["content_digest"], new_head_epoch,
        _locator_text(new_checkpoint_locator),
    )
    row = _run_admin(connection, PUBLISH_SQL, params)
    if row is None or len(row) != 1 or type(row[0]) is not bool:
        raise RuntimeUnavailableError("runtime: unexpected publish result")
    return row[0]
