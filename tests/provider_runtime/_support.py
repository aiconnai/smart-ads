"""Dual-backend helpers for ``tests/provider_runtime`` (SQLite always; PG 18 when opted in)."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
import time
from typing import Any
import uuid

import pytest

from tools.provider_runtime.backends import (
    POSTGRESQL_DIALECT, SQLITE_DIALECT, advisory_lock_key, apply_pg_migrations, sqlstate_of,
)
from tools.provider_runtime.reservation_ledger import FaultHook, ReservationLedger

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
REQUIRE_ENV = "SMART_ADS_REQUIRE_POSTGRES"


@dataclass(frozen=True)
class ProviderBackendSpec:
    """Picklable description of one provider reservation ledger backend."""

    kind: str
    target: str
    schema: str = ""


def _require_or_skip(reason: str) -> None:
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def _pg_connect(spec: ProviderBackendSpec) -> Any:
    import psycopg  # noqa: PLC0415 - optional dependency on test host only

    return psycopg.connect(spec.target, autocommit=True, options=f"-c search_path={spec.schema}")


def open_ledger(
    spec_or_path: ProviderBackendSpec | Path | str, *, fault_hook: FaultHook | None = None,
) -> ReservationLedger:
    """Construct a ``ReservationLedger`` against SQLite or PostgreSQL 18."""
    if isinstance(spec_or_path, ProviderBackendSpec):
        if spec_or_path.kind == "sqlite":
            return ReservationLedger(spec_or_path.target, fault_hook=fault_hook)
        return ReservationLedger.from_connection_factory(
            lambda: _pg_connect(spec_or_path), POSTGRESQL_DIALECT, fault_hook=fault_hook,
        )
    return ReservationLedger(spec_or_path, fault_hook=fault_hook)


def raw_connection(spec: ProviderBackendSpec) -> Any:
    """Open an unmanaged direct connection (safe even if schema/triggers were tampered)."""
    if spec.kind == "sqlite":
        cx = sqlite3.connect(spec.target, timeout=30.0, isolation_level=None)
        cx.execute("PRAGMA foreign_keys=ON")
        return cx
    return _pg_connect(spec)


def exec_raw(spec: ProviderBackendSpec, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Run one SQL statement directly against ``spec`` (bypassing runtime adapters)."""
    dialect = SQLITE_DIALECT if spec.kind == "sqlite" else POSTGRESQL_DIALECT
    bound = dialect.sql(sql)
    conn = raw_connection(spec)
    try:
        if spec.kind == "sqlite":
            cur = conn.execute(bound, params)
            try:
                return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []
            finally:
                cur.close()
        with conn.cursor() as cur:
            if params:
                cur.execute(bound, params)
            else:
                cur.execute(bound)
            return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []
    finally:
        conn.close()


def is_db_integrity_error(exc: BaseException) -> bool:
    """True when ``exc`` is an integrity/constraint/trigger failure from either backend."""
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    state = sqlstate_of(exc)
    return state is not None and (state.startswith("23") or state.startswith("22"))


def wait_no_pg_advisory_locks(spec: ProviderBackendSpec, *, timeout: float = 5.0) -> None:
    """Wait briefly for PG backend EOF cleanup to release session advisory locks after ``os._exit``."""
    if spec.kind != "postgresql":
        return
    key_int = advisory_lock_key(spec.schema)
    deadline = time.monotonic() + timeout
    while True:
        conn = _pg_connect(spec)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s)", (key_int,))
                acquired = cur.fetchone()[0]
                if acquired:
                    cur.execute("SELECT pg_advisory_unlock(%s)", (key_int,))
                    return
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            raise TimeoutError("timed out waiting for PostgreSQL advisory lock cleanup")
        time.sleep(0.01)


@contextmanager
def postgres_provider_schema(
    *, apply_migrations: bool = True, target_version: int = 20261214,
) -> Iterator[ProviderBackendSpec]:
    """Create an isolated schema on disposable PG 18 and drop it on exit."""
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        _require_or_skip(f"{DSN_ENV} not set: no disposable PostgreSQL provided")
    try:
        import psycopg  # noqa: PLC0415
    except ImportError:
        _require_or_skip("psycopg is not installed on this host")
    name = f"provider_test_{uuid.uuid4().hex}"
    with psycopg.connect(dsn, autocommit=True) as admin:
        major = int(admin.execute("SHOW server_version_num").fetchone()[0]) // 10000
        if major != 18:
            pytest.fail(f"expected disposable PostgreSQL 18, server major version is {major}")
        admin.execute(f"CREATE SCHEMA {name}")
        try:
            spec = ProviderBackendSpec("postgresql", dsn, name)
            if apply_migrations:
                apply_pg_migrations(lambda: _pg_connect(spec), target_version=target_version)
            yield spec
        finally:
            admin.execute(f"DROP SCHEMA {name} CASCADE")
