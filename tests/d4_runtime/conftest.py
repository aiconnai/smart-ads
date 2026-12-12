"""Opt-in real-PostgreSQL support. Nothing here runs unless SMART_ADS_TEST_POSTGRES_DSN is set.

The DSN must point at a DISPOSABLE database (never production). The fixture drops and
recreates the `smart_ads_d4` schema, but refuses to touch a schema that this suite did not
create (it carries a marker comment). The DSN and any credentials are never printed.
"""
from __future__ import annotations

import os
from typing import Any

import pytest

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
TEST_SCHEMA_COMMENT = "smart_ads_d4 DISPOSABLE TEST FIXTURE"
ROLES = ("smart_ads_d4_runtime", "smart_ads_d4_admin", "smart_ads_d4_owner")


class PgEnv:
    """Connection helper bound to one disposable database."""

    def __init__(self, psycopg: Any, dsn: str) -> None:
        self.psycopg, self.dsn = psycopg, dsn

    def connect(self, role: str | None = None, dsn: str | None = None) -> Any:
        """New non-autocommit connection; `role` (a fixed constant) is applied with SET ROLE."""
        conn = self.psycopg.connect(dsn or self.dsn)
        if role is not None:
            if role not in ROLES:
                raise ValueError("unknown role")
            with conn.cursor() as cur:
                cur.execute(f"SET ROLE {role}")
            conn.commit()
        return conn

    def scalar(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
            conn.commit()
            return None if row is None else row[0]
        finally:
            conn.close()

    def row(self, sql: str) -> tuple[Any, ...]:
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                result = cur.fetchone()
            conn.commit()
            return tuple(result)
        finally:
            conn.close()

    def floor_row(self) -> tuple[Any, ...]:
        return self.row(
            "SELECT floor_epoch, floor_head_digest, floor_seq, key_head_epoch "
            "FROM smart_ads_d4.installation"
        )


@pytest.fixture(scope="session")
def pg_dsn() -> str:
    dsn = os.environ.get(DSN_ENV)
    if os.environ.get("SMART_ADS_REQUIRE_POSTGRES") == "1":
        if not dsn:
            pytest.fail("required PostgreSQL instance missing")
        import psycopg  # required even if the optional module was skipped
        return dsn
    if not dsn:
        pytest.skip(f"{DSN_ENV} not set: real PostgreSQL tests are opt-in")
    pytest.importorskip("psycopg", reason="psycopg (v3) is required for the real PostgreSQL tests")
    return dsn


@pytest.fixture
def pg(pg_dsn: str) -> PgEnv:
    """Fresh `smart_ads_d4` schema (and roles) in the disposable database for each test."""
    import psycopg  # noqa: PLC0415 - optional dependency, imported only when opted in
    from tools.d4_runtime import admin  # noqa: PLC0415

    env = PgEnv(psycopg, pg_dsn)
    confirmed = os.environ.get("SMART_ADS_TEST_PG_CONFIRM_DB", "")
    if not confirmed.startswith("smart_ads_test_") or env.scalar("SELECT current_database()") != confirmed:
        pytest.fail("D4 tests require confirmation of a disposable smart_ads_test_* database")
    if int(env.scalar("SHOW server_version_num")) < 160000:
        pytest.fail("PostgreSQL 16 or newer is required")
    comment = env.scalar(
        "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = 'smart_ads_d4'"
    )
    exists = env.scalar("SELECT count(*) FROM pg_namespace WHERE nspname = 'smart_ads_d4'")
    if exists and comment != TEST_SCHEMA_COMMENT:
        pytest.fail("refusing to drop a smart_ads_d4 schema that this test suite did not create")
    conn = env.connect()
    try:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA IF EXISTS smart_ads_d4 CASCADE")
        conn.commit()
        admin.apply_schema(conn, include_roles=True, redact_errors=False)
        with conn.cursor() as cur:
            cur.execute(f"COMMENT ON SCHEMA smart_ads_d4 IS '{TEST_SCHEMA_COMMENT}'")
        conn.commit()
    finally:
        conn.close()
    return env
