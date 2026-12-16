from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
from typing import Any
import uuid

import pytest

from tests.runtime_host.test_tigris_store import tigris
from tools.runtime_host.ledger_exporter import LogicalBackup
from tools.runtime_host.pg_direct import DirectPostgresError, Profile, build_connection_factory, validate_dsn
from tools.runtime_host.tigris_store import S3Credentials
from tools.runtime_ops.ledger_events import export_ledger_events


@pytest.mark.parametrize("dsn", [
    "postgresql://demo:p%40ss%20phrase@db.example.test:5433/catalog?sslmode=verify-full",
    "postgres://demo@db.example.test/catalog?sslmode=require",
    "postgres://demo@db.example.test/catalog?sslmode=require&channel_binding=require",
    "postgres://demo@db.example.test/catalog?sslmode=verify-full&channel_binding=require",
    "postgresql:///catalog?host=db.example.test&sslmode=verify-ca",
    r"host=db.example.test dbname='name with spaces' user=demo password='a\'b\\c' sslmode=require",
    "host=192.0.2.1 hostaddr=192.0.2.1 sslmode=require target_session_attrs=primary",
    "postgresql://[2001:db8::1]:5433/catalog?sslmode=require",
    "host=db.example.test",
])
def test_direct_dsn_forms(dsn: str) -> None:
    validate_dsn(dsn)


@pytest.mark.parametrize("dsn", [
    "postgresql://user:synthetic-password@ep-blue-pooler.us-east-2.aws.neon.tech/catalog",
    "postgres://direct.example/catalog?host=ep%2Dpooler.neon.tech",
    "postgresql://%65p%2Dpooler.example/catalog",
    "postgresql://127.0.0.1,ep-pooler.neon.tech/catalog",
    "postgresql://first.example:5432,second.example:5432/catalog",
    "postgresql://db.example/catalog?sslmode=require&sslmode=disable",
    "postgresql://db.example/catalog?channel_binding=disable",
    "postgresql://db.example/catalog?channel_binding=prefer",
    "postgresql://127.0.0.1/catalog?sslmode=disable&channel_binding=require",
    "postgresql:///catalog?host=one%2Ctwo",
    "postgresql:///catalog",
    "postgresql://user:secret@db.example/catalog?sslmode=disable",
    "host=db.example hostaddr=bad-pooler.neon.tech",
    "host=db.example hostaddr=127.0.0.1,ep-pooler.neon.tech",
    "host=pooler.example.neon.tech",
    "host=first.example,second.example",
    "host=first.example host=second.example",
    "host=db.example hostaddr=127.0.0.1",
    "host=127.0.0.1 hostaddr=192.0.2.8 sslmode=disable",
    "host=db.example sslmode=allow",
    "host=db.example sslmode=prefer",
    "host=db.example target_session_attrs=any",
    "host=db.example target_session_attrs=prefer-standby",
    "host=db.example target_session_attrs=standby",
    "host=db.example options='-c statement_timeout=0'",
    "service=demo sslmode=verify-full",
    "host=db.example port=5432,5433",
    "host=db.example password='unterminated",
    "postgres://db.example/db?password=invalid%0",
    "postgres://db.example/db?password=invalid%00",
    "postgres://db.example/db#private",
    "postgres://localhost.evil.test/db?sslmode=disable",
    "postgres://localhost/db?sslmode=unknown",
    "host=/tmp/postgres,/tmp/second sslmode=disable",
])
def test_unsafe_dsn_rejected_before_driver_and_redacted(dsn: str) -> None:
    def uncalled(**_: object) -> Any:
        pytest.fail("driver called for invalid DSN")

    with pytest.raises(DirectPostgresError) as error:
        build_connection_factory(dsn, profile=Profile.LEDGER, connect=uncalled, allow_insecure_loopback_for_tests=True)
    assert str(error.value) == "postgres: invalid direct connection configuration"
    assert error.value.__context__ is None


@pytest.mark.parametrize("dsn", [
    "host=127.0.0.1 sslmode=disable", "postgres://localhost/demo?sslmode=prefer",
    "host=/tmp/test-pg sslmode=allow", "postgresql://%2Ftmp%2Ftest-pg/demo",
    "postgresql://[::1]/demo?sslmode=disable",
])
def test_insecure_loopback_requires_opt_in(dsn: str) -> None:
    with pytest.raises(DirectPostgresError):
        validate_dsn(dsn)
    validate_dsn(dsn, allow_insecure_loopback_for_tests=True)


class Connection:
    def __init__(self, autocommit: bool, row: object) -> None:
        self.autocommit, self.row = autocommit, row
        self.closed = self.rolled_back = False
        self.statements: list[str] = []

    @contextmanager
    def cursor(self):
        yield self

    def execute(self, query: str) -> None:
        self.statements.append(query)

    def fetchone(self) -> object:
        return self.row

    def rollback(self) -> None:
        self.rolled_back = True

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(("profile", "autocommit"), [(Profile.D4, False), (Profile.LEDGER, True)])
def test_independent_connections_and_session_limits(profile: Profile, autocommit: bool) -> None:
    calls = []

    def connect(**settings):
        calls.append(settings)
        return Connection(settings["autocommit"], (False,))

    factory = build_connection_factory(
        "postgresql://demo:synthetic%2Bpassword@db.example/db?sslmode=require&connect_timeout=3&channel_binding=require",
        profile=profile, connect=connect, lock_timeout_ms=50, statement_timeout_ms=500,
    )
    first, second = factory(), factory()
    assert first is not second
    assert first.autocommit is autocommit
    assert first.statements == ["SELECT pg_catalog.pg_is_in_recovery()"]
    assert first.rolled_back is (not autocommit)
    assert calls[0]["options"] == "-c lock_timeout=50 -c statement_timeout=500"
    assert calls[0]["connect_timeout"] == 3
    assert calls[0]["password"] == "synthetic+password"
    assert calls[0]["target_session_attrs"] == "primary"
    assert calls[0]["gssencmode"] == "disable"
    assert calls[0]["channel_binding"] == "require"
    assert "synthetic+password" not in repr(factory)


@pytest.mark.parametrize("row", [(True,), None, (0,), ("false",), (False, False)])
def test_replica_or_malformed_probe_closes_connection(row: object) -> None:
    conn = Connection(True, row)
    factory = build_connection_factory("host=db.example", profile=Profile.LEDGER, connect=lambda **_: conn)
    with pytest.raises(DirectPostgresError, match="primary verification failed"):
        factory()
    assert conn.closed


def test_explicit_primary_opt_out():
    conn = Connection(True, (True,))

    def connect(**settings):
        assert settings["target_session_attrs"] == "any"
        return conn

    factory = build_connection_factory("host=db.example", profile=Profile.LEDGER, connect=connect, verify_primary=False)
    assert factory() is conn
    assert not conn.statements


def test_driver_exception_is_fully_redacted() -> None:
    def fail(**_: object):
        raise RuntimeError("postgresql://example:demo-secret@db.example/db?password=synthetic")

    factory = build_connection_factory("host=db.example", profile=Profile.LEDGER, connect=fail)
    with pytest.raises(DirectPostgresError) as error:
        factory()
    assert str(error.value) == "postgres: direct connection or primary verification failed"
    assert error.value.__context__ is None


def test_ambient_service_rejected_before_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PGSERVICE", "synthetic-service-must-not-be-read")

    def uncalled(**_settings):
        pytest.fail("driver called with an ambient service")

    factory = build_connection_factory("host=db.example", profile=Profile.LEDGER, connect=uncalled)
    with pytest.raises(DirectPostgresError, match="^postgres: ambient service configuration forbidden$"):
        factory()


def _postgres_unavailable(reason: str) -> None:
    if os.environ.get("SMART_ADS_REQUIRE_POSTGRES") == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def test_required_postgres_fails_instead_of_skipping(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SMART_ADS_REQUIRE_POSTGRES", "1")
    with pytest.raises(pytest.fail.Exception, match="disposable server unavailable"):
        _postgres_unavailable("disposable server unavailable")
    monkeypatch.delenv("SMART_ADS_REQUIRE_POSTGRES")
    with pytest.raises(pytest.skip.Exception, match="disposable server unavailable"):
        _postgres_unavailable("disposable server unavailable")


def test_pg18_profiles_and_readonly_export(monkeypatch: pytest.MonkeyPatch, tigris) -> None:
    dsn = os.environ.get("SMART_ADS_TEST_POSTGRES_DSN")
    if not dsn:
        _postgres_unavailable("disposable PostgreSQL 18 DSN unavailable")
    try:
        import psycopg
    except ImportError:
        _postgres_unavailable("psycopg unavailable")
    from psycopg import sql
    from tools.runtime_ops.ledger_events import append_ledger_event, install_ledger_event_schema

    monkeypatch.setenv("PGHOSTADDR", "192.0.2.15")
    monkeypatch.delenv("PGSERVICE", raising=False)
    monkeypatch.setenv("PGOPTIONS", "-c statement_timeout=0")
    kwargs = {"connect": psycopg.connect, "verify_primary": True, "allow_insecure_loopback_for_tests": True}
    d4 = build_connection_factory(dsn, profile=Profile.D4, **kwargs)
    ledger = build_connection_factory(dsn, profile=Profile.LEDGER, **kwargs)
    with d4() as conn:
        assert 180000 <= conn.info.server_version < 190000
        assert conn.autocommit is False
        assert conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
        assert conn.execute("SHOW lock_timeout").fetchone() == ("5s",)
    with ledger() as conn:
        assert conn.autocommit is True
        assert conn.execute("SHOW statement_timeout").fetchone() == ("30s",)
        schema = sql.Identifier("runtime_host_test_" + uuid.uuid4().hex)
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(schema))

    @contextmanager
    def cleanup():
        try:
            yield
        finally:
            with ledger() as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))

    def connect_for_export():
        conn = ledger()
        conn.execute(sql.SQL("SET search_path = {}").format(schema))
        return conn

    with cleanup():
        install_ledger_event_schema(connect_for_export)
        assert export_ledger_events(connect_for_export) == ()
        event = append_ledger_event(
            connect_for_export, runtime_kind="catalog", event_type="catalog_cut_committed",
            entity_ref="cut:runtime-host-fixture", recorded_at_utc="2026-12-15T12:00:00Z",
        )
        assert export_ledger_events(connect_for_export) == (event,)
        assert export_ledger_events(connect_for_export, after_seq=event.event_seq) == ()
        if pg_dump := os.environ.get("SMART_ADS_TEST_PG_DUMP"):
            from dataclasses import replace

            _, config, build = tigris
            backup = build(replace(config, bucket="backup-bucket", credentials=S3Credentials("backup_access", "backup_signing_key")))
            receipt = LogicalBackup(
                dsn=dsn, primary_store=build(), backup_store=backup, pg_dump=pg_dump,
                allow_insecure_loopback_for_tests=True,
            ).export_once()
            archive = b"".join(receipt.read_chunks(backup))
            result = subprocess.run(
                [str(Path(pg_dump).with_name("pg_restore")), "--list"], input=archive, capture_output=True,
                check=True, timeout=30,
            )
            assert b"runtime_host_test_" in result.stdout and b"ledger_event" in result.stdout
