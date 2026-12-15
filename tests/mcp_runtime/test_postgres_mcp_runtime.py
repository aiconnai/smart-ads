"""PostgreSQL 18 schema, trigger, least-privilege, rollback, and concurrent swap tests for ``tools/mcp_runtime``."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import os
import threading
from typing import Any
import uuid

import pytest

from smart_ads.contracts import loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.transports.mcp import McpRuntimeContext
from tests._signed_read import PINNA_SCOPE
from tests.mcp_runtime._http_store import LoopbackObjectStoreServer
from tests.mcp_runtime._world import (
    RemoteSignedCampaignWorld,
    build_mcp_query_wire,
    default_runtime_context,
    extract_clicks,
)
from tools.mcp_runtime import (
    AtomicMcpReadService,
    HttpClientRemoteTransport,
    McpHttpServer,
    McpHttpServerConfig,
    POSTGRESQL_POINTER_DIALECT,
    PointerSchemaVerificationError,
    RemoteHttpCellObjectStore,
    ServedPointerError,
    ServedPointerRegressionError,
    ServedPointerTamperError,
    ServedSnapshotPointerStore,
)

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
REQUIRE_ENV = "SMART_ADS_REQUIRE_POSTGRES"


def _require_or_fail(reason: str) -> None:
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def _require_psycopg() -> Any:
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        _require_or_fail(f"{DSN_ENV} not set: no disposable PostgreSQL provided")
    try:
        import psycopg  # noqa: PLC0415 - lazy optional driver, absent on non-PG CI shards
    except ImportError:
        _require_or_fail("psycopg is not installed on this host")
    return dsn, psycopg


@contextmanager
def _pg18_pointer_schema() -> Iterator[tuple[Callable[[], Any], Callable[[], Any], str]]:
    dsn, psycopg = _require_psycopg()
    schema_name = f"mcp_ptr_{uuid.uuid4().hex[:16]}"
    with psycopg.connect(dsn, autocommit=True) as admin:
        major = int(admin.execute("SHOW server_version_num").fetchone()[0]) // 10000
        if major != 18:
            pytest.fail(f"expected disposable PostgreSQL 18, got major={major}")
        admin.execute(f"CREATE SCHEMA {schema_name}")
        try:
            def owner_connect() -> Any:
                return psycopg.connect(dsn, autocommit=True, options=f"-c search_path={schema_name}")

            def admin_connect() -> Any:
                return psycopg.connect(dsn, autocommit=True)

            yield owner_connect, admin_connect, schema_name
        finally:
            admin.execute(f"DROP SCHEMA {schema_name} CASCADE")


class _StaticHeaderResolver:
    def __init__(self, ctx: McpRuntimeContext) -> None:
        self._ctx = ctx

    def resolve(self, headers: Any) -> McpRuntimeContext:
        if headers.get("authorization") != "Bearer pg18-client":
            raise ClosedValidationError("unauthorized")
        return self._ctx


def _http_post_mcp(host: str, port: int, wire: bytes) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(
            "POST",
            "/mcp",
            body=wire,
            headers={"Content-Type": "application/json", "Authorization": "Bearer pg18-client"},
        )
        resp = conn.getresponse()
        return int(resp.status), resp.read()
    finally:
        conn.close()


def test_pg18_schema_triggers_tamper_and_least_privilege_role() -> None:
    _, psycopg = _require_psycopg()
    with _pg18_pointer_schema() as (owner_connect, _admin_connect, schema_name):
        store = ServedSnapshotPointerStore(owner_connect, POSTGRESQL_POINTER_DIALECT)
        assert store.install_schema() is True
        assert store.install_schema() is False
        assert store.verify_pg_schema() == schema_name

        with LoopbackObjectStoreServer() as obj_srv:
            transport = HttpClientRemoteTransport(obj_srv.base_url, allow_insecure_loopback_http=True)
            remote_store = RemoteHttpCellObjectStore(transport)
            world = RemoteSignedCampaignWorld(remote_store)
            ep1 = world.publish_epoch(clicks="10")
            ep2 = world.publish_epoch(clicks="20", previous=ep1)

            invs = {PINNA_SCOPE.key: (ep1.inventory_locator,)}
            store.advance_pointer(
                cell_ref=world.cell_ref,
                served_epoch=1,
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators=invs,
                promoted_at_utc="2026-11-11T03:07:10Z",
            )
            store.advance_pointer(
                cell_ref=world.cell_ref,
                served_epoch=2,
                snapshot_locator=ep2.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:08:10Z",
            )
            assert [h.served_epoch for h in store.list_history(world.cell_ref)] == [1, 2]

            # Owner triggers must block epoch regression, same-epoch update, DELETE, TRUNCATE
            with owner_connect() as raw:
                for bad_sql in (
                    "UPDATE served_snapshot_pointer SET served_epoch = 1, pointer_version = 3 WHERE cell_ref = %s",
                    "UPDATE served_snapshot_pointer SET served_epoch = 2, pointer_version = 3 WHERE cell_ref = %s",
                    "UPDATE served_snapshot_pointer SET served_epoch = 3, pointer_version = 9 WHERE cell_ref = %s",
                    "DELETE FROM served_snapshot_pointer WHERE cell_ref = %s",
                    "UPDATE served_snapshot_history SET promoted_at_utc = 'x' WHERE cell_ref = %s",
                    "DELETE FROM served_snapshot_history WHERE cell_ref = %s",
                ):
                    with pytest.raises(psycopg.Error):
                        raw.execute(bad_sql, (world.cell_ref,))
                with pytest.raises(psycopg.Error):
                    raw.execute("TRUNCATE served_snapshot_history, served_snapshot_pointer")

            # Tamper guard trigger detection vs verify_pg_schema fail-closed
            with owner_connect() as raw:
                raw.execute("ALTER TABLE served_snapshot_pointer DISABLE TRIGGER served_pointer_monotonic_guard")
                with pytest.raises(PointerSchemaVerificationError):
                    store.verify_pg_schema()
                raw.execute("ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_monotonic_guard")
            assert store.verify_pg_schema() == schema_name

            # Least-privilege role: USAGE + SELECT, INSERT, UPDATE on pointer + SELECT, INSERT on history
            role_name = f"mcp_app_{uuid.uuid4().hex[:10]}"
            with owner_connect() as raw:
                raw.execute(f"CREATE ROLE {role_name} LOGIN")
                raw.execute(f"GRANT USAGE ON SCHEMA {schema_name} TO {role_name}")
                raw.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {schema_name}.served_snapshot_pointer TO {role_name}")
                raw.execute(f"GRANT SELECT, INSERT ON TABLE {schema_name}.served_snapshot_history TO {role_name}")
            try:
                dsn = os.environ[DSN_ENV]
                app_store = ServedSnapshotPointerStore(
                    lambda: psycopg.connect(dsn, autocommit=True, options=f"-c search_path={schema_name}", user=role_name),
                    POSTGRESQL_POINTER_DIALECT,
                )
                ep3 = world.publish_epoch(clicks="30", previous=ep2)
                p3 = app_store.advance_pointer(
                    cell_ref=world.cell_ref,
                    served_epoch=3,
                    snapshot_locator=ep3.snapshot_locator,
                    registry_locator=world.reg_loc,
                    scope_inventory_locators={PINNA_SCOPE.key: (ep3.inventory_locator,)},
                    promoted_at_utc="2026-11-11T03:09:10Z",
                )
                assert p3.served_epoch == 3
                assert app_store.read_pointer(world.cell_ref) == p3

                # Tamper check under disabled trigger proves read_pointer fails closed
                with owner_connect() as raw:
                    raw.execute("ALTER TABLE served_snapshot_pointer DISABLE TRIGGER served_pointer_monotonic_guard")
                    raw.execute(
                        "UPDATE served_snapshot_pointer SET snapshot_digest = %s WHERE cell_ref = %s",
                        ("sha256:" + "0" * 64, world.cell_ref),
                    )
                    raw.execute("ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_monotonic_guard")
                with pytest.raises(ServedPointerTamperError):
                    app_store.read_pointer(world.cell_ref)
            finally:
                with owner_connect() as raw:
                    raw.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema_name} FROM {role_name}")
                    raw.execute(f"REVOKE ALL ON SCHEMA {schema_name} FROM {role_name}")
                    raw.execute(f"DROP ROLE {role_name}")


def test_pg18_concurrent_readers_follower_sync_and_rollback_detection() -> None:
    _require_psycopg()
    with _pg18_pointer_schema() as (owner_connect, _admin_connect, _schema_name):
        writer_ptr = ServedSnapshotPointerStore(owner_connect, POSTGRESQL_POINTER_DIALECT)
        follower_ptr = ServedSnapshotPointerStore(owner_connect, POSTGRESQL_POINTER_DIALECT)
        writer_ptr.install_schema()

        with LoopbackObjectStoreServer() as obj_srv:
            transport = HttpClientRemoteTransport(obj_srv.base_url, allow_insecure_loopback_http=True)
            rw_store = RemoteHttpCellObjectStore(transport)
            ro_store = RemoteHttpCellObjectStore(transport, read_only=True)
            world = RemoteSignedCampaignWorld(rw_store)

            ep1 = world.publish_epoch(clicks="12")
            ep2 = world.publish_epoch(clicks="18", previous=ep1)
            ep3 = world.publish_epoch(clicks="27", previous=ep2)

            writer_svc = AtomicMcpReadService(
                world.cell_ref,
                writer_ptr,
                rw_store,
                parquet_codec=world.codec,
                signature_verifier=world.verifier,
                require_signed=True,
            )
            follower_svc = AtomicMcpReadService(
                world.cell_ref,
                follower_ptr,
                ro_store,
                parquet_codec=world.codec,
                signature_verifier=world.verifier,
                require_signed=True,
            )

            writer_svc.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:07:10Z",
            )
            with owner_connect() as raw:
                ep1_row = raw.execute(
                    "SELECT served_epoch, snapshot_locator_json, snapshot_digest, registry_locator_json, "
                    "registry_digest, inventories_json, inventories_digest, pointer_version, pointer_digest, "
                    "promoted_at_utc FROM served_snapshot_pointer WHERE cell_ref = %s",
                    (world.cell_ref,),
                ).fetchone()
            assert ep1_row is not None
            follower_svc.sync_from_pointer()

            wire = build_mcp_query_wire()
            resolver = _StaticHeaderResolver(default_runtime_context())
            with McpHttpServer(follower_svc, resolver, config=McpHttpServerConfig()) as srv:
                host, port = srv.server_address
                stop_flag = threading.Event()
                errors: list[BaseException] = []
                observed: list[str] = []
                obs_lock = threading.Lock()

                def _reader() -> None:
                    local: list[str] = []
                    prev_val = 0
                    try:
                        while not stop_flag.is_set() or len(local) < 10:
                            status, resp = _http_post_mcp(host, port, wire)
                            if status != 200:
                                raise AssertionError(f"HTTP {status}")
                            clicks = extract_clicks(loads_strict_json(resp))
                            if clicks not in {"12", "18", "27"}:
                                raise AssertionError(f"torn clicks {clicks}")
                            if int(clicks) < prev_val:
                                raise AssertionError("regression")
                            prev_val = int(clicks)
                            local.append(clicks)
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)
                    with obs_lock:
                        observed.extend(local)

                with ThreadPoolExecutor(max_workers=4) as pool:
                    futs = [pool.submit(_reader) for _ in range(4)]
                    writer_svc.promote_snapshot(
                        snapshot_locator=ep2.snapshot_locator,
                        registry_locator=world.reg_loc,
                        scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                        promoted_at_utc="2026-11-11T03:08:10Z",
                    )
                    follower_svc.sync_from_pointer()
                    writer_svc.promote_snapshot(
                        snapshot_locator=ep3.snapshot_locator,
                        registry_locator=world.reg_loc,
                        scope_inventory_locators={PINNA_SCOPE.key: (ep3.inventory_locator,)},
                        promoted_at_utc="2026-11-11T03:09:10Z",
                    )
                    follower_svc.sync_from_pointer()
                    stop_flag.set()
                    for f in futs:
                        f.result()

                assert not errors
                assert "27" in observed

                # Simulated PITR rollback restoring valid Epoch 1 row: follower MUST reject epoch regression!
                with owner_connect() as raw:
                    raw.execute("ALTER TABLE served_snapshot_pointer DISABLE TRIGGER served_pointer_monotonic_guard")
                    raw.execute(
                        "UPDATE served_snapshot_pointer SET served_epoch = %s, snapshot_locator_json = %s, "
                        "snapshot_digest = %s, registry_locator_json = %s, registry_digest = %s, "
                        "inventories_json = %s, inventories_digest = %s, pointer_version = %s, "
                        "pointer_digest = %s, promoted_at_utc = %s WHERE cell_ref = %s",
                        (*ep1_row, world.cell_ref),
                    )
                    raw.execute("ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_monotonic_guard")
                with pytest.raises(ServedPointerRegressionError):
                    follower_svc.sync_from_pointer()


def test_pg18_connection_errors_never_echo_dsn_secrets() -> None:
    secret_dsn = "postgresql://operator:topsecretpassword@db.internal:5432/prod_db"

    def _failing_connect() -> Any:
        raise RuntimeError(f"connection failed for {secret_dsn}")

    store = ServedSnapshotPointerStore(_failing_connect, POSTGRESQL_POINTER_DIALECT)
    with pytest.raises(ServedPointerError) as exc_info:
        store.read_pointer("cell:ibvi-primary")
    msg = str(exc_info.value)
    assert "topsecretpassword" not in msg
    assert "db.internal" not in msg
