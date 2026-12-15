"""End-to-end atomic swap, stateless sync, and live HTTP server tests over remote object storage."""
from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
import http.client
from pathlib import Path
import sqlite3
import threading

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
    query_via_handler,
)
from tools.mcp_runtime import (
    AtomicMcpReadService,
    HttpClientRemoteTransport,
    McpHttpServer,
    McpHttpServerConfig,
    RemoteHttpCellObjectStore,
    SQLITE_POINTER_DIALECT,
    ServedPointerRegressionError,
    ServedPointerTamperError,
    ServedSnapshotPointerStore,
    sqlite_pointer_connection_factory,
)


class _StaticHeaderResolver:
    def __init__(self, ctx: McpRuntimeContext, *, required_header: str = "Bearer local-client") -> None:
        self._ctx = ctx
        self._required = required_header

    def resolve(self, headers: Mapping[str, str]) -> McpRuntimeContext:
        if headers.get("authorization") != self._required:
            raise ClosedValidationError("unauthorized client secret")
        return self._ctx


def _http_call(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return int(resp.status), resp.read()
    finally:
        conn.close()


def test_atomic_swap_promotes_monotonically_fails_closed_on_candidate_error_and_serves_zero_io(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "served_pointer.sqlite3"
    pointer_store = ServedSnapshotPointerStore(sqlite_pointer_connection_factory(db_path), SQLITE_POINTER_DIALECT)
    pointer_store.install_schema()

    with LoopbackObjectStoreServer() as obj_srv:
        transport = HttpClientRemoteTransport(obj_srv.base_url, allow_insecure_loopback_http=True)
        remote_store = RemoteHttpCellObjectStore(transport)
        world = RemoteSignedCampaignWorld(remote_store)
        service = AtomicMcpReadService(
            world.cell_ref,
            pointer_store,
            remote_store,
            parquet_codec=world.codec,
            signature_verifier=world.verifier,
            require_signed=True,
        )
        assert service.status_snapshot().ready is False
        cold_outcome = query_via_handler(service)
        assert loads_strict_json(cold_outcome.wire_bytes)["error"]["code"] == -32603
        assert cold_outcome.admitted_request is not None
        with pytest.raises(ClosedValidationError, match="no verified snapshot active"):
            service.handle(cold_outcome.admitted_request)

        ep1 = world.publish_epoch(clicks="12")
        p1 = service.promote_snapshot(
            snapshot_locator=ep1.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:07:10Z",
        )
        assert p1.served_epoch == 1
        assert p1.pointer_version == 1

        # After promotion, MCP queries perform ZERO remote object-store HTTP calls.
        req_count_before = len(obj_srv.state.requests)
        out1 = query_via_handler(service)
        assert len(obj_srv.state.requests) == req_count_before
        assert extract_clicks(loads_strict_json(out1.wire_bytes)) == "12"

        ep2 = world.publish_epoch(clicks="18", previous=ep1)
        # Missing object during candidate build must fail promotion while keeping Epoch 1 live.
        snap2_hex = ep2.snapshot_locator.content_digest.split(":", 1)[1]
        obj_srv.state.force_status[("GET", f"/objects/sha256/{snap2_hex[:2]}/{snap2_hex}")] = 500
        with pytest.raises(ClosedValidationError):
            service.promote_snapshot(
                snapshot_locator=ep2.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:08:10Z",
            )
        obj_srv.state.force_status.clear()
        assert service.status_snapshot().active_served_epoch == 1
        assert extract_clicks(loads_strict_json(query_via_handler(service).wire_bytes)) == "12"

        # Promote Epoch 2 and verify Epoch 1 regression and same-epoch fork are blocked.
        p2 = service.promote_snapshot(
            snapshot_locator=ep2.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:08:10Z",
        )
        assert p2.served_epoch == 2
        assert p2.pointer_version == 2
        assert extract_clicks(loads_strict_json(query_via_handler(service).wire_bytes)) == "18"

        # Same content replay is idempotent
        assert pointer_store.advance_pointer(
            cell_ref=world.cell_ref,
            served_epoch=2,
            snapshot_locator=ep2.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:08:10Z",
        ) == p2

        # Regression to Epoch 1 fails closed
        with pytest.raises(ServedPointerRegressionError):
            service.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:09:00Z",
            )

        # Same-epoch fork with different inventory fails closed
        with pytest.raises(ServedPointerRegressionError):
            pointer_store.advance_pointer(
                cell_ref=world.cell_ref,
                served_epoch=2,
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:09:00Z",
            )

        # Stateless second instance with read-only remote store syncs to Epoch 2 without shared local disk.
        ro_store = RemoteHttpCellObjectStore(transport, read_only=True)
        follower = AtomicMcpReadService(
            world.cell_ref,
            pointer_store,
            ro_store,
            parquet_codec=world.codec,
            signature_verifier=world.verifier,
            require_signed=True,
        )
        synced = follower.sync_from_pointer()
        assert synced == p2
        assert extract_clicks(loads_strict_json(query_via_handler(follower).wire_bytes)) == "18"

        # SQLite trigger itself blocks raw same-epoch UPDATE; simulate raw DB corruption via dropped trigger.
        with sqlite3.connect(db_path) as raw_conn:
            with pytest.raises(sqlite3.IntegrityError, match="served_pointer_monotonic_guard"):
                raw_conn.execute(
                    "UPDATE served_snapshot_pointer SET pointer_digest = ? WHERE cell_ref = ?",
                    ("sha256:" + "0" * 64, world.cell_ref),
                )
            trig_sql = raw_conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='served_pointer_monotonic_guard'"
            ).fetchone()[0]
            raw_conn.execute("DROP TRIGGER served_pointer_monotonic_guard")
            raw_conn.execute(
                "UPDATE served_snapshot_pointer SET pointer_digest = ? WHERE cell_ref = ?",
                ("sha256:" + "0" * 64, world.cell_ref),
            )
            raw_conn.execute(trig_sql)
            raw_conn.commit()
        with pytest.raises(ServedPointerTamperError):
            pointer_store.read_pointer(world.cell_ref)


def test_live_http_server_concurrent_queries_and_swaps_produce_zero_torn_reads(tmp_path: Path) -> None:
    db_path = tmp_path / "served_concurrent.sqlite3"
    pointer_store = ServedSnapshotPointerStore(sqlite_pointer_connection_factory(db_path), SQLITE_POINTER_DIALECT)
    pointer_store.install_schema()

    with LoopbackObjectStoreServer() as obj_srv:
        transport = HttpClientRemoteTransport(obj_srv.base_url, allow_insecure_loopback_http=True)
        remote_store = RemoteHttpCellObjectStore(transport)
        world = RemoteSignedCampaignWorld(remote_store)
        service = AtomicMcpReadService(
            world.cell_ref,
            pointer_store,
            remote_store,
            parquet_codec=world.codec,
            signature_verifier=world.verifier,
            require_signed=True,
        )
        resolver = _StaticHeaderResolver(default_runtime_context())
        ep1 = world.publish_epoch(clicks="12")
        ep2 = world.publish_epoch(clicks="18", previous=ep1)
        ep3 = world.publish_epoch(clicks="27", previous=ep2)

        with McpHttpServer(service, resolver, config=McpHttpServerConfig()) as srv:
            host, port = srv.server_address
            # Cold start before any snapshot promoted: /healthz -> 503, /mcp -> closed -32603
            st_h0, body_h0 = _http_call(host, port, "GET", "/healthz")
            assert st_h0 == 503
            assert loads_strict_json(body_h0)["ready"] is False

            # Framing and auth boundaries
            assert _http_call(host, port, "GET", "/unknown")[0] == 404
            assert _http_call(host, port, "PUT", "/mcp")[0] == 405
            assert _http_call(host, port, "POST", "/mcp", headers={"Content-Type": "text/plain"}, body=b"{}")[0] == 415
            assert _http_call(
                host,
                port,
                "POST",
                "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer wrong"},
                body=build_mcp_query_wire(),
            )[0] == 403
            assert _http_call(
                host,
                port,
                "POST",
                "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                body=b"x" * 70_000,
            )[0] == 413

            service.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:07:10Z",
            )
            st_h1, body_h1 = _http_call(host, port, "GET", "/healthz")
            assert st_h1 == 200
            h1_doc = loads_strict_json(body_h1)
            assert h1_doc["active_served_epoch"] == 1
            assert h1_doc["effect_authorized"] is False

            # Concurrent readers over live HTTP while writer promotes Epoch 2 then Epoch 3.
            wire = build_mcp_query_wire()
            stop_flag = threading.Event()
            seen_clicks: list[str] = []
            seen_lock = threading.Lock()
            errors: list[BaseException] = []

            def _reader_loop() -> None:
                local_seen: list[str] = []
                last_clicks = 0
                try:
                    while not stop_flag.is_set() or len(local_seen) < 12:
                        status, resp_bytes = _http_call(
                            host,
                            port,
                            "POST",
                            "/mcp",
                            headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                            body=wire,
                        )
                        if status != 200:
                            raise AssertionError(f"unexpected HTTP status {status}")
                        doc = loads_strict_json(resp_bytes)
                        clicks = extract_clicks(doc)
                        if clicks not in {"12", "18", "27"}:
                            raise AssertionError(f"torn/unexpected clicks {clicks!r}")
                        num = int(clicks)
                        if num < last_clicks:
                            raise AssertionError(f"monotonic regression observed: {num} < {last_clicks}")
                        last_clicks = num
                        local_seen.append(clicks)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)
                with seen_lock:
                    seen_clicks.extend(local_seen)

            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(_reader_loop) for _ in range(6)]
                service.promote_snapshot(
                    snapshot_locator=ep2.snapshot_locator,
                    registry_locator=world.reg_loc,
                    scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                    promoted_at_utc="2026-11-11T03:08:10Z",
                )
                service.promote_snapshot(
                    snapshot_locator=ep3.snapshot_locator,
                    registry_locator=world.reg_loc,
                    scope_inventory_locators={PINNA_SCOPE.key: (ep3.inventory_locator,)},
                    promoted_at_utc="2026-11-11T03:09:10Z",
                )
                stop_flag.set()
                for fut in futures:
                    fut.result()

            assert not errors
            assert set(seen_clicks) <= {"12", "18", "27"}
            assert "27" in seen_clicks
            st_final, body_final = _http_call(host, port, "GET", "/healthz")
            assert st_final == 200
            assert loads_strict_json(body_final)["active_served_epoch"] == 3
