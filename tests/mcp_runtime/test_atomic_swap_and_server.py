"""End-to-end atomic swap, stateless sync, and live HTTP server tests over remote object storage."""
from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
from pathlib import Path
import select
import socket
import sqlite3
import threading
import time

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
    extract_epoch_bundle,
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


def _raw_tcp_exchange(host: str, port: int, payload: bytes) -> bytes:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            part = sock.recv(4096)
            if not part:
                return b"".join(chunks)
            chunks.append(part)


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
        with pytest.raises(ClosedValidationError, match="findings_entries or summary_report_entries"):
            service.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:07:10Z",
                findings_entries=("dummy",),
            )
        p1 = service.promote_snapshot(
            snapshot_locator=ep1.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:07:10Z",
        )
        assert p1.served_epoch == 1
        assert p1.pointer_version == 1

        req_count_before = len(obj_srv.state.requests)
        out1 = query_via_handler(service)
        assert len(obj_srv.state.requests) == req_count_before
        assert extract_clicks(loads_strict_json(out1.wire_bytes)) == "12"

        ep2 = world.publish_epoch(clicks="18", previous=ep1)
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
        assert pointer_store.read_pointer(world.cell_ref) == p1
        assert extract_clicks(loads_strict_json(query_via_handler(service).wire_bytes)) == "12"

        p2 = service.promote_snapshot(
            snapshot_locator=ep2.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:08:10Z",
        )
        assert p2.served_epoch == 2
        assert p2.pointer_version == 2
        assert [h.served_epoch for h in pointer_store.list_history(world.cell_ref)] == [1, 2]

        # Idempotent replay
        assert pointer_store.advance_pointer(
            cell_ref=world.cell_ref,
            served_epoch=2,
            snapshot_locator=ep2.snapshot_locator,
            registry_locator=world.reg_loc,
            scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
            promoted_at_utc="2026-11-11T03:08:10Z",
        ) == p2

        # Regression and same-epoch fork rejected at both service and DB layers
        with pytest.raises(ServedPointerRegressionError):
            service.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:09:00Z",
            )
        with pytest.raises(ServedPointerRegressionError):
            pointer_store.advance_pointer(
                cell_ref=world.cell_ref,
                served_epoch=1,
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:09:00Z",
            )
        with pytest.raises(ServedPointerRegressionError):
            pointer_store.advance_pointer(
                cell_ref=world.cell_ref,
                served_epoch=2,
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep2.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:09:00Z",
            )

        # Stateless second instance with read-only remote store syncs to Epoch 2 cleanly.
        ro_store = RemoteHttpCellObjectStore(transport, read_only=True)
        follower = AtomicMcpReadService(
            world.cell_ref,
            pointer_store,
            ro_store,
            parquet_codec=world.codec,
            signature_verifier=world.verifier,
            require_signed=True,
        )
        assert follower.sync_from_pointer() == p2
        assert extract_clicks(loads_strict_json(query_via_handler(follower).wire_bytes)) == "18"

        # Explicit close guarantees zero ResourceWarning under -W error
        with closing(sqlite3.connect(db_path)) as raw_conn:
            with pytest.raises(sqlite3.IntegrityError, match="served_pointer_monotonic_guard"):
                raw_conn.execute(
                    "UPDATE served_snapshot_pointer SET pointer_digest = ? WHERE cell_ref = ?",
                    ("sha256:" + "0" * 64, world.cell_ref),
                )
            with pytest.raises(sqlite3.IntegrityError, match="served_pointer_delete_forbidden"):
                raw_conn.execute("DELETE FROM served_snapshot_pointer WHERE cell_ref = ?", (world.cell_ref,))
            with pytest.raises(sqlite3.IntegrityError, match="served_history_is_append_only"):
                raw_conn.execute("DELETE FROM served_snapshot_history WHERE cell_ref = ?", (world.cell_ref,))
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


def test_live_http_server_framing_slowloris_shutdown_and_concurrent_zero_torn_reads(tmp_path: Path) -> None:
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

        # shutdown() before start_in_background() must never deadlock
        unstarted = McpHttpServer(service, resolver, config=McpHttpServerConfig())
        unstarted.shutdown()

        ep1 = world.publish_epoch(clicks="12")
        ep2 = world.publish_epoch(clicks="18", previous=ep1)
        ep3 = world.publish_epoch(clicks="27", previous=ep2)
        expected_bundles = {
            "12": (ep1.snapshot.snapshot_digest, ep1.snapshot_locator.object_ref, {"metric:clicks_v1": "12", "metric:impressions_v1": "200", "metric:spend_v1": "5000"}),
            "18": (ep2.snapshot.snapshot_digest, ep2.snapshot_locator.object_ref, {"metric:clicks_v1": "18", "metric:impressions_v1": "200", "metric:spend_v1": "5000"}),
            "27": (ep3.snapshot.snapshot_digest, ep3.snapshot_locator.object_ref, {"metric:clicks_v1": "27", "metric:impressions_v1": "200", "metric:spend_v1": "5000"}),
        }

        cfg = McpHttpServerConfig(host="0.0.0.0", read_timeout_seconds=0.35)
        with McpHttpServer(service, resolver, config=cfg) as srv:
            bind_host, port = srv.server_address
            assert bind_host == "0.0.0.0"
            host = "127.0.0.1"
            # Cold start before any snapshot promoted: /healthz -> 503, POST /mcp -> -32603 closed JSON
            st_h0, body_h0 = _http_call(host, port, "GET", "/healthz")
            assert st_h0 == 503
            assert loads_strict_json(body_h0) == {
                "ready": False, "active_served_epoch": None, "effect_authorized": False,
                "runtime_mode": "mcp_runtime_non_production",
            }
            st_cold_mcp, body_cold_mcp = _http_call(
                host,
                port,
                "POST",
                "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                body=build_mcp_query_wire(),
            )
            assert st_cold_mcp == 200
            assert loads_strict_json(body_cold_mcp)["error"]["code"] == -32603

            # Framing, method, and closed JSON error boundaries
            assert _http_call(host, port, "GET", "/unknown")[0] == 404
            assert _http_call(host, port, "HEAD", "/healthz")[0] == 503
            assert _http_call(host, port, "DELETE", "/mcp")[0] == 405
            assert _http_call(host, port, "OPTIONS", "/mcp")[0] == 405
            assert _http_call(host, port, "POST", "/mcp", headers={"Content-Type": "text/plain"}, body=b"{}")[0] == 415
            assert _http_call(
                host, port, "POST", "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer wrong"},
                body=build_mcp_query_wire(),
            )[0] == 403
            assert _http_call(
                host, port, "POST", "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                body=b"x" * 70_000,
            )[0] == 413

            # Raw framing smuggling checks (empty Transfer-Encoding + duplicate Content-Length + malformed request + Slowloris)
            smuggled_te = _raw_tcp_exchange(
                host, port,
                b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: \r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            assert b"400 Bad Request" in smuggled_te and b"chunked_encoding_forbidden" in smuggled_te and b"<html" not in smuggled_te.lower()

            dup_cl = _raw_tcp_exchange(
                host, port,
                b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{}",
            )
            assert b"invalid_content_length" in dup_cl

            bad_line = _raw_tcp_exchange(host, port, b"BADREQUEST\r\n\r\n")
            assert b"application/json" in bad_line and b"<html" not in bad_line.lower()

            # HTTP/0.9 GET still receives HTTP/1.1 status line and closed JSON
            http09_get = _raw_tcp_exchange(host, port, b"GET /healthz\r\n\r\n")
            assert b"HTTP/1.1 503" in http09_get and b'"ready":false' in http09_get

            # Slowloris drip (1 byte per 0.12s < 0.35s) still hits total deadline cleanly
            with socket.create_connection((host, port), timeout=3.0) as slow:
                t_start = time.monotonic()
                slow.sendall(
                    b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                    b"Authorization: Bearer local-client\r\nContent-Length: 50\r\n\r\n{"
                )
                for _ in range(10):
                    readable, _, _ = select.select([slow], [], [], 0.12)
                    if readable:
                        break
                    slow.sendall(b" ")
                elapsed = time.monotonic() - t_start
                assert elapsed < 1.0
                slow_parts: list[bytes] = []
                while True:
                    chunk = slow.recv(4096)
                    if not chunk:
                        break
                    slow_parts.append(chunk)
                slow_resp = b"".join(slow_parts)
                assert b"408" in slow_resp and b"request_timeout" in slow_resp

            service.promote_snapshot(
                snapshot_locator=ep1.snapshot_locator,
                registry_locator=world.reg_loc,
                scope_inventory_locators={PINNA_SCOPE.key: (ep1.inventory_locator,)},
                promoted_at_utc="2026-11-11T03:07:10Z",
            )
            st_h1, body_h1 = _http_call(host, port, "GET", "/healthz")
            assert st_h1 == 200
            assert loads_strict_json(body_h1) == {
                "ready": True, "active_served_epoch": 1, "effect_authorized": False,
                "runtime_mode": "mcp_runtime_non_production",
            }

            # Synchronized concurrent readers over live HTTP while writer promotes Epoch 2 then Epoch 3.
            wire = build_mcp_query_wire()
            ep1_observed = threading.Event()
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
                            host, port, "POST", "/mcp",
                            headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                            body=wire,
                        )
                        if status != 200:
                            raise AssertionError(f"unexpected HTTP status {status}")
                        bundle = extract_epoch_bundle(loads_strict_json(resp_bytes))
                        clicks = bundle[2]["metric:clicks_v1"]
                        if clicks not in expected_bundles or bundle != expected_bundles[clicks]:
                            raise AssertionError(f"torn epoch bundle observed: {bundle!r}")
                        num = int(clicks)
                        if num < last_clicks:
                            raise AssertionError(f"monotonic regression observed: {num} < {last_clicks}")
                        last_clicks = num
                        local_seen.append(clicks)
                        if clicks == "12":
                            ep1_observed.set()
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)
                with seen_lock:
                    seen_clicks.extend(local_seen)

            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(_reader_loop) for _ in range(6)]
                assert ep1_observed.wait(timeout=5.0)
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
            assert "12" in seen_clicks and "27" in seen_clicks
            # Verify zero remote object-store I/O occurs during live HTTP serving after final promotion.
            reqs_after_promo = len(obj_srv.state.requests)
            st_p, resp_p = _http_call(
                host, port, "POST", "/mcp",
                headers={"Content-Type": "application/json", "Authorization": "Bearer local-client"},
                body=wire,
            )
            assert st_p == 200 and extract_epoch_bundle(loads_strict_json(resp_p)) == expected_bundles["27"]
            assert len(obj_srv.state.requests) == reqs_after_promo
