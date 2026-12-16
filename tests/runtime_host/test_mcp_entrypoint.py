from __future__ import annotations

from dataclasses import replace
import hashlib
from io import BytesIO
from types import SimpleNamespace

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts.jcs import loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from tests.mcp_runtime._world import RemoteSignedCampaignWorld, default_runtime_context, extract_clicks, query_via_handler
from tests._signed_read import PINNA_SCOPE
from tests.runtime_host.test_pg_direct import Connection
from tools.mcp_runtime.atomic_swap import AtomicMcpReadService
from tools.mcp_runtime.served_pointer import SQLITE_POINTER_DIALECT, ServedSnapshotPointerStore, sqlite_pointer_connection_factory
from tools.mcp_runtime.server import McpHttpServerConfig
from tools.runtime_host import mcp_entrypoint
from tools.runtime_host.mcp_entrypoint import McpDependencies, McpHostError, McpPins, bootstrap_mcp_server


class Resolver:
    def resolve(self, _headers):
        return default_runtime_context()


def test_mcp_bootstrap_verifies_real_signed_snapshot_before_creating_http_server(tmp_path, monkeypatch) -> None:
    store = InMemoryCellObjectStore()
    world = RemoteSignedCampaignWorld(store)
    snapshot = world.publish_epoch(clicks="12")
    sqlite = ServedSnapshotPointerStore(sqlite_pointer_connection_factory(tmp_path / "pointer.db"), SQLITE_POINTER_DIALECT)
    sqlite.install_schema()
    publisher = AtomicMcpReadService(
        world.cell_ref, sqlite, store, parquet_codec=world.codec, signature_verifier=world.verifier,
    )
    pointer = publisher.promote_snapshot(
        snapshot_locator=snapshot.snapshot_locator, registry_locator=world.reg_loc,
        scope_inventory_locators={PINNA_SCOPE.key: (snapshot.inventory_locator,)},
        promoted_at_utc="2026-11-11T03:07:10Z",
    )
    calls = []

    def connect(**kwargs):
        assert kwargs["autocommit"] is True and kwargs["target_session_attrs"] == "primary"
        calls.append("pg connection")
        return Connection(True, (False,))

    def pointer_store(factory, dialect):
        assert dialect.name == "postgresql"
        factory().close()
        return sqlite

    def server_factory(service, resolver, *, config):
        assert service.status_snapshot().ready is True
        assert extract_clicks(loads_strict_json(query_via_handler(service).wire_bytes)) == "12"
        calls.append("http bind")
        return SimpleNamespace(service=service, resolver=resolver, config=config)

    monkeypatch.setattr(mcp_entrypoint, "ServedSnapshotPointerStore", pointer_store)
    monkeypatch.setattr(mcp_entrypoint, "McpHttpServer", server_factory)
    resolver = Resolver()
    pins = McpPins(world.cell_ref, snapshot.snapshot_locator.content_digest, world.reg_loc.content_digest, pointer.inventories_digest)
    config = McpHttpServerConfig(host="127.0.0.1", port=8081)
    kwargs = {
        "dsn": "host=db.example sslmode=require", "dependencies": McpDependencies(resolver, world.verifier, world.codec),
        "store": store, "server_config": config, "connect": connect,
    }
    server = bootstrap_mcp_server(pins=pins, **kwargs)
    assert server.resolver is resolver and server.config is config
    assert calls == ["pg connection", "http bind"]
    with pytest.raises(McpHostError, match="startup verification failed"):
        bootstrap_mcp_server(pins=replace(pins, snapshot_digest="sha256:" + "9" * 64), **kwargs)
    with pytest.raises(McpHostError, match="startup verification failed"):
        bootstrap_mcp_server(pins=replace(pins, inventories_digest="sha256:" + "9" * 64), **kwargs)
    assert calls == ["pg connection", "http bind", "pg connection", "pg connection"]


def test_missing_mcp_config_and_secret_supplier_failure_exit_2(capsys) -> None:
    assert mcp_entrypoint.main({"SMART_ADS_MCP_CELL_REF": "cell:fixture"}) == 2
    assert capsys.readouterr().err == '{"effect_authorized":false,"error":"mcp_startup_failed"}\n'
    env = {
        "SMART_ADS_MCP_CELL_REF": "cell:fixture",
        "SMART_ADS_MCP_SNAPSHOT_DIGEST": "sha256:" + "a" * 64,
        "SMART_ADS_MCP_REGISTRY_DIGEST": "sha256:" + "b" * 64,
        "SMART_ADS_MCP_INVENTORIES_DIGEST": "sha256:" + "c" * 64,
        "SMART_ADS_MCP_OBJECT_STORE": "tigris",
        "SMART_ADS_MCP_TIGRIS_BUCKET": "test-bucket",
    }

    def secret(name):
        if name.endswith("DSN"):
            return "postgresql://test:synthetic-password@db.example/catalog"
        raise RuntimeError("demo-private-access-token")

    assert mcp_entrypoint.main(env, secret_supplier=secret) == 2
    assert capsys.readouterr().err == '{"effect_authorized":false,"error":"mcp_startup_failed"}\n'
    store = mcp_entrypoint._object_store(
        {"SMART_ADS_MCP_OBJECT_STORE": "tigris", "SMART_ADS_MCP_TIGRIS_BUCKET": "test-bucket"},
        lambda k: "synthetic-key",
    )
    assert store._config.region == "auto"
    assert store._config.addressing_style == "virtual"


def test_mcp_remote_http_startup_uses_port_and_read_only_authenticated_store(monkeypatch) -> None:
    payload = b"fixture"
    digest = hashlib.sha256(payload).hexdigest()
    requests = []

    class Connection:
        def __init__(self, host, port, *, timeout):
            assert host == "storage.example" and port is None and timeout > 0

        def request(self, method, path, *, body, headers):
            assert method == "GET" and path.endswith("/" + digest) and body is None
            assert headers["Authorization"] == "Bearer test-token"
            requests.append(path)

        def getresponse(self):
            raw = BytesIO(payload)
            return SimpleNamespace(status=200, getheaders=lambda: [], read=raw.read)

        def close(self):
            pass

    def bootstrap(*, server_config, store, pins, **_kwargs):
        assert pins.inventories_digest == "sha256:" + "c" * 64
        assert server_config.host == "0.0.0.0" and server_config.port == 8765
        assert store.get_bytes("cell-object:sha256:" + digest) == payload
        with pytest.raises(ClosedValidationError, match="read_only"):
            store.put_bytes(payload)
        return SimpleNamespace(shutdown=lambda: None)

    monkeypatch.setattr("tools.mcp_runtime.remote_object_store.http.client.HTTPSConnection", Connection)
    monkeypatch.setattr(mcp_entrypoint, "bootstrap_mcp_server", bootstrap)
    monkeypatch.setattr(mcp_entrypoint, "_wait", lambda *_: None)
    env = {
        "PORT": "8765", "SMART_ADS_MCP_CELL_REF": "cell:fixture", "SMART_ADS_MCP_POSTGRES_DSN": "host=db.example",
        "SMART_ADS_MCP_SNAPSHOT_DIGEST": "sha256:" + "a" * 64,
        "SMART_ADS_MCP_REGISTRY_DIGEST": "sha256:" + "b" * 64,
        "SMART_ADS_MCP_INVENTORIES_DIGEST": "sha256:" + "c" * 64,
        "SMART_ADS_MCP_OBJECT_STORE": "remote-http",
        "SMART_ADS_MCP_OBJECT_BASE_URL": "https://storage.example/root",
        "SMART_ADS_MCP_OBJECT_BEARER_TOKEN": "test-token",
    }
    assert mcp_entrypoint.main(env, dependency_factory=lambda: None, connect=lambda: None) == 0
    assert len(requests) == 1 and requests[0].startswith("/root/")
