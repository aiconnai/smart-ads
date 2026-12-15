"""Contract and fault-injection tests for ``RemoteHttpCellObjectStore``."""
from __future__ import annotations

import hashlib

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.storage import CellObjectStorePort
from tests.mcp_runtime._http_store import LoopbackObjectStoreServer
from tools.mcp_runtime.remote_object_store import (
    HttpClientRemoteTransport,
    RemoteHttpCellObjectStore,
)


def test_http_transport_rejects_plain_http_for_non_loopback_and_secrets_in_url() -> None:
    with pytest.raises(ClosedValidationError, match="https required"):
        HttpClientRemoteTransport("http://objects.example.com", allow_insecure_loopback_http=True)
    with pytest.raises(ClosedValidationError, match="invalid path_prefix"):
        RemoteHttpCellObjectStore(
            HttpClientRemoteTransport("https://objects.example.com"),
            path_prefix=None,  # type: ignore[arg-type]
        )
    with pytest.raises(ClosedValidationError, match="https required"):
        HttpClientRemoteTransport("http://127.0.0.1:8080", allow_insecure_loopback_http=False)
    with pytest.raises(ClosedValidationError, match="userinfo"):
        HttpClientRemoteTransport("https://user:secret@objects.example.com")
    with pytest.raises(ClosedValidationError, match="query"):
        HttpClientRemoteTransport("https://objects.example.com?token=abc")
    with pytest.raises(ClosedValidationError, match="invalid base_url syntax") as port_exc:
        HttpClientRemoteTransport("https://secret-host.internal:badport")
    assert "badport" not in str(port_exc.value)
    assert "secret-host" not in str(port_exc.value)


def test_remote_object_store_put_get_has_idempotent_json_and_zero_delete() -> None:
    with LoopbackObjectStoreServer() as srv:
        srv.state.required_token = "tok-secret-value"
        transport = HttpClientRemoteTransport(
            srv.base_url,
            allow_insecure_loopback_http=True,
            token_supplier=lambda: "tok-secret-value",
        )
        assert "tok-secret-value" not in repr(transport)
        assert "127.0.0.1" not in repr(transport)
        store = RemoteHttpCellObjectStore(transport)
        assert isinstance(store, CellObjectStorePort)
        assert not hasattr(store, "delete_bytes")
        assert not hasattr(store, "delete")

        raw = b"immutable-payload-bytes"
        ref = store.put_bytes(raw)
        assert ref == f"cell-object:sha256:{hashlib.sha256(raw).hexdigest()}"
        assert store.has_object(ref) is True
        assert store.get_bytes(ref, expected_size_bytes=len(raw)) == raw
        # Idempotent identical PUT (server returns 409 -> verified via GET)
        assert store.put_bytes(raw) == ref

        # JSON artifact round-trip
        loc = store.put_json_artifact("smart_ads/test/v1", {"$schema": "smart_ads/test/v1", "k": 1})
        assert store.get_json_artifact(loc) == {"$schema": "smart_ads/test/v1", "k": 1}

        missing_ref = "cell-object:sha256:" + "0" * 64
        assert store.has_object(missing_ref) is False
        with pytest.raises(ClosedValidationError, match="missing object"):
            store.get_bytes(missing_ref)


def test_remote_object_store_fails_closed_on_tamper_collision_redirect_oversize_and_redacts_errors() -> None:
    with LoopbackObjectStoreServer() as srv:
        transport = HttpClientRemoteTransport(srv.base_url, allow_insecure_loopback_http=True)
        store = RemoteHttpCellObjectStore(transport, max_object_bytes=4096)

        payload = b"verified-bytes"
        digest_hex = hashlib.sha256(payload).hexdigest()
        ref = store.put_bytes(payload)

        # Tampered GET bytes fail SHA-256 verification
        srv.state.tamper_get_hex.add(digest_hex)
        with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
            store.get_bytes(ref)
        srv.state.tamper_get_hex.clear()

        # Server has corrupted bytes at digest path -> 409 conflict + corrupted GET fails closed
        srv.state.blobs[digest_hex] = b"wrong-bytes"
        with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
            store.put_bytes(payload)
        srv.state.blobs[digest_hex] = payload

        # Oversized stream aborted cleanly
        srv.state.oversize_hex = digest_hex
        with pytest.raises(ClosedValidationError, match="exceeds max_object_bytes"):
            store.get_bytes(ref)
        srv.state.oversize_hex = None

        # Expected-size 0 against 404 or error body returns missing/status instead of size-limit misattribution
        missing_ref = "cell-object:sha256:" + "0" * 64
        with pytest.raises(ClosedValidationError, match="missing object"):
            store.get_bytes(missing_ref, expected_size_bytes=0)

        # Redirects are never followed
        srv.state.redirect_all = True
        with pytest.raises(ClosedValidationError, match="unexpected GET status 302"):
            store.get_bytes(ref)
        srv.state.redirect_all = False

        # Read-only store rejects PUT without issuing HTTP requests
        reqs_before = len(srv.state.requests)
        ro_store = RemoteHttpCellObjectStore(transport, read_only=True)
        with pytest.raises(ClosedValidationError, match="read_only"):
            ro_store.put_bytes(b"abc")
        assert len(srv.state.requests) == reqs_before

        # Token supplier raising secret text is redacted inside transport.request
        failing_tok = HttpClientRemoteTransport(
            srv.base_url,
            allow_insecure_loopback_http=True,
            token_supplier=lambda: (_ for _ in ()).throw(RuntimeError("vault-secret-leak")),
        )
        tok_store = RemoteHttpCellObjectStore(failing_tok)
        with pytest.raises(ClosedValidationError, match="transport error") as tok_exc:
            tok_store.has_object(ref)
        assert "vault-secret-leak" not in str(tok_exc.value)

    # Closed server connection raises redacted transport error without host/port/token leakage
    transport_dead = HttpClientRemoteTransport(
        srv.base_url,
        allow_insecure_loopback_http=True,
        token_supplier=lambda: "super-secret-token",
    )
    dead_store = RemoteHttpCellObjectStore(transport_dead, timeout_seconds=1.0)
    with pytest.raises(ClosedValidationError) as exc_info:
        dead_store.has_object("cell-object:sha256:" + "a" * 64)
    msg = str(exc_info.value)
    assert "transport error" in msg
    assert "super-secret-token" not in msg
    assert "127.0.0.1" not in msg
