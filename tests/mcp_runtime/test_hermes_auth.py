"""Hermes header authentication and denial at the HTTP boundary."""
from __future__ import annotations

from dataclasses import replace
import http.client
from io import BytesIO
import threading
from unittest.mock import Mock

import pytest

from smart_ads.contracts.jcs import ArtifactLocator, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.transports.mcp.schemas import ALLOWED_MCP_METHODS
from tests.mcp_runtime._world import build_mcp_query_wire, default_runtime_context
from tools.mcp_runtime import (
    AtomicMcpReadService,
    HermesContextResolver,
    McpContextResolverPort,
    McpHttpServer,
    ServedStatusSnapshot,
)
from tools.mcp_runtime.server import _BoundedHttpServer, _McpRequestHandler

_TOKEN = "synthetic-hermes-bearer-test-key"
_FORGED_BEARER = f"Bearer {_TOKEN[:-1]}X"
_CELL = "cell:pinna"


@pytest.fixture
def hermes():
    context = default_runtime_context()
    delegation = context.delegation_context
    assert delegation is not None
    lookup = Mock(return_value=delegation)
    sample_clock = Mock(return_value=(context.clock_lower_utc, context.clock_upper_utc))
    resolver = HermesContextResolver(
        expected_token=_TOKEN,
        cell_ref=_CELL,
        delegation_lookup=lookup,
        clock_interval=sample_clock,
    )
    headers = {
        "Authorization": f"Bearer {_TOKEN}",
        "X-Hermes-Tenant-Ref": delegation.tenant_ref,
        "X-Hermes-Cell-Ref": _CELL,
        "X-Hermes-Delegation-Digest": delegation.locator.content_digest,
    }
    return resolver, context, headers, lookup, sample_clock


def test_resolves_host_delegation_with_case_insensitive_headers(hermes) -> None:
    resolver, context, headers, lookup, sample_clock = hermes
    assert isinstance(resolver, McpContextResolverPort)
    resolved = resolver.resolve({**headers, "Content-Type": "application/json"})
    assert resolved == context
    assert resolved.delegation_context is context.delegation_context
    lookup.assert_called_once_with(headers["X-Hermes-Tenant-Ref"], _CELL, headers["X-Hermes-Delegation-Digest"])
    sample_clock.assert_called_once_with()


@pytest.mark.parametrize("token", ["", "x", "x" * 31])
def test_rejects_short_configured_token(token: str) -> None:
    with pytest.raises(ClosedValidationError, match="^Invalid Hermes resolver configuration$"):
        HermesContextResolver(
            expected_token=token, cell_ref=_CELL, delegation_lookup=Mock(), clock_interval=Mock(),
        )


@pytest.mark.parametrize(("header", "value"), [
    ("Authorization", None),
    ("Authorization", _FORGED_BEARER),
    ("Authorization", "Bearer  malformed-synthetic-token"),
    ("Authorization", "Bearer malformed-synthetic-token, Bearer another"),
    ("Authorization", "Basic synthetic-token"),
    ("X-Hermes-Tenant-Ref", None),
    ("X-Hermes-Tenant-Ref", "malformed-tenant"),
    ("X-Hermes-Cell-Ref", "cell:other"),
    ("X-Hermes-Cell-Ref", "not-a-cell"),
    ("X-Hermes-Delegation-Digest", "malformed-digest"),
])
def test_rejects_bad_headers_before_lookup_and_clock_sampling(hermes, header, value) -> None:
    resolver, _, headers, lookup, sample_clock = hermes
    if value is None:
        del headers[header]
    else:
        headers[header] = value
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve(headers)
    lookup.assert_not_called()
    sample_clock.assert_not_called()


@pytest.mark.parametrize("name", ["authorization", "x-hermes-tenant-ref", "X-Hermes-Clock"])
def test_rejects_duplicate_and_unknown_hermes_headers(hermes, name) -> None:
    resolver, _, headers, lookup, sample_clock = hermes
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve({**headers, name: "synthetic-value"})
    lookup.assert_not_called()
    sample_clock.assert_not_called()


@pytest.mark.parametrize("outcome", ["missing", "exception", "unverified", "malformed", "wrong_tenant", "wrong_digest"])
def test_denies_unavailable_or_mismatched_delegation(hermes, outcome) -> None:
    resolver, context, headers, lookup, sample_clock = hermes
    delegation = context.delegation_context
    assert delegation is not None
    if outcome == "exception":
        lookup.side_effect = RuntimeError("private lookup detail")
    elif outcome == "wrong_tenant":
        headers["X-Hermes-Tenant-Ref"] = "tenant:other"
    elif outcome == "wrong_digest":
        headers["X-Hermes-Delegation-Digest"] = "sha256:" + "f" * 64
    else:
        lookup.return_value = {
            "missing": None,
            "unverified": delegation.locator,
            "malformed": replace(delegation, route="/other"),
        }[outcome]
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve(headers)
    lookup.assert_called_once()
    sample_clock.assert_not_called()


def test_resolves_replacement_delegation_after_expiry_without_restart(hermes) -> None:
    resolver, context, headers, lookup, sample_clock = hermes
    delegation = context.delegation_context
    assert delegation is not None
    replacement = replace(
        delegation,
        allowed_method=next(method for method in ALLOWED_MCP_METHODS if method != delegation.allowed_method),
        issued_at_utc=delegation.valid_until_utc,
        valid_until_utc="2026-11-11T03:30:00Z",
        locator=ArtifactLocator.from_digest(delegation.schema, "sha256:" + "f" * 64),
    )
    delegations = {item.locator.content_digest: item for item in (delegation, replacement)}
    lookup.side_effect = lambda tenant, cell, digest: delegations.get(digest)
    assert resolver.resolve(headers) == context

    sample_clock.return_value = (replacement.issued_at_utc, replacement.issued_at_utc)
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve(headers)
    new_headers = {**headers, "X-Hermes-Delegation-Digest": replacement.locator.content_digest}
    assert resolver.resolve(new_headers).delegation_context is replacement
    del delegations[replacement.locator.content_digest]
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve(new_headers)
    assert lookup.call_count == 4


@pytest.mark.parametrize(("lower", "upper"), [
    ("2026-11-11T03:07:59Z", "2026-11-11T03:10:00Z"),
    ("2026-11-11T03:19:59Z", "2026-11-11T03:20:00Z"),
    ("2026-11-11T03:10:01Z", "2026-11-11T03:10:00Z"),
    ("malformed-lower", "malformed-upper"),
])
def test_revalidates_current_clock_interval_against_delegation(hermes, lower, upper) -> None:
    resolver, context, headers, _, sample_clock = hermes
    assert resolver.resolve(headers) == context
    sample_clock.return_value = (lower, upper)
    with pytest.raises(ClosedValidationError, match="^Hermes authentication failed$"):
        resolver.resolve(headers)


def _post(address: tuple[str, int], headers: dict[str, str], wire: bytes | None) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(*address, timeout=5)
    try:
        conn.request("POST", "/mcp", body=wire, headers={"Content-Type": "application/json", **headers})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def test_http_rejects_hermes_denials_before_invoking_the_read_service(hermes) -> None:
    resolver, context, headers, lookup, sample_clock = hermes
    service = Mock(spec=AtomicMcpReadService)
    wire = build_mcp_query_wire()
    with McpHttpServer(service, resolver) as srv:
        assert srv.server_address[0] == "127.0.0.1"
        missing = {name: value for name, value in headers.items() if name != "Authorization"}
        for invalid in (
            missing,
            {**headers, "Authorization": _FORGED_BEARER},
            {**headers, "Authorization": "Bearer malformed synthetic token"},
            {**headers, "X-Hermes-Cell-Ref": "cell:untrusted"},
        ):
            status, body = _post(srv.server_address, {**invalid, "Content-Length": "60000"}, None)
            assert status == 403
            assert loads_strict_json(body) == {"status": 403, "error": "forbidden", "effect_authorized": False}
        lookup.assert_not_called()
        lookup.return_value = None
        status, body = _post(srv.server_address, {**headers, "Content-Length": "60000"}, None)
        assert status == 403
        assert loads_strict_json(body) == {"status": 403, "error": "forbidden", "effect_authorized": False}
        sample_clock.assert_not_called()
        lookup.return_value = context.delegation_context
        wrong_tenant = wire.replace(headers["X-Hermes-Tenant-Ref"].encode(), b"tenant:other")
        assert wrong_tenant != wire
        status, body = _post(srv.server_address, headers, wrong_tenant)
        assert status == 200
        assert loads_strict_json(body) == {
            "jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "Invalid Request"},
        }
        sample_clock.assert_called_once_with()
        assert service.mock_calls == []
        service.handle.side_effect = ClosedValidationError("no verified snapshot active")
        assert _post(srv.server_address, headers, wire)[0] == 200
        service.handle.assert_called_once()


def _handle_http(request: bytes, resolver, service, slots: threading.Semaphore) -> bytes:
    connection = Mock()
    connection.makefile.return_value = BytesIO(request)
    _McpRequestHandler(
        connection, ("127.0.0.1", 12345), Mock(), resolver=resolver, service=service,
        max_request_bytes=65536, read_timeout_seconds=1, request_slots=slots,
    )
    return b"".join(call.args[0] for call in connection.sendall.call_args_list)


def _post_headers(headers: dict[str, str]) -> bytes:
    request = "POST /mcp HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\nContent-Length: 60000\r\n"
    request += "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    return (request + "\r\n").encode("ascii")


def test_denial_precedes_reading_body(hermes) -> None:
    resolver, _, headers, lookup, sample_clock = hermes
    service = Mock(spec=AtomicMcpReadService)
    lookup.return_value = None
    response = _handle_http(_post_headers(headers), resolver, service, threading.Semaphore(1))
    status, body = response.split(b"\r\n\r\n", 1)
    assert status.startswith(b"HTTP/1.1 403 ")
    assert loads_strict_json(body) == {"status": 403, "error": "forbidden", "effect_authorized": False}
    sample_clock.assert_not_called()
    assert service.mock_calls == []


def test_health_probes_bypass_saturated_request_slots(hermes) -> None:
    resolver, _, headers, _, _ = hermes
    service = Mock(spec=AtomicMcpReadService)
    service.status_snapshot.return_value = ServedStatusSnapshot(True, _CELL, 7, None, None)
    slots = threading.Semaphore(1)
    with slots:
        response = _handle_http(_post_headers(headers), resolver, service, slots)
        assert response.startswith(b"HTTP/1.1 503 ")
        assert loads_strict_json(response.split(b"\r\n\r\n", 1)[1])["error"] == "server_busy"
        for method in (b"GET", b"HEAD"):
            response = _handle_http(method + b" /healthz HTTP/1.1\r\nHost: test\r\n\r\n", resolver, service, slots)
            status, body = response.split(b"\r\n\r\n", 1)
            assert status.startswith(b"HTTP/1.1 200 ")
            if method == b"GET":
                assert loads_strict_json(body) == {
                    "ready": True, "active_served_epoch": 7, "effect_authorized": False,
                    "runtime_mode": "mcp_runtime_non_production",
                }
            else:
                assert body == b""
    service.handle.assert_not_called()


def test_uncaught_http_error_closes_connection_without_logging(capsys) -> None:
    handler = Mock(side_effect=RuntimeError("private service detail"))
    request = Mock()
    with _BoundedHttpServer(("127.0.0.1", 0), handler, bind_and_activate=False) as server:
        server.process_request_thread(request, ("127.0.0.1", 12345))
    request.close.assert_called_once()
    request.sendall.assert_not_called()
    assert capsys.readouterr().err == ""
