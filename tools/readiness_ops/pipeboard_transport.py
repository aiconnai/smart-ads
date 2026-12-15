"""Bounded HTTPS/loopback Pipeboard ProviderTransportPort & zeroizable credential handle (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
import http.client
import math
import re
import time
from typing import Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

from smart_ads.adapters.pipeboard.adapter import (
    PipeboardRowReducer,
    PrivatePipeboardBindingBoundary,
    reduce_pipeboard_insights_result,
    transform_pipeboard_response_to_batch,
)
from smart_ads.adapters.pipeboard.wire import build_pipeboard_insights_request
from smart_ads.contracts.gate3 import MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed
from smart_ads.contracts.schemas import AdmittedCollection, RetrievalContext
from smart_ads.ports.provider import AdmittedProviderCall, ExternalIOCounters, ProviderObservationBatch
from tools.provider_runtime.ports import CredentialHandle, ProviderTransportPort, TransportFactoryPort

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
_ENDPOINT_PATH_RE: Final[re.Pattern[str]] = re.compile(r"\A/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?\Z")
_READ_CHUNK_BYTES: Final[int] = 16_384


def _validate_pipeboard_url(base_url: str, *, allow_insecure_loopback_http: bool) -> tuple[str, str, int | None, str]:
    if type(base_url) is not str or not base_url:
        raise ClosedValidationError("pipeboard_transport: base_url must be non-empty str")
    if type(allow_insecure_loopback_http) is not bool:
        raise ClosedValidationError("pipeboard_transport: allow_insecure_loopback_http must be bool")
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError:
        raise ClosedValidationError("pipeboard_transport: invalid base_url syntax") from None
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ClosedValidationError("pipeboard_transport: userinfo, query, and fragment forbidden")
    host = parsed.hostname
    if not host or parsed.scheme not in {"https", "http"}:
        raise ClosedValidationError("pipeboard_transport: unsupported scheme or host")
    if parsed.scheme == "http" and not (allow_insecure_loopback_http and host in _LOOPBACK_HOSTS):
        raise ClosedValidationError("pipeboard_transport: https required for non-loopback endpoint")
    prefix = parsed.path.rstrip("/")
    if ".." in prefix.split("/"):
        raise ClosedValidationError("pipeboard_transport: invalid base_url path")
    return parsed.scheme, host, port, prefix


@runtime_checkable
class BearerCredentialPort(CredentialHandle, Protocol):
    """Credential handle exposing the transient ``Authorization: Bearer ...`` header value."""

    def reveal_header_value(self) -> str: ...


class ZeroizableCredentialHandle(CredentialHandle):
    """Mutable bytearray-backed credential handle; wipes bytes in place on ``zeroize()``."""

    def __init__(self, secret_utf8: bytes | bytearray) -> None:
        if not isinstance(secret_utf8, (bytes, bytearray)):
            raise ClosedValidationError("credential_handle: secret_utf8 must be bytes or bytearray")
        buf = bytearray(secret_utf8)
        if not buf or any(b in (0, 10, 13) for b in buf):
            raise ClosedValidationError("credential_handle: empty, NUL, or newline secret forbidden")
        try:
            bytes(buf).decode("utf-8")
        except UnicodeDecodeError:
            raise ClosedValidationError("credential_handle: secret_utf8 must be valid UTF-8") from None
        self._buf: bytearray = buf
        self._zeroized = False

    def __repr__(self) -> str:
        return f"ZeroizableCredentialHandle(zeroized={self._zeroized})"

    __str__ = __repr__

    @property
    def is_zeroized(self) -> bool:
        return self._zeroized

    def reveal_header_value(self) -> str:
        if self._zeroized or not self._buf:
            raise ClosedValidationError("credential_handle: credential already zeroized")
        return "Bearer " + bytes(self._buf).decode("utf-8")

    def zeroize(self) -> None:
        for idx in range(len(self._buf)):
            self._buf[idx] = 0
        self._buf.clear()
        self._zeroized = True


@dataclass(frozen=True, slots=True)
class PipeboardTransportConfig:
    """Configuration for ``PipeboardHttpTransport``."""

    base_url: str
    driver_contract_digest: str
    endpoint_path: str = "/"
    allow_insecure_loopback_http: bool = False
    connect_timeout_seconds: float = 5.0
    max_response_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        _validate_pipeboard_url(self.base_url, allow_insecure_loopback_http=self.allow_insecure_loopback_http)
        validate_sha256_prefixed(self.driver_contract_digest, field_name="pipeboard.driver_contract_digest")
        if (
            type(self.endpoint_path) is not str
            or _ENDPOINT_PATH_RE.fullmatch(self.endpoint_path) is None
            or ".." in self.endpoint_path.split("/")
        ):
            raise ClosedValidationError("pipeboard.endpoint_path: expected normalized safe path")
        if (
            not isinstance(self.connect_timeout_seconds, (int, float))
            or type(self.connect_timeout_seconds) is bool
            or not math.isfinite(float(self.connect_timeout_seconds))
            or not (0.01 <= float(self.connect_timeout_seconds) <= float(MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS))
        ):
            raise ClosedValidationError("pipeboard.connect_timeout_seconds out of bounds")
        if type(self.max_response_bytes) is not int or not (1024 <= self.max_response_bytes <= 8 * 1024 * 1024):
            raise ClosedValidationError("pipeboard.max_response_bytes out of bounds")


def _read_resp_with_deadline(
    resp: http.client.HTTPResponse,
    *,
    deadline: float,
    max_bytes: int,
    conn: http.client.HTTPConnection | None = None,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise ClosedValidationError("pipeboard_transport: deadline exceeded during read")
        if conn is not None and conn.sock is not None:
            conn.sock.settimeout(rem)
        piece = resp.read1(_READ_CHUNK_BYTES)
        if not piece:
            return b"".join(chunks)
        total += len(piece)
        if total > max_bytes:
            raise ClosedValidationError("pipeboard_transport: response exceeds max_response_bytes")
        chunks.append(piece)


class PipeboardHttpTransport(ProviderTransportPort):
    """Concrete one-shot HTTPS/loopback Pipeboard transport wrapping ``smart_ads.adapters.pipeboard``."""

    def __init__(
        self,
        config: PipeboardTransportConfig,
        credential: BearerCredentialPort,
        *,
        boundary: PrivatePipeboardBindingBoundary,
        admitted_resolver: Callable[[ArtifactLocator], AdmittedCollection],
        retrieval_context_builder: Callable[[AdmittedProviderCall], RetrievalContext],
        reducer: PipeboardRowReducer = reduce_pipeboard_insights_result,
    ) -> None:
        if type(config) is not PipeboardTransportConfig:
            raise ClosedValidationError("pipeboard_transport: expected PipeboardTransportConfig")
        if not isinstance(credential, BearerCredentialPort):
            raise ClosedValidationError("pipeboard_transport: expected BearerCredentialPort")
        if not isinstance(boundary, PrivatePipeboardBindingBoundary):
            raise ClosedValidationError("pipeboard_transport: expected PrivatePipeboardBindingBoundary")
        if not callable(admitted_resolver) or not callable(retrieval_context_builder) or not callable(reducer):
            raise ClosedValidationError("pipeboard_transport: resolvers and reducer must be callable")
        self._config = config
        self._cred = credential
        self._boundary = boundary
        self._admitted_resolver = admitted_resolver
        self._rctx_builder = retrieval_context_builder
        self._reducer = reducer
        self._scheme, self._host, self._port, self._prefix = _validate_pipeboard_url(
            config.base_url, allow_insecure_loopback_http=config.allow_insecure_loopback_http
        )
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def _prepare_wire(self, call: AdmittedProviderCall, *, deadline_seconds: int) -> tuple[AdmittedCollection, RetrievalContext, bytes]:
        if self._closed:
            raise ClosedValidationError("pipeboard_transport: transport already closed")
        if type(call) is not AdmittedProviderCall:
            raise ClosedValidationError("pipeboard_transport: expected AdmittedProviderCall")
        if call.driver_contract_digest != self._config.driver_contract_digest:
            raise ClosedValidationError("pipeboard_transport: driver_contract_digest mismatch")
        if type(deadline_seconds) is not int or not (1 <= deadline_seconds <= MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS):
            raise ClosedValidationError("pipeboard_transport: invalid deadline_seconds")
        admitted = self._admitted_resolver(call.admitted_collection_locator)
        if not isinstance(admitted, AdmittedCollection):
            raise ClosedValidationError("pipeboard_transport: resolved object is not AdmittedCollection")
        admitted_loc = ArtifactLocator.for_canonical_bytes(AdmittedCollection.SCHEMA, canonicalize_jcs(admitted.to_dict()))
        if (
            admitted_loc != call.admitted_collection_locator
            or admitted_loc.content_digest != call.admitted_collection_digest
            or admitted.canonical_query_contract != call.canonical_query
            or admitted.driver_id != call.driver_id
            or admitted.driver_contract_digest != call.driver_contract_digest
        ):
            raise ClosedValidationError("pipeboard_transport: admitted collection binding mismatch")
        rctx = self._rctx_builder(call)
        if not isinstance(rctx, RetrievalContext):
            raise ClosedValidationError("pipeboard_transport: retrieval context builder must return RetrievalContext")
        private_id = self._boundary.resolve_private_object_id(binding_ref=admitted.binding_ref, account_ref=admitted.account_ref)
        req = build_pipeboard_insights_request(
            private_object_id=private_id,
            admitted_day=admitted.computed_date_range.start_date,
            transport_limits=self._boundary.resolved_registry.driver_contract.transport_limits,
        )
        return admitted, rctx, canonicalize_jcs(req)

    def _post_raw(self, body: bytes, auth_val: str, *, deadline_seconds: int) -> tuple[bool, int | None, Sequence[tuple[str, str]], bytes]:
        deadline = time.monotonic() + float(deadline_seconds)
        conn: http.client.HTTPConnection | None = None
        try:
            connect_t = min(float(self._config.connect_timeout_seconds), max(0.01, deadline - time.monotonic()))
            conn = (
                http.client.HTTPSConnection(self._host, self._port, timeout=connect_t)
                if self._scheme == "https"
                else http.client.HTTPConnection(self._host, self._port, timeout=connect_t)
            )
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Accept-Encoding": "identity",
                "Connection": "close",
                "Authorization": auth_val,
            }
            conn.request("POST", f"{self._prefix}{self._config.endpoint_path}", body=body, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_headers = list(resp.getheaders())
            if status != 200:
                return True, status, resp_headers, b""
            raw = _read_resp_with_deadline(
                resp, deadline=deadline, max_bytes=self._config.max_response_bytes + 1, conn=conn
            )
            return True, status, resp_headers, raw
        except Exception:  # noqa: BLE001 - map wire/timeout/oversize faults via closed wire outcome without leaking secrets
            return False, None, (), b""
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    def fetch(self, call: AdmittedProviderCall, *, deadline_seconds: int) -> ProviderObservationBatch:
        """Send one bounded JSON-RPC request and run closed Pipeboard Gates 1-3 validation."""
        admitted, rctx, req_bytes = self._prepare_wire(call, deadline_seconds=deadline_seconds)
        auth_val = self._cred.reveal_header_value()
        self._closed = True
        network_ok, http_status, headers, raw = self._post_raw(req_bytes, auth_val, deadline_seconds=deadline_seconds)
        batch = transform_pipeboard_response_to_batch(
            admitted=admitted,
            boundary=self._boundary,
            retrieval_context=rctx,
            network_ok=network_ok,
            http_status=http_status,
            headers=headers,
            body_chunks=(raw,) if raw else (),
            reducer=self._reducer,
        )
        return replace(batch, io_counters=ExternalIOCounters(0, 0, 1, 1))


class PipeboardHttpTransportFactory(TransportFactoryPort):
    """``TransportFactoryPort`` creating per-dispatch ``PipeboardHttpTransport`` instances."""

    def __init__(
        self,
        config: PipeboardTransportConfig,
        *,
        boundary: PrivatePipeboardBindingBoundary,
        admitted_resolver: Callable[[ArtifactLocator], AdmittedCollection],
        retrieval_context_builder: Callable[[AdmittedProviderCall], RetrievalContext],
        reducer: PipeboardRowReducer = reduce_pipeboard_insights_result,
    ) -> None:
        if type(config) is not PipeboardTransportConfig:
            raise ClosedValidationError("pipeboard_transport: expected PipeboardTransportConfig")
        if not isinstance(boundary, PrivatePipeboardBindingBoundary):
            raise ClosedValidationError("pipeboard_transport: expected PrivatePipeboardBindingBoundary")
        if not callable(admitted_resolver) or not callable(retrieval_context_builder) or not callable(reducer):
            raise ClosedValidationError("pipeboard_transport: resolvers and reducer must be callable")
        self._config = config
        self._boundary = boundary
        self._admitted_resolver = admitted_resolver
        self._rctx_builder = retrieval_context_builder
        self._reducer = reducer

    def build_transport(self, credential: CredentialHandle) -> ProviderTransportPort:
        if not isinstance(credential, BearerCredentialPort):
            raise ClosedValidationError("pipeboard_transport: expected BearerCredentialPort")
        return PipeboardHttpTransport(
            self._config,
            credential,
            boundary=self._boundary,
            admitted_resolver=self._admitted_resolver,
            retrieval_context_builder=self._rctx_builder,
            reducer=self._reducer,
        )
