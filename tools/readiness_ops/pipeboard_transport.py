"""Bounded HTTPS/loopback Pipeboard ProviderTransportPort & zeroizable credential handle (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import http.client
import math
import time
from typing import Any, Final
from urllib.parse import urlsplit

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed
from smart_ads.contracts.schemas import (
    NormalizedProviderError,
    RetrievalContext,
    TransportOutcome,
)
from smart_ads.domain.pipeboard_contract import FORBIDDEN_PIPEBOARD_ARGUMENTS
from smart_ads.ports.provider import (
    AdmittedProviderCall,
    ExternalIOCounters,
    ProviderObservationBatch,
    SanitizedMetricObservation,
    SanitizedResourceObservation,
)
from tools.provider_runtime.ports import CredentialHandle, ProviderTransportPort, TransportFactoryPort

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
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


class ZeroizableCredentialHandle(CredentialHandle):
    """Mutable bytearray-backed credential handle; wipes bytes in place on ``zeroize()``."""

    def __init__(self, secret_utf8: bytes | bytearray) -> None:
        if isinstance(secret_utf8, bytes):
            buf = bytearray(secret_utf8)
        elif isinstance(secret_utf8, bytearray):
            buf = bytearray(secret_utf8)
        else:
            raise ClosedValidationError("credential_handle: secret_utf8 must be bytes or bytearray")
        if not buf or any(b in (10, 13) for b in buf):
            raise ClosedValidationError("credential_handle: empty or newline-containing secret forbidden")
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
    endpoint_path: str = "/mcp/insights"
    allow_insecure_loopback_http: bool = False
    max_response_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        _validate_pipeboard_url(self.base_url, allow_insecure_loopback_http=self.allow_insecure_loopback_http)
        validate_sha256_prefixed(self.driver_contract_digest, field_name="pipeboard.driver_contract_digest")
        if type(self.endpoint_path) is not str or not self.endpoint_path.startswith("/") or ".." in self.endpoint_path:
            raise ClosedValidationError("pipeboard.endpoint_path: expected normalized absolute path")
        if type(self.max_response_bytes) is not int or not (1024 <= self.max_response_bytes <= 8 * 1024 * 1024):
            raise ClosedValidationError("pipeboard.max_response_bytes out of bounds")


def _read_resp_with_deadline(resp: http.client.HTTPResponse, *, deadline: float, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise ClosedValidationError("pipeboard_transport: deadline exceeded during read")
        piece = resp.read(_READ_CHUNK_BYTES)
        if not piece:
            return b"".join(chunks)
        total += len(piece)
        if total > max_bytes:
            raise ClosedValidationError("pipeboard_transport: response exceeds max_response_bytes")
        chunks.append(piece)


def _reject_forbidden_call_fields(call: AdmittedProviderCall) -> None:
    query_dict = call.canonical_query.to_dict()
    for bad in FORBIDDEN_PIPEBOARD_ARGUMENTS:
        if bad in query_dict:
            raise ClosedValidationError("pipeboard_transport: forbidden Pipeboard argument present")


class PipeboardHttpTransport(ProviderTransportPort):
    """Concrete HTTP/HTTPS Pipeboard transport implementing ``ProviderTransportPort``."""

    def __init__(self, config: PipeboardTransportConfig, credential: ZeroizableCredentialHandle) -> None:
        if type(config) is not PipeboardTransportConfig:
            raise ClosedValidationError("pipeboard_transport: expected PipeboardTransportConfig")
        if type(credential) is not ZeroizableCredentialHandle:
            raise ClosedValidationError("pipeboard_transport: expected ZeroizableCredentialHandle")
        self._config = config
        self._cred = credential
        self._scheme, self._host, self._port, self._prefix = _validate_pipeboard_url(
            config.base_url, allow_insecure_loopback_http=config.allow_insecure_loopback_http
        )
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def _build_request_body(self, call: AdmittedProviderCall) -> bytes:
        _reject_forbidden_call_fields(call)
        payload = {
            "driver_id": call.driver_id,
            "driver_contract_digest": call.driver_contract_digest,
            "admitted_collection_digest": call.admitted_collection_digest,
            "canonical_query": call.canonical_query.to_dict(),
        }
        return canonicalize_jcs(payload)

    def _post_json(self, body: bytes, *, deadline_seconds: int) -> tuple[int, bytes]:
        deadline = time.monotonic() + float(deadline_seconds)
        auth_val = self._cred.reveal_header_value()
        conn: http.client.HTTPConnection | None = None
        try:
            timeout = max(0.05, deadline - time.monotonic())
            conn = (
                http.client.HTTPSConnection(self._host, self._port, timeout=timeout)
                if self._scheme == "https"
                else http.client.HTTPConnection(self._host, self._port, timeout=timeout)
            )
            conn.request(
                "POST",
                f"{self._prefix}{self._config.endpoint_path}",
                body=body,
                headers={"Content-Type": "application/json", "Accept": "application/json", "Authorization": auth_val},
            )
            resp = conn.getresponse()
            raw = _read_resp_with_deadline(resp, deadline=deadline, max_bytes=self._config.max_response_bytes)
            return int(resp.status), raw
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak endpoint, host, token, or OS text
            raise ClosedValidationError(f"pipeboard_transport: rpc failed ({type(exc).__name__})") from None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    def fetch(self, call: AdmittedProviderCall, *, deadline_seconds: int) -> ProviderObservationBatch:
        if self._closed:
            raise ClosedValidationError("pipeboard_transport: transport already closed")
        if type(call) is not AdmittedProviderCall:
            raise ClosedValidationError("pipeboard_transport: expected AdmittedProviderCall")
        if call.driver_contract_digest != self._config.driver_contract_digest:
            raise ClosedValidationError("pipeboard_transport: driver_contract_digest mismatch")
        if type(deadline_seconds) is not int or not (1 <= deadline_seconds <= 300) or not math.isfinite(deadline_seconds):
            raise ClosedValidationError("pipeboard_transport: invalid deadline_seconds")
        status, raw = self._post_json(self._build_request_body(call), deadline_seconds=deadline_seconds)
        if status != 200:
            raise ClosedValidationError(f"pipeboard_transport: unexpected HTTP status {status}")
        try:
            parsed = loads_strict_json(raw)
        except ClosedValidationError:
            raise ClosedValidationError("pipeboard_transport: invalid strict JSON payload") from None
        if not isinstance(parsed, dict):
            raise ClosedValidationError("pipeboard_transport: expected JSON object response")
        return _parse_pipeboard_batch(parsed, http_status=status)


def _parse_pipeboard_batch(parsed: Mapping[str, Any], *, http_status: int) -> ProviderObservationBatch:
    caps = tuple(parsed.get("observed_capabilities", ()))
    ctx = RetrievalContext.from_dict(parsed.get("retrieval_context"))
    outcome = parsed.get("transport_outcome")
    t_out = (
        TransportOutcome.from_dict(outcome)
        if outcome is not None
        else TransportOutcome(True, http_status, True, True, False, True, False, False, False, False, False)
    )
    raw_obs = parsed.get("resource_observations")
    if not isinstance(raw_obs, list):
        raise ClosedValidationError("pipeboard_transport: resource_observations must be list")
    obs = tuple(SanitizedResourceObservation.from_dict(item) for item in raw_obs)
    raw_errs = parsed.get("normalized_errors", ())
    errs = tuple(NormalizedProviderError.from_dict(item) for item in raw_errs)
    return ProviderObservationBatch(
        observed_capabilities=caps,
        retrieval_context=ctx,
        transport_outcome=t_out,
        resource_observations=obs,
        normalized_errors=errs,
        io_counters=ExternalIOCounters(0, 0, 1, 1),
    )


class PipeboardHttpTransportFactory(TransportFactoryPort):
    """``TransportFactoryPort`` creating per-dispatch ``PipeboardHttpTransport`` instances."""

    def __init__(self, config: PipeboardTransportConfig) -> None:
        if type(config) is not PipeboardTransportConfig:
            raise ClosedValidationError("pipeboard_transport: expected PipeboardTransportConfig")
        self._config = config

    def build_transport(self, credential: CredentialHandle) -> ProviderTransportPort:
        if type(credential) is not ZeroizableCredentialHandle:
            raise ClosedValidationError("pipeboard_transport: expected ZeroizableCredentialHandle")
        return PipeboardHttpTransport(self._config, credential)
