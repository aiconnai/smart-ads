"""Immutable content-addressed HTTP/S CellObjectStorePort adapter (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import http.client
import math
import re
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

from smart_ads.contracts.jcs import (
    ArtifactLocator,
    MAX_JCS_SAFE_INT,
    canonicalize_jcs,
    canonicalize_strict_json_object_bytes,
    loads_strict_json,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_non_empty_str
from smart_ads.ports.storage import CellObjectStorePort

_DEFAULT_MAX_OBJECT_BYTES: Final[int] = 32 * 1024 * 1024
_READ_CHUNK_BYTES: Final[int] = 65_536
_SHA256_REF_RE: Final[re.Pattern[str]] = re.compile(r"\Acell-object:sha256:([0-9a-f]{64})\Z")
_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"\A/(?!\.\.?/)[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z|\A\Z")
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True, slots=True)
class RemoteHttpResponse:
    """Bounded HTTP response from remote immutable object storage."""

    status: int
    headers: Mapping[str, str]
    body: bytes


@runtime_checkable
class RemoteHttpTransportPort(Protocol):
    """Port for bounded single-hop HTTP requests without redirects or secret leaks."""

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> RemoteHttpResponse: ...


def _validate_base_url(base_url: str, *, allow_insecure_loopback_http: bool) -> tuple[str, str, int | None, str]:
    if type(base_url) is not str or not base_url:
        raise ClosedValidationError("remote_object_store: base_url must be non-empty str")
    if type(allow_insecure_loopback_http) is not bool:
        raise ClosedValidationError("remote_object_store: allow_insecure_loopback_http must be bool")
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError:
        raise ClosedValidationError("remote_object_store: invalid base_url syntax") from None
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ClosedValidationError("remote_object_store: userinfo, query, and fragment forbidden in base_url")
    host = parsed.hostname
    if not host or parsed.scheme not in {"https", "http"}:
        raise ClosedValidationError("remote_object_store: unsupported base_url scheme or host")
    if parsed.scheme == "http" and not (allow_insecure_loopback_http and host in _LOOPBACK_HOSTS):
        raise ClosedValidationError("remote_object_store: https required for non-loopback object store")
    base_path = parsed.path.rstrip("/")
    if not _PREFIX_RE.fullmatch(base_path) or any(seg in {".", ".."} for seg in base_path.split("/") if seg):
        raise ClosedValidationError("remote_object_store: invalid base_url path")
    return parsed.scheme, host, port, base_path


class HttpClientRemoteTransport(RemoteHttpTransportPort):
    """Stdlib ``http.client`` transport: no redirects, bounded reads, redacted errors."""

    def __init__(
        self,
        base_url: str,
        *,
        allow_insecure_loopback_http: bool = False,
        token_supplier: Callable[[], str] | None = None,
    ) -> None:
        scheme, host, port, base_path = _validate_base_url(
            base_url, allow_insecure_loopback_http=allow_insecure_loopback_http
        )
        if token_supplier is not None and not callable(token_supplier):
            raise ClosedValidationError("remote_object_store: token_supplier must be callable or None")
        self._scheme, self._host, self._port, self._base_path = scheme, host, port, base_path
        self._token_supplier = token_supplier

    def __repr__(self) -> str:
        return f"HttpClientRemoteTransport(scheme={self._scheme!r})"

    def _open_conn(self, timeout_seconds: float) -> http.client.HTTPConnection:
        if self._scheme == "https":
            return http.client.HTTPSConnection(self._host, self._port, timeout=timeout_seconds)
        return http.client.HTTPConnection(self._host, self._port, timeout=timeout_seconds)

    def _build_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        out = {str(k): str(v) for k, v in headers.items()}
        if self._token_supplier is not None:
            token = self._token_supplier()
            if type(token) is not str or not token or any(ch in token for ch in ("\r", "\n")):
                raise ClosedValidationError("remote_object_store: invalid bearer token")
            out["Authorization"] = f"Bearer {token}"
        return out

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> RemoteHttpResponse:
        full_path = f"{self._base_path}{path}"
        conn: http.client.HTTPConnection | None = None
        try:
            req_headers = self._build_headers(headers)
            conn = self._open_conn(timeout_seconds)
            conn.request(method, full_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = _read_bounded_response(resp, method=method, max_response_bytes=max_response_bytes)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return RemoteHttpResponse(status=int(resp.status), headers=resp_headers, body=raw)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - never expose URL, host, token, or OS internals
            raise ClosedValidationError(f"remote_object_store: transport error ({type(exc).__name__})") from None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass


def _read_bounded_response(resp: http.client.HTTPResponse, *, method: str, max_response_bytes: int) -> bytes:
    if method == "HEAD":
        return b""
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = resp.read(_READ_CHUNK_BYTES)
        if not piece:
            return b"".join(chunks)
        total += len(piece)
        if total > max_response_bytes:
            raise ClosedValidationError("remote_object_store: response exceeds max_object_bytes")
        chunks.append(piece)


def _parse_ref(object_ref: object, expected_size_bytes: object) -> tuple[str, str, int | None]:
    if type(object_ref) is not str or (m := _SHA256_REF_RE.fullmatch(object_ref)) is None:
        raise ClosedValidationError("remote_object_store: invalid cell-object ref")
    if expected_size_bytes is None:
        return object_ref, m.group(1), None
    if type(expected_size_bytes) is not int or not (0 <= expected_size_bytes <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError("remote_object_store: expected_size_bytes must be non-negative int")
    return object_ref, m.group(1), expected_size_bytes


def _verify_bytes(raw: bytes, *, expected_hex: str, expected_size: int | None) -> bytes:
    if hashlib.sha256(raw).hexdigest() != expected_hex:
        raise ClosedValidationError("remote_object_store: SHA-256 mismatch on fetched object")
    if expected_size is not None and len(raw) != expected_size:
        raise ClosedValidationError("remote_object_store: size mismatch on fetched object")
    return raw


class RemoteHttpCellObjectStore(CellObjectStorePort):
    """Immutable content-addressed ``CellObjectStorePort`` backed by remote HTTP/S storage."""

    def __init__(
        self,
        transport: RemoteHttpTransportPort,
        *,
        path_prefix: str = "/objects",
        read_only: bool = False,
        timeout_seconds: float = 10.0,
        max_object_bytes: int = _DEFAULT_MAX_OBJECT_BYTES,
    ) -> None:
        if not isinstance(transport, RemoteHttpTransportPort):
            raise ClosedValidationError("remote_object_store: expected RemoteHttpTransportPort")
        if type(path_prefix) is not str:
            raise ClosedValidationError("remote_object_store: invalid path_prefix")
        clean_prefix = path_prefix.rstrip("/")
        if not _PREFIX_RE.fullmatch(clean_prefix) or any(seg in {".", ".."} for seg in clean_prefix.split("/") if seg):
            raise ClosedValidationError("remote_object_store: invalid path_prefix")
        if type(read_only) is not bool:
            raise ClosedValidationError("remote_object_store: read_only must be bool")
        if (
            not isinstance(timeout_seconds, (int, float))
            or type(timeout_seconds) is bool
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ClosedValidationError("remote_object_store: timeout_seconds must be positive finite")
        if type(max_object_bytes) is not int or not (64 <= max_object_bytes <= 268_435_456):
            raise ClosedValidationError("remote_object_store: invalid max_object_bytes")
        self._transport = transport
        self._prefix = path_prefix.rstrip("/")
        self._read_only = read_only
        self._timeout = float(timeout_seconds)
        self._max_bytes = max_object_bytes

    def _object_path(self, digest_hex: str) -> str:
        return f"{self._prefix}/sha256/{digest_hex[:2]}/{digest_hex}"

    def put_bytes(self, raw: bytes) -> str:
        if self._read_only:
            raise ClosedValidationError("remote_object_store: write rejected in read_only mode")
        if type(raw) is not bytes:
            raise ClosedValidationError("remote_object_store.put_bytes: expected bytes")
        if len(raw) > self._max_bytes:
            raise ClosedValidationError("remote_object_store.put_bytes: payload exceeds max_object_bytes")
        digest_hex = hashlib.sha256(raw).hexdigest()
        object_ref = f"cell-object:sha256:{digest_hex}"
        headers = {
            "Content-Type": "application/octet-stream",
            "X-Content-SHA256": digest_hex,
            "If-None-Match": "*",
        }
        resp = self._transport.request(
            "PUT",
            self._object_path(digest_hex),
            headers=headers,
            body=raw,
            timeout_seconds=self._timeout,
            max_response_bytes=4096,
        )
        if resp.status in (200, 201, 204):
            return object_ref
        if resp.status in (409, 412):
            existing = self.get_bytes(object_ref, expected_size_bytes=len(raw))
            if existing != raw:
                raise ClosedValidationError("remote_object_store: content collision on put_bytes")
            return object_ref
        raise ClosedValidationError(f"remote_object_store: unexpected PUT status {resp.status}")

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        _, digest_hex, exp_size = _parse_ref(object_ref, expected_size_bytes)
        resp = self._transport.request(
            "GET",
            self._object_path(digest_hex),
            headers={"Accept": "application/octet-stream"},
            body=None,
            timeout_seconds=self._timeout,
            max_response_bytes=self._max_bytes,
        )
        if resp.status == 404:
            raise ClosedValidationError("remote_object_store: missing object")
        if resp.status != 200:
            raise ClosedValidationError(f"remote_object_store: unexpected GET status {resp.status}")
        return _verify_bytes(resp.body, expected_hex=digest_hex, expected_size=exp_size)

    def has_object(self, object_ref: str) -> bool:
        _, digest_hex, _ = _parse_ref(object_ref, None)
        resp = self._transport.request(
            "HEAD",
            self._object_path(digest_hex),
            headers={},
            body=None,
            timeout_seconds=self._timeout,
            max_response_bytes=0,
        )
        if resp.status == 200:
            return True
        if resp.status == 404:
            return False
        raise ClosedValidationError(f"remote_object_store: unexpected HEAD status {resp.status}")

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        checked_schema = validate_non_empty_str(schema_id, field_name="schema_id")
        mapping = require_mapping(payload, label="payload")
        if mapping.get("$schema") != checked_schema:
            raise ClosedValidationError("remote_object_store.put_json_artifact: '$schema' mismatch")
        canonical = canonicalize_jcs(mapping)
        loads_strict_json(canonical)
        locator = ArtifactLocator.for_canonical_bytes(checked_schema, canonical)
        stored_ref = self.put_bytes(canonical)
        if stored_ref != locator.object_ref:
            raise ClosedValidationError("remote_object_store: locator ref mismatch on put")
        return locator

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        if type(locator) is not ArtifactLocator:
            raise ClosedValidationError("remote_object_store.get_json_artifact: expected ArtifactLocator")
        raw = self.get_bytes(locator.object_ref)
        parsed = loads_strict_json(raw)
        if type(parsed) is not dict:
            raise ClosedValidationError("remote_object_store.get_json_artifact: expected JSON object")
        if canonicalize_strict_json_object_bytes(parsed) != raw:
            raise ClosedValidationError("remote_object_store.get_json_artifact: non-canonical RFC 8785 bytes")
        if parsed.get("$schema") != locator.artifact_type:
            raise ClosedValidationError("remote_object_store.get_json_artifact: '$schema' mismatch")
        return parsed
