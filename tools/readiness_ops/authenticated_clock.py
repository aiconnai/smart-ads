"""Authenticated signed-HTTP clock adapter for D4 and freshness gates (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import datetime
import hashlib
import http.client
import math
import threading
import time
from typing import Any, Final
from urllib.parse import urlsplit

from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from smart_ads.ports.cell_runtime import ClockAttestation, ClockAttestationPort, ResolvedClockState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort
from tools.governance.decomposition_runtime import ClockInterval
from tools.readiness_ops.pipeboard_transport import _set_resp_socket_timeout

_CLOCK_DOMAIN_PREFIX: Final[str] = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
_KEY_REG_SCHEMA: Final[str] = "smart_ads/key_authorization_registry/v1"
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_CLOCK_RESPONSE_BYTES: Final[int] = 16_384
_CLOCK_CHUNK_BYTES: Final[int] = 4096
_MICROSECONDS_PER_SECOND: Final[int] = 1_000_000
_UNIX_EPOCH: Final[datetime.datetime] = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


class AuthenticatedClockError(ClosedValidationError):
    """Redacted error raised when the authenticated clock authority fails or regresses."""


def _parse_clock_url(url: str, *, allow_insecure_loopback_http: bool) -> tuple[str, str, int | None, str]:
    if type(url) is not str or not url:
        raise AuthenticatedClockError("clock_adapter: url must be non-empty str")
    if type(allow_insecure_loopback_http) is not bool:
        raise AuthenticatedClockError("clock_adapter: allow_insecure_loopback_http must be bool")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise AuthenticatedClockError("clock_adapter: invalid endpoint url") from None
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise AuthenticatedClockError("clock_adapter: userinfo, query, and fragment forbidden")
    host = parsed.hostname
    if not host or parsed.scheme not in {"https", "http"}:
        raise AuthenticatedClockError("clock_adapter: unsupported scheme or host")
    if parsed.scheme == "http" and not (allow_insecure_loopback_http and host in _LOOPBACK_HOSTS):
        raise AuthenticatedClockError("clock_adapter: https required for non-loopback clock endpoint")
    path = parsed.path or "/clock/attestation"
    if ".." in path.split("/"):
        raise AuthenticatedClockError("clock_adapter: invalid url path")
    return parsed.scheme, host, port, path


def _micros_to_utc_second(micros: int, *, ceil: bool) -> str:
    sec = (micros + _MICROSECONDS_PER_SECOND - 1) // _MICROSECONDS_PER_SECOND if ceil else micros // _MICROSECONDS_PER_SECOND
    return (_UNIX_EPOCH + datetime.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class SignedHttpClockConfig:
    """Configuration for the signed HTTPS/loopback authenticated clock adapter."""

    endpoint_url: str
    max_uncertainty_ms: int = 1000
    timeout_seconds: float = 5.0
    allow_insecure_loopback_http: bool = False
    pinned_key_registry_locator: ArtifactLocator | None = None

    def __post_init__(self) -> None:
        _parse_clock_url(self.endpoint_url, allow_insecure_loopback_http=self.allow_insecure_loopback_http)
        if type(self.max_uncertainty_ms) is not int or not (0 <= self.max_uncertainty_ms <= 1000):
            raise AuthenticatedClockError("clock_adapter: max_uncertainty_ms must be 0..1000")
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or type(self.timeout_seconds) is bool
            or not math.isfinite(float(self.timeout_seconds))
            or self.timeout_seconds <= 0.0
        ):
            raise AuthenticatedClockError("clock_adapter: timeout_seconds must be positive finite")
        if self.pinned_key_registry_locator is not None and (
            type(self.pinned_key_registry_locator) is not ArtifactLocator
            or self.pinned_key_registry_locator.artifact_type != _KEY_REG_SCHEMA
        ):
            raise AuthenticatedClockError("clock_adapter: pinned_key_registry_locator must reference key registry")


class SignedHttpClockAdapter:
    """Signed remote clock adapter enforcing P1 Ed25519 verification, <=1000 ms bound, and monotonicity."""

    def __init__(
        self,
        config: SignedHttpClockConfig,
        *,
        store: CellObjectStorePort,
        signature_verifier: P1SignatureVerifierPort,
        token_supplier: Callable[[], str] | None = None,
    ) -> None:
        if type(config) is not SignedHttpClockConfig:
            raise AuthenticatedClockError("clock_adapter: expected SignedHttpClockConfig")
        if not isinstance(store, CellObjectStorePort):
            raise AuthenticatedClockError("clock_adapter: expected CellObjectStorePort")
        if not isinstance(signature_verifier, P1SignatureVerifierPort):
            raise AuthenticatedClockError("clock_adapter: expected P1SignatureVerifierPort")
        if token_supplier is not None and not callable(token_supplier):
            raise AuthenticatedClockError("clock_adapter: token_supplier must be callable or None")
        self._config = config
        self._scheme, self._host, self._port, self._path = _parse_clock_url(
            config.endpoint_url, allow_insecure_loopback_http=config.allow_insecure_loopback_http
        )
        self._store = store
        self._verifier = signature_verifier
        self._token_supplier = token_supplier
        self._lock = threading.Lock()
        self._last_lower_us: int | None = None

    def _read_clock_body(
        self, conn: http.client.HTTPConnection, resp: http.client.HTTPResponse, *, deadline: float
    ) -> bytes:
        if int(resp.status) != 200:
            raise AuthenticatedClockError(f"clock_adapter: unexpected HTTP status {resp.status}")
        ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise AuthenticatedClockError("clock_adapter: unexpected Content-Type")
        cenc = (resp.getheader("Content-Encoding") or "").strip().lower()
        if cenc not in {"", "identity"}:
            raise AuthenticatedClockError("clock_adapter: unsupported Content-Encoding")
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise AuthenticatedClockError("clock_adapter: deadline exceeded during read")
            _set_resp_socket_timeout(conn, resp, rem)
            piece = resp.read1(_CLOCK_CHUNK_BYTES)
            if not piece:
                return b"".join(chunks)
            total += len(piece)
            if total > _MAX_CLOCK_RESPONSE_BYTES:
                raise AuthenticatedClockError("clock_adapter: attestation response exceeds limit")
            chunks.append(piece)

    def _fetch_attestation_bytes(self) -> bytes:
        conn: http.client.HTTPConnection | None = None
        resp: http.client.HTTPResponse | None = None
        try:
            headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
            if self._token_supplier is not None:
                tok = self._token_supplier()
                if type(tok) is not str or not tok or any(c in tok for c in ("\r", "\n")):
                    raise AuthenticatedClockError("clock_adapter: invalid bearer token")
                headers["Authorization"] = f"Bearer {tok}"
            deadline = time.monotonic() + float(self._config.timeout_seconds)
            timeout = max(0.01, deadline - time.monotonic())
            conn = (
                http.client.HTTPSConnection(self._host, self._port, timeout=timeout)
                if self._scheme == "https"
                else http.client.HTTPConnection(self._host, self._port, timeout=timeout)
            )
            conn.request("GET", self._path, headers=headers)
            resp = conn.getresponse()
            return self._read_clock_body(conn, resp, deadline=deadline)
        except AuthenticatedClockError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak endpoint URL, host, token, or OS internals
            raise AuthenticatedClockError(f"clock_adapter: transport failure ({type(exc).__name__})") from None
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:  # noqa: BLE001
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    def sample_attestation(self) -> ClockAttestation:
        """Fetch, verify signature & bounds, and return one signed ``ClockAttestation``."""
        raw = self._fetch_attestation_bytes()
        try:
            doc = loads_strict_json(raw)
            att = ClockAttestation.from_dict(doc, require_signed=True)
            if self._config.pinned_key_registry_locator is not None and att.integrity is not None:
                if att.integrity.key_registry_snapshot_locator != self._config.pinned_key_registry_locator:
                    raise AuthenticatedClockError("clock_adapter: untrusted attestation key registry locator")
            self._verifier.verify_p1_envelope_signature(
                envelope=doc,
                domain_prefix=_CLOCK_DOMAIN_PREFIX,
                store=self._store,
            )
            lower_us, _upper_us = att.verify_freshness(configured_max_uncertainty_ms=self._config.max_uncertainty_ms)
        except AuthenticatedClockError:
            raise
        except ClosedValidationError:
            raise AuthenticatedClockError("clock_adapter: invalid or untrusted clock attestation") from None
        with self._lock:
            if self._last_lower_us is not None and lower_us < self._last_lower_us:
                raise AuthenticatedClockError("clock_adapter: lower bound regressed monotonically")
            self._last_lower_us = lower_us
        return att

    def sample_interval(self) -> ClockInterval:
        """Return conservative UTC-second ``ClockInterval`` for ``PostgresProtectedRuntime``."""
        att = self.sample_attestation()
        now_us = parse_timestamp_utc_micros(att.now_utc, field_name="clock_attestation.now_utc")
        unc_us = att.uncertainty_ms * 1_000
        return ClockInterval(
            lower_utc=_micros_to_utc_second(now_us - unc_us, ceil=False),
            upper_utc=_micros_to_utc_second(now_us + unc_us, ceil=True),
        )


    def get_authenticated_clock(self) -> ResolvedClockState:
        """Implement ``ClockAttestationPort`` returning verified ``ResolvedClockState``."""
        att = self.sample_attestation()
        loc = ArtifactLocator.for_canonical_bytes(ClockAttestation.SCHEMA, canonicalize_jcs(att.to_dict()))
        return ResolvedClockState(
            locator=loc,
            attestation=att,
            configured_max_uncertainty_ms=self._config.max_uncertainty_ms,
        )


def compute_clock_attestation_id(raw_bytes: bytes) -> str:
    """Return a deterministic digest reference for auditing without wall clocks."""
    return "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
