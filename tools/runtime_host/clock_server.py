"""NON-PRODUCTION signed operational clock HTTP service, effect_authorized: false."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import sqlite3
import ssl
import sys
import threading
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlsplit

from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs,
    loads_strict_json, p1_content_digest, p1_signing_message,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from tools.runtime_host._host_config import flag, integer, load_factory, required

_NONCE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_HEADER_CHALLENGE_NONCE = re.compile(r"[ -~]{1,128}")
_CHALLENGE_HEADER = "X-Smart-Ads-Clock-Challenge"
_CHALLENGE_DOMAIN = b"smart_ads/clock_challenge/v1\x00"
_DOMAIN = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
_MAX_BODY = 1024


class ClockHostError(ValueError):
    """Redacted invalid challenge, clock sample or operational signer failure."""


class ClockFloor(Protocol):
    def advance(self, lower_utc_us: int) -> bool:
        """Atomically persist a strictly higher conservative time bound."""
        ...


class MemoryClockFloor:
    def __init__(self) -> None:
        self._lower: int | None = None
        self._lock = threading.Lock()

    def advance(self, lower_utc_us: int) -> bool:
        with self._lock:
            if self._lower is not None and lower_utc_us <= self._lower:
                return False
            self._lower = lower_utc_us
            return True


class SqliteClockFloor:
    """Single persistent floor shared by local service processes."""

    def __init__(self, path: str, *, initialize: bool = False) -> None:
        if not os.path.isabs(path) or type(initialize) is not bool:
            raise ClockHostError("clock: invalid floor path")
        self._uri = Path(path).as_uri() + "?mode=rw"
        try:
            uri = Path(path).as_uri() + "?mode=rwc" if initialize else self._uri
            with closing(sqlite3.connect(uri, uri=True)) as db, db:
                if initialize:
                    db.execute("CREATE TABLE IF NOT EXISTS clock_floor (id INTEGER PRIMARY KEY CHECK (id = 1), lower INTEGER NOT NULL)")
                    db.execute("INSERT OR IGNORE INTO clock_floor VALUES (1, ?)", (-(2**63),))
                row = db.execute("SELECT lower FROM clock_floor WHERE id = 1").fetchone()
                if row is None or type(row[0]) is not int:
                    raise ValueError
            return
        except Exception:
            pass
        raise ClockHostError("clock: persistent floor unavailable")

    def advance(self, lower_utc_us: int) -> bool:
        try:
            with closing(sqlite3.connect(self._uri, uri=True, timeout=5)) as db, db:
                result = db.execute(
                    "UPDATE clock_floor SET lower = ? WHERE id = 1 AND lower < ?",
                    (lower_utc_us, lower_utc_us),
                )
                return result.rowcount == 1
        except Exception:
            pass
        raise ClockHostError("clock: persistent floor unavailable")


@dataclass(frozen=True, slots=True)
class ClockConfig:
    key_id: str
    key_registry_locator: ArtifactLocator
    max_uncertainty_ms: int = 1000
    maximum_age_seconds: int = 10
    require_challenge_nonce: bool = True

    def __post_init__(self) -> None:
        try:
            P1Integrity(self.key_id, self.key_registry_locator)
            if (
                type(self.max_uncertainty_ms) is int and 0 <= self.max_uncertainty_ms <= 1000
                and type(self.maximum_age_seconds) is int
                and 1 + (2 * self.max_uncertainty_ms + 999) // 1000 <= self.maximum_age_seconds <= 300
                and type(self.require_challenge_nonce) is bool
            ):
                return
        except Exception:
            pass
        raise ClockHostError("clock: invalid service configuration")


@dataclass(frozen=True, slots=True)
class ClockSyncSample:
    now_utc: datetime
    uncertainty_ms: int
    synchronized: bool


def _nonce(value: str | None, *, required: bool) -> str | None:
    if value is None and not required:
        return None
    if type(value) is str and _NONCE.fullmatch(value):
        return value
    raise ClockHostError("clock: invalid challenge")


def _attestation_id(now_utc: str, nonce: str | None) -> str:
    binding = {"challenge_nonce": nonce, "effect_authorized": False, "now_utc": now_utc}
    return "clock:" + hashlib.sha256(canonicalize_jcs(binding)).hexdigest()


def _header_challenge_attestation_id(nonce: str) -> str:
    if type(nonce) is not str or _HEADER_CHALLENGE_NONCE.fullmatch(nonce) is None:
        raise ClockHostError("clock: invalid challenge header")
    return "clock:challenge." + hashlib.sha256(_CHALLENGE_DOMAIN + nonce.encode("ascii")).hexdigest()


def parse_challenged_attestation(document: object, *, nonce: str) -> ClockAttestation:
    """Check the nonce binding and parse P1 for subsequent trusted signature verification."""
    try:
        checked = _nonce(nonce, required=True)
        if type(document) is dict and set(document) == {"attestation", "challenge_nonce", "effect_authorized"}:
            attestation = ClockAttestation.from_dict(document["attestation"], require_signed=True)
            if (
                document["effect_authorized"] is False and document["challenge_nonce"] == checked
                and attestation.attestation_id == _attestation_id(attestation.now_utc, checked)
            ):
                return attestation
    except Exception:
        pass
    raise ClockHostError("clock: invalid challenged attestation")


class ClockAttestationService:
    """Sign bounded UTC samples through an injected Ed25519 operational signer."""

    def __init__(
        self, config: ClockConfig, *, signer: Callable[[bytes], bytes], floor: ClockFloor,
        sample_provider: Callable[[], ClockSyncSample | None],
    ) -> None:
        if not isinstance(config, ClockConfig) or not callable(signer) or not callable(sample_provider):
            raise ClockHostError("clock: invalid service dependencies")
        if not callable(getattr(floor, "advance", None)):
            raise ClockHostError("clock: clock floor required")
        self.require_challenge_nonce = config.require_challenge_nonce
        self._config, self._sign, self._floor, self._sample_provider = config, signer, floor, sample_provider
        self._lock = threading.Lock()

    def _sample(self, nonce: str | None, *, header_attestation_id: str | None) -> dict[str, Any]:
        cfg = self._config
        sample = self._sample_provider()
        if (
            type(sample) is not ClockSyncSample or sample.synchronized is not True
            or type(sample.uncertainty_ms) is not int or not 0 <= sample.uncertainty_ms <= cfg.max_uncertainty_ms
        ):
            raise ClockHostError("clock: synchronization unavailable")
        now = sample.now_utc
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise ClockHostError("clock: invalid UTC sample")
        now = now.astimezone(timezone.utc)
        issued = (now - timedelta(milliseconds=sample.uncertainty_ms)).replace(microsecond=0)
        valid = issued + timedelta(seconds=cfg.maximum_age_seconds)
        now_text = now.isoformat(timespec="microseconds").replace("+00:00", "Z")
        att_id = header_attestation_id or _attestation_id(now_text, nonce)
        attestation = ClockAttestation(
            att_id, now_text, sample.uncertainty_ms,
            issued.isoformat(timespec="seconds").replace("+00:00", "Z"),
            valid.isoformat(timespec="seconds").replace("+00:00", "Z"),
            cfg.maximum_age_seconds, P1Integrity(cfg.key_id, cfg.key_registry_locator),
        )
        lower, _ = attestation.verify_freshness(configured_max_uncertainty_ms=cfg.max_uncertainty_ms)
        doc = attestation.to_dict()
        signature = self._sign(p1_signing_message(doc, _DOMAIN))
        if type(signature) is not bytes or len(signature) != 64:
            raise ClockHostError("clock: invalid operational signature")
        doc["integrity"]["content_digest"] = p1_content_digest(doc)
        doc["integrity"]["signature_base64"] = base64.b64encode(signature).decode("ascii")
        if self._floor.advance(lower) is not True:
            raise ClockHostError("clock: sample did not advance")
        return doc

    def attest(
        self, nonce: str | None, *, legacy_get: bool = False, direct_header_challenge: str | None = None,
    ) -> bytes:
        header_id = None
        if direct_header_challenge is not None:
            if nonce is not None:
                raise ClockHostError("clock: ambiguous challenge")
            header_id = _header_challenge_attestation_id(direct_header_challenge)
        checked = _nonce(nonce, required=self.require_challenge_nonce and header_id is None)
        try:
            with self._lock:
                doc = self._sample(checked, header_attestation_id=header_id)
                if header_id is not None or (legacy_get and checked is None):
                    return canonicalize_jcs(doc)
                return canonicalize_jcs({"attestation": doc, "challenge_nonce": checked, "effect_authorized": False})
        except Exception:
            pass
        raise ClockHostError("clock: attestation unavailable")


class _ClockHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def setup(self) -> None:
        self.request.settimeout(5)
        super().setup()

    def _reply(self, status: int, body: bytes, *, challenge: str | None = None) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Effect-Authorized", "false")
        if challenge is not None:
            self.send_header(_CHALLENGE_HEADER, challenge)
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code: int, *_args: object, **_kwargs: object) -> None:
        self._reply(code, canonicalize_jcs({"error": "request_rejected", "effect_authorized": False}))

    def _post_nonce(self) -> str | None:
        lengths = self.headers.get_all("Content-Length", [])
        content = self.headers.get_all("Content-Type", [])
        if (
            self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,4}", lengths[0]) or not 1 <= int(lengths[0]) <= _MAX_BODY
            or len(content) != 1 or content[0].split(";", 1)[0].strip().lower() != "application/json"
        ):
            raise ClockHostError("clock: invalid request")
        length = int(lengths[0])
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ClockHostError("clock: invalid request")
        doc = loads_strict_json(raw)
        if type(doc) is not dict or set(doc) - {"challenge_nonce"}:
            raise ClockHostError("clock: invalid request")
        return doc.get("challenge_nonce")

    def _handle(self, *, post: bool) -> None:
        service = self.server.service  # type: ignore[attr-defined]
        try:
            target = urlsplit(self.path)
            if len(self.path) > _MAX_BODY or target.netloc or target.scheme or target.fragment:
                raise ValueError
            if not post and target.path == "/healthz" and not target.query:
                self._reply(200, canonicalize_jcs({"effect_authorized": False, "status": "ok"}))
                return
            if target.path != "/clock/attestation":
                self.send_error(404)
                return
            params = parse_qsl(target.query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            if params and (post or params[0][0] != "nonce"):
                raise ValueError
            header_challenges = self.headers.get_all(_CHALLENGE_HEADER, [])
            if len(header_challenges) > 1 or (header_challenges and (post or params)):
                raise ValueError
            header_challenge = header_challenges[0] if header_challenges else None
            if header_challenge is not None:
                _header_challenge_attestation_id(header_challenge)
                nonce = None
            else:
                supplied = self._post_nonce() if post else (params[0][1] if params else None)
                nonce = _nonce(supplied, required=service.require_challenge_nonce)
        except Exception:
            self.send_error(400)
            return
        try:
            body = service.attest(nonce, legacy_get=not post, direct_header_challenge=header_challenge)
        except ClockHostError:
            self.send_error(503)
            return
        self._reply(200, body, challenge=header_challenge)

    def do_GET(self) -> None:
        self._handle(post=False)

    def do_POST(self) -> None:
        self._handle(post=True)


class ClockHttpServer(ThreadingHTTPServer):
    def __init__(
        self, service: ClockAttestationService, *, host: str = "127.0.0.1", port: int = 0,
        tls: ssl.SSLContext | None = None, max_concurrent_requests: int = 64,
    ) -> None:
        self.service = service
        self._tls = tls
        if type(max_concurrent_requests) is not int or not 1 <= max_concurrent_requests <= 1024:
            raise ClockHostError("clock: invalid concurrency limit")
        self._request_slots = threading.BoundedSemaphore(max_concurrent_requests)
        try:
            super().__init__((host, port), _ClockHandler)
        except Exception:
            raise ClockHostError("clock: HTTP bind failed") from None

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            threading.Thread(target=self._serve_request, args=(request, client_address), daemon=True).start()
        except Exception:
            self._request_slots.release()
            raise

    def _serve_request(self, request: Any, client_address: Any) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        if self._tls is not None:
            try:
                request.settimeout(5)
                request = self._tls.wrap_socket(request, server_side=True)
            except Exception:
                self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)

    def handle_error(self, *_args: object) -> None:
        pass


def main(
    environ: Mapping[str, str] | None = None, *,
    signer_supplier: Callable[[], Callable[[bytes], bytes]] | None = None,
    sample_provider: Callable[[], ClockSyncSample | None] | None = None,
) -> int:
    try:
        env = os.environ if environ is None else environ
        locator = ArtifactLocator.from_dict(loads_strict_json(required(env, "SMART_ADS_CLOCK_KEY_REGISTRY")))
        config = ClockConfig(
            required(env, "SMART_ADS_CLOCK_KEY_ID"), locator,
            max_uncertainty_ms=integer(env.get("SMART_ADS_CLOCK_UNCERTAINTY_MS", "1000"), minimum=0, maximum=1000),
            maximum_age_seconds=integer(env.get("SMART_ADS_CLOCK_MAX_AGE_SECONDS", "10"), minimum=1, maximum=300),
            require_challenge_nonce=flag(env.get("SMART_ADS_CLOCK_REQUIRE_NONCE", "1")),
        )
        supplier = signer_supplier or load_factory(required(env, "SMART_ADS_CLOCK_SIGNER_FACTORY"))
        if sample_provider is None:
            sample_provider = load_factory(required(env, "SMART_ADS_CLOCK_SYNC_SAMPLE_FACTORY"))()
        floor = SqliteClockFloor(
            required(env, "SMART_ADS_CLOCK_FLOOR_PATH"),
            initialize=flag(env.get("SMART_ADS_CLOCK_INITIALIZE_FLOOR", "0")),
        )
        service = ClockAttestationService(config, signer=supplier(), floor=floor, sample_provider=sample_provider)
        host = env.get("SMART_ADS_CLOCK_HOST", "127.0.0.1")
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise ValueError
        port = integer(env.get("SMART_ADS_CLOCK_PORT", env.get("PORT", "8080")), minimum=1, maximum=65535)
        tls = _tls_context(env)
        with ClockHttpServer(service, host=host, port=port, tls=tls) as server:
            server.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:
        sys.stderr.buffer.write(canonicalize_jcs({"error": "clock_startup_failed", "effect_authorized": False}) + b"\n")
        return 2


def _tls_context(env: Mapping[str, str]) -> ssl.SSLContext | None:
    if "SMART_ADS_CLOCK_TLS_CERT" not in env and "SMART_ADS_CLOCK_TLS_KEY" not in env:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(required(env, "SMART_ADS_CLOCK_TLS_CERT"), required(env, "SMART_ADS_CLOCK_TLS_KEY"))
    return ctx


if __name__ == "__main__":
    raise SystemExit(main())
