"""NON-PRODUCTION nonce-bound client for the signed clock, effect_authorized: false."""
from __future__ import annotations

import http.client
import secrets
import time

from smart_ads.contracts.jcs import loads_strict_json
from tools.readiness_ops.authenticated_clock import (
    AuthenticatedClockError, SignedHttpClockAdapter as _SignedHttpClockAdapter,
)
from tools.runtime_host.clock_server import _CHALLENGE_HEADER, _header_challenge_attestation_id


class SignedHttpClockAdapter(_SignedHttpClockAdapter):
    """Use a fresh header challenge with the existing P1 verification and clock port."""

    def _resolve_challenge(self, challenge_nonce: str | None = None) -> str | None:
        if challenge_nonce is None and getattr(self, "_challenge_supplier", None) is None:
            challenge_nonce = secrets.token_urlsafe(24)
        parent = super()
        if hasattr(parent, "_resolve_challenge"):
            return parent._resolve_challenge(challenge_nonce)
        return challenge_nonce

    def _fetch_attestation_bytes(self, challenge_nonce: str | None = None) -> bytes:
        nonce = challenge_nonce or secrets.token_urlsafe(24)
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", _CHALLENGE_HEADER: nonce}
        conn = None
        try:
            if self._token_supplier is not None:
                token = self._token_supplier()
                if type(token) is not str or not token or "\r" in token or "\n" in token:
                    raise AuthenticatedClockError("clock_adapter: invalid bearer token")
                headers["Authorization"] = f"Bearer {token}"
            deadline = time.monotonic() + self._config.timeout_seconds
            connection = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
            conn = connection(self._host, self._port, timeout=max(0.01, deadline - time.monotonic()))
            conn.request("GET", self._path, headers=headers)
            with conn.getresponse() as response:
                raw = self._read_clock_body(conn, response, deadline=deadline)
            doc = loads_strict_json(raw)
            if type(doc) is dict and doc.get("attestation_id") == _header_challenge_attestation_id(nonce):
                return raw
            raise AuthenticatedClockError("clock_adapter: attestation challenge mismatch")
        except AuthenticatedClockError:
            raise
        except Exception:
            raise AuthenticatedClockError("clock_adapter: challenge transport failed") from None
        finally:
            if conn is not None:
                conn.close()
