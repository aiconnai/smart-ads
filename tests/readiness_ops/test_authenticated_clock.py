"""Loopback signed-HTTP authenticated clock adapter tests."""
from __future__ import annotations

import base64
import http.server
import threading
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.ports.cell_runtime import ClockAttestation, ClockAttestationPort, ResolvedClockState
from tests._signed_read import DeterministicDomainP1Verifier, _KEY_ID, _TEST_MAC_SECRET, _put_signed_env
from tools.governance.decomposition_runtime import ClockInterval
from tools.readiness_ops import (
    AuthenticatedClockError,
    SignedHttpClockAdapter,
    SignedHttpClockConfig,
)


def _flip_sig_bit(b64_sig: str) -> str:
    raw = bytearray(base64.b64decode(b64_sig))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _signed_clock_envelope(
    store: InMemoryCellObjectStore,
    key_reg_loc: ArtifactLocator,
    *,
    now_utc: str,
    uncertainty_ms: int = 500,
    issued_at_utc: str = "2026-11-11T03:00:00Z",
    valid_until_utc: str = "2026-11-11T03:10:00Z",
    maximum_age_seconds: int = 600,
) -> dict[str, Any]:
    body = {
        "attestation_id": "clock:test-01",
        "now_utc": now_utc,
        "uncertainty_ms": uncertainty_ms,
        "issued_at_utc": issued_at_utc,
        "valid_until_utc": valid_until_utc,
        "maximum_age_seconds": maximum_age_seconds,
    }
    env, _ = _put_signed_env(store, ClockAttestation.SCHEMA, body, key_reg_loc, secret=_TEST_MAC_SECRET)
    return env


class _ClockHttpState:
    def __init__(self) -> None:
        self.payload: bytes = b"{}"
        self.status: int = 200
        self.content_type: str = "application/json"
        self.content_encoding: str | None = None
        self.required_token: str | None = None
        self.lock = threading.Lock()


class _ClockServer:
    def __init__(self) -> None:
        self.state = _ClockHttpState()
        st = self.state

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def do_GET(self) -> None:
                with st.lock:
                    status, body, ctype, cenc, req_tok = (
                        st.status, st.payload, st.content_type, st.content_encoding, st.required_token
                    )
                if req_tok is not None and self.headers.get("Authorization") != f"Bearer {req_tok}":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                if cenc is not None:
                    self.send_header("Content-Encoding", cenc)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._httpd = _Server(("127.0.0.1", 0), _Handler)
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/clock/attestation"

    def __enter__(self) -> _ClockServer:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def test_clock_config_rejects_non_loopback_http_bad_uncertainty_and_wrong_registry_type() -> None:
    with pytest.raises(AuthenticatedClockError, match="https required"):
        SignedHttpClockConfig("http://clock.example.com/att", allow_insecure_loopback_http=True)
    with pytest.raises(AuthenticatedClockError, match="https required"):
        SignedHttpClockConfig("http://127.0.0.1:8080/att", allow_insecure_loopback_http=False)
    with pytest.raises(AuthenticatedClockError, match="max_uncertainty_ms"):
        SignedHttpClockConfig("https://clock.example.com/att", max_uncertainty_ms=1001)
    bad_loc = ArtifactLocator.from_digest("smart_ads/other/v1", "sha256:" + "1" * 64)
    with pytest.raises(AuthenticatedClockError, match="must reference key registry"):
        SignedHttpClockConfig("https://clock.example.com/att", pinned_key_registry_locator=bad_loc)


def test_signed_http_clock_port_conformance_headers_monotonicity_and_redaction() -> None:
    store = InMemoryCellObjectStore()
    key_reg_loc = store.put_json_artifact(
        "smart_ads/key_authorization_registry/v1",
        {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [_KEY_ID]},
    )
    other_reg_loc = store.put_json_artifact(
        "smart_ads/key_authorization_registry/v1",
        {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [_KEY_ID, "key:alt"]},
    )
    verifier = DeterministicDomainP1Verifier(secret=_TEST_MAC_SECRET)

    with _ClockServer() as srv:
        srv.state.required_token = "clk-secret-tok"
        cfg = SignedHttpClockConfig(
            srv.url, max_uncertainty_ms=1000, allow_insecure_loopback_http=True, pinned_key_registry_locator=key_reg_loc,
            require_challenge_nonce=False,  # static attestation bytes cannot echo a nonce
        )
        adapter = SignedHttpClockAdapter(
            cfg, store=store, signature_verifier=verifier, token_supplier=lambda: "clk-secret-tok"
        )
        assert isinstance(adapter, ClockAttestationPort)

        env1 = _signed_clock_envelope(store, key_reg_loc, now_utc="2026-11-11T03:02:00.500000Z", uncertainty_ms=500)
        srv.state.payload = canonicalize_jcs(env1)
        resolved = adapter.get_authenticated_clock()
        assert isinstance(resolved, ResolvedClockState)
        assert ClockAttestation.SCHEMA in verifier.verified_schemas
        assert adapter.sample_interval() == ClockInterval("2026-11-11T03:02:00Z", "2026-11-11T03:02:01Z")

        # Valid 64-byte base64 signature with 1 flipped bit fails INSIDE signature verifier
        seen_verify_calls: list[str] = []
        orig_verify = verifier.verify_p1_envelope_signature

        def _spy_verify(**kw: Any) -> Any:
            seen_verify_calls.append(str(kw["envelope"].get("$schema")))
            return orig_verify(**kw)

        verifier.verify_p1_envelope_signature = _spy_verify  # type: ignore[method-assign]
        bad_env = {**env1, "integrity": {**env1["integrity"], "signature_base64": _flip_sig_bit(env1["integrity"]["signature_base64"])}}
        srv.state.payload = canonicalize_jcs(bad_env)
        with pytest.raises(AuthenticatedClockError, match="invalid or untrusted"):
            adapter.sample_attestation()
        assert seen_verify_calls == [ClockAttestation.SCHEMA]

        # Untrusted key registry locator rejected
        env_other_reg = _signed_clock_envelope(store, other_reg_loc, now_utc="2026-11-11T03:02:10.000000Z")
        srv.state.payload = canonicalize_jcs(env_other_reg)
        with pytest.raises(AuthenticatedClockError, match="untrusted attestation key registry locator"):
            adapter.sample_attestation()

        # Non-JSON Content-Type, compressed Content-Encoding, and >16 KiB body rejected
        srv.state.payload = canonicalize_jcs(env1)
        srv.state.content_type = "text/plain"
        with pytest.raises(AuthenticatedClockError, match="Content-Type"):
            adapter.sample_attestation()
        srv.state.content_type = "application/json"
        srv.state.content_encoding = "gzip"
        with pytest.raises(AuthenticatedClockError, match="Content-Encoding"):
            adapter.sample_attestation()
        srv.state.content_encoding = None
        srv.state.payload = b" " * 17_000
        with pytest.raises(AuthenticatedClockError, match="exceeds limit"):
            adapter.sample_attestation()

        # 1001 ms uncertainty exceeds bound
        env_unc = _signed_clock_envelope(store, key_reg_loc, now_utc="2026-11-11T03:03:00.000000Z", uncertainty_ms=1001)
        srv.state.payload = canonicalize_jcs(env_unc)
        with pytest.raises(AuthenticatedClockError, match="invalid or untrusted"):
            adapter.sample_attestation()

        # Backward jump fails monotonicity
        env_back = _signed_clock_envelope(store, key_reg_loc, now_utc="2026-11-11T03:01:30.000000Z", uncertainty_ms=200)
        srv.state.payload = canonicalize_jcs(env_back)
        with pytest.raises(AuthenticatedClockError, match="regressed monotonically"):
            adapter.sample_attestation()

        # Forward jump with 1000 ms boundary uncertainty succeeds
        env_fwd = _signed_clock_envelope(store, key_reg_loc, now_utc="2026-11-11T03:04:00.000000Z", uncertainty_ms=1000)
        srv.state.payload = canonicalize_jcs(env_fwd)
        assert adapter.sample_interval() == ClockInterval("2026-11-11T03:03:59Z", "2026-11-11T03:04:01Z")

        # 401 & 503 redact URL/token; CRLF in token rejected
        srv.state.status = 503
        with pytest.raises(AuthenticatedClockError, match="unexpected HTTP status 503") as exc_info:
            adapter.sample_attestation()
        assert "clk-secret-tok" not in str(exc_info.value) and "127.0.0.1" not in str(exc_info.value)
        bad_tok_adapter = SignedHttpClockAdapter(
            cfg, store=store, signature_verifier=verifier, token_supplier=lambda: "bad\ntok"
        )
        with pytest.raises(AuthenticatedClockError, match="invalid bearer token"):
            bad_tok_adapter.sample_attestation()
