from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from http.client import HTTPConnection, HTTPSConnection
import shutil
import socket
import ssl
import subprocess
from types import SimpleNamespace

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, loads_strict_json, p1_signing_message
from smart_ads.ports.cell_runtime import ClockAttestation
from tools.governance._openssl_ed25519 import try_sign_ed25519_pem, try_verify_ed25519
from tools.readiness_ops.authenticated_clock import (
    AuthenticatedClockError, SignedHttpClockConfig,
)
from tools.runtime_host import clock_entrypoint, clock_server
from tools.runtime_host.clock_client import SignedHttpClockAdapter
from tools.runtime_host.clock_server import (
    ClockAttestationService, ClockConfig, ClockHostError, ClockHttpServer, ClockSyncSample, MemoryClockFloor, SqliteClockFloor,
    main, parse_challenged_attestation,
)

_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_PRIVATE = bytes.fromhex("302e020100300506032b657004220420") + bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
_BASE = datetime(2026, 12, 15, 12, 0, 0, 123456, tzinfo=timezone.utc)
_DOMAIN = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
_CONFIG = ClockConfig(
    "key:ed25519:" + hashlib.sha256(_PUBLIC).hexdigest(),
    ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "a" * 64),
)


def _sample(now=_BASE):
    return ClockSyncSample(now, 250, True)


@pytest.fixture
def ed25519(tmp_path):
    key = tmp_path / "synthetic-private.pem"
    key.write_bytes(b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(_PRIVATE) + b"\n-----END PRIVATE KEY-----\n")
    openssl = shutil.which("openssl")

    def sign(message: bytes) -> bytes:
        signature = try_sign_ed25519_pem(key, message)
        if signature is not None:
            return signature
        assert openssl is not None
        data = tmp_path / "message.bin"
        data.write_bytes(message)
        return subprocess.run(
            [openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(data)],
            capture_output=True, check=True,
        ).stdout

    def verify(message: bytes, signature: bytes) -> bool:
        result = try_verify_ed25519(_PUBLIC, message, signature)
        if result is not None:
            return result
        assert openssl is not None
        public, data, sig = (tmp_path / name for name in ("public.der", "message.bin", "signature.bin"))
        public.write_bytes(bytes.fromhex("302a300506032b6570032100") + _PUBLIC)
        data.write_bytes(message)
        sig.write_bytes(signature)
        return subprocess.run(
            [openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(public),
             "-in", str(data), "-sigfile", str(sig)],
            capture_output=True,
        ).returncode == 0

    return sign, verify


def request(port, method, path, body=None, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        with conn.getresponse() as response:
            raw = response.read()
            doc = loads_strict_json(raw)
            assert canonicalize_jcs(doc) == raw
            assert response.getheader("Cache-Control") == "no-store"
            assert response.getheader("X-Effect-Authorized") == "false"
            if response.status == 200 and headers and "X-Smart-Ads-Clock-Challenge" in headers:
                assert response.getheader("X-Smart-Ads-Clock-Challenge") == headers["X-Smart-Ads-Clock-Challenge"]
            return response.status, doc
    finally:
        conn.close()


def test_threaded_clock_signed_post_and_get_validate_challenge_and_p1(http_loopback, ed25519) -> None:
    sign, verify = ed25519
    samples = iter([_BASE, _BASE + timedelta(microseconds=1), _BASE])
    service = ClockAttestationService(_CONFIG, signer=sign, floor=MemoryClockFloor(), sample_provider=lambda: _sample(next(samples)))
    with http_loopback(lambda: ClockHttpServer(service)) as port:
        assert request(port, "GET", "/healthz") == (200, {"effect_authorized": False, "status": "ok"})
        for bad_url in (
            "/clock/attestation",
            "/clock/attestation?nonce=first-clock-nonce&nonce=second-clock-nonce",
            "/clock/attestation?nonce=",
            "/clock/attestation?extra=ok",
        ):
            assert request(port, "GET", bad_url)[0] == 400
        duplicates = b'{"challenge_nonce":"first-clock-nonce","challenge_nonce":"second-clock-nonce"}'
        assert request(port, "POST", "/clock/attestation", duplicates, {"Content-Type": "application/json"})[0] == 400
        assert request(port, "POST", "/clock/attestation", b"x" * 1025, {"Content-Type": "application/json"})[0] == 400
        status, get = request(port, "GET", "/clock/attestation?nonce=first-clock-nonce")
        assert status == 200
        status, post = request(
            port, "POST", "/clock/attestation", b'{"challenge_nonce":"second-clock-nonce"}', {"Content-Type": "application/json"},
        )
        assert status == 200
        for nonce, envelope in (("first-clock-nonce", get), ("second-clock-nonce", post)):
            att = parse_challenged_attestation(envelope, nonce=nonce)
            assert att.uncertainty_ms == 250
            assert att.integrity is not None
            assert verify(p1_signing_message(att.to_dict(), _DOMAIN), base64.b64decode(att.integrity.signature_base64))
            with pytest.raises(ClockHostError):
                other = "other-clock-nonce"
                parse_challenged_attestation({**envelope, "challenge_nonce": other}, nonce=other)
        assert request(port, "GET", "/clock/attestation?nonce=third-clock-nonce")[0] == 503


def test_sqlite_floor_survives_restart_and_rejects_equal_or_backwards_time(tmp_path, ed25519) -> None:
    sign, _ = ed25519
    path = str(tmp_path / "floor.sqlite")
    cfg = replace(_CONFIG, require_challenge_nonce=False)
    service = ClockAttestationService(cfg, signer=sign, floor=SqliteClockFloor(path, initialize=True), sample_provider=_sample)
    doc = loads_strict_json(service.attest(None, legacy_get=True))
    assert ClockAttestation.from_dict(doc, require_signed=True).now_utc.endswith(".123456Z")
    restarted = ClockAttestationService(cfg, signer=sign, floor=SqliteClockFloor(path), sample_provider=_sample)
    with pytest.raises(ClockHostError, match="unavailable"):
        restarted.attest("after-clock-restart")
    advanced = ClockAttestationService(
        cfg, signer=sign, floor=SqliteClockFloor(path), sample_provider=lambda: _sample(_BASE + timedelta(seconds=1)),
    )
    nonce = "advanced-clock-nonce"
    assert parse_challenged_attestation(loads_strict_json(advanced.attest(nonce)), nonce=nonce)


def test_signer_failure_does_not_emit_secret_or_consume_floor(http_loopback) -> None:
    def bad_signer(_message):
        raise RuntimeError("synthetic-private-config")

    floor = MemoryClockFloor()
    bad = ClockAttestationService(_CONFIG, signer=bad_signer, floor=floor, sample_provider=_sample)
    with http_loopback(lambda: ClockHttpServer(bad)) as port:
        assert request(port, "GET", "/clock/attestation?nonce=valid-clock-nonce") == (
            503, {"effect_authorized": False, "error": "request_rejected"},
        )
    good = ClockAttestationService(_CONFIG, signer=lambda _: b"s" * 64, floor=floor, sample_provider=_sample)
    assert good.attest("valid-clock-nonce")


def test_clock_startup_and_configuration_fail_closed(capsys) -> None:
    with pytest.raises(ClockHostError, match="invalid service configuration"):
        replace(_CONFIG, max_uncertainty_ms=1001)
    assert main({"SMART_ADS_CLOCK_KEY_REGISTRY": "synthetic-secret"}) == 2
    assert capsys.readouterr().err == '{"effect_authorized":false,"error":"clock_startup_failed"}\n'


def test_clock_header_challenge_emits_direct_attestation_for_signed_adapter(http_loopback, ed25519) -> None:
    sign, verify = ed25519
    challenge = "first_clock-challenge"
    expected_id = "clock:challenge." + hashlib.sha256(b"smart_ads/clock_challenge/v1\x00" + challenge.encode("ascii")).hexdigest()
    service = ClockAttestationService(_CONFIG, signer=sign, floor=MemoryClockFloor(), sample_provider=_sample)
    with http_loopback(lambda: ClockHttpServer(service)) as port:
        status, doc = request(port, "GET", "/clock/attestation", headers={"X-Smart-Ads-Clock-Challenge": challenge})
        assert status == 200
        att = ClockAttestation.from_dict(doc, require_signed=True)
        assert att.attestation_id == expected_id
        assert att.integrity is not None
        assert verify(p1_signing_message(att.to_dict(), _DOMAIN), base64.b64decode(att.integrity.signature_base64))
        assert request(port, "GET", "/clock/attestation", headers={"X-Smart-Ads-Clock-Challenge": "x" * 129})[0] == 400


@pytest.mark.parametrize("challenge", ["aBcDeF01234567_-", "x" * 128])
def test_header_challenge_accepts_t3_nonce_limits(http_loopback, challenge) -> None:
    service = ClockAttestationService(_CONFIG, signer=lambda _: b"s" * 64, floor=MemoryClockFloor(), sample_provider=_sample)
    with http_loopback(lambda: ClockHttpServer(service)) as port:
        assert request(port, "GET", "/clock/attestation", headers={"X-Smart-Ads-Clock-Challenge": challenge})[0] == 200
        assert request(port, "GET", "/clock/attestation", headers={"X-Smart-Ads-Clock-Challenge": "non-ascii-nonce-é"})[0] == 400
        assert request(port, "GET", "/clock/attestation?nonce=other-clock-nonce", headers={"X-Smart-Ads-Clock-Challenge": challenge})[0] == 400


def test_signed_adapter_interoperates_and_refuses_a_replayed_envelope(http_loopback, ed25519, monkeypatch) -> None:
    sign, verify = ed25519
    first, second = "first-clock-nonce", "second-clock-nonce"
    challenges = iter([first, first, second])
    monkeypatch.setattr("tools.runtime_host.clock_client.secrets.token_urlsafe", lambda _: next(challenges))
    service = ClockAttestationService(_CONFIG, signer=sign, floor=MemoryClockFloor(), sample_provider=_sample)
    store = InMemoryCellObjectStore()

    class Verifier:
        def verify_p1_envelope_signature(self, *, envelope, domain_prefix, store):
            sig = base64.b64decode(envelope["integrity"]["signature_base64"])
            assert verify(p1_signing_message(envelope, domain_prefix), sig)

    with http_loopback(lambda: ClockHttpServer(service)) as port:
        config = SignedHttpClockConfig(
            f"http://127.0.0.1:{port}/clock/attestation", allow_insecure_loopback_http=True,
            pinned_key_registry_locator=_CONFIG.key_registry_locator,
        )
        kwargs = {"store": store, "signature_verifier": Verifier()}
        assert request(port, "GET", "/clock/attestation")[0] == 400
        assert SignedHttpClockAdapter(config, **kwargs).sample_attestation().uncertainty_ms == 250

    # Serve the same valid signed bytes regardless of the new request challenge.
    replay = ClockAttestationService(_CONFIG, signer=sign, floor=MemoryClockFloor(), sample_provider=_sample)
    payload = replay.attest(None, direct_header_challenge=first)
    replay.attest = lambda *args, **kwargs: payload
    with http_loopback(lambda: ClockHttpServer(replay)) as port:
        adapter = SignedHttpClockAdapter(replace(config, endpoint_url=f"http://127.0.0.1:{port}/clock/attestation"), **kwargs)
        assert adapter.sample_attestation().uncertainty_ms == 250
        with pytest.raises(AuthenticatedClockError, match="challenge mismatch"):
            adapter.sample_attestation()


@pytest.mark.parametrize("bad_sample", [
    None, ClockSyncSample(_BASE, 10, False), ClockSyncSample(_BASE, 501, True),
    ClockSyncSample(_BASE, True, True), ClockSyncSample(_BASE, -1, True),
])
def test_bad_sync_sample_returns_503_without_signing_or_advancing(http_loopback, bad_sample) -> None:
    samples = iter([bad_sample, _sample()])
    signed = []
    cfg = replace(_CONFIG, max_uncertainty_ms=500)
    service = ClockAttestationService(
        cfg, signer=lambda message: signed.append(message) or b"p" * 64,
        floor=MemoryClockFloor(), sample_provider=lambda: next(samples),
    )
    with http_loopback(lambda: ClockHttpServer(service)) as port:
        assert request(port, "GET", "/clock/attestation?nonce=unhealthy-clock-nonce")[0] == 503
        assert not signed
        status, doc = request(port, "GET", "/clock/attestation?nonce=healthy-clock-nonce")
        assert status == 200 and doc["attestation"]["uncertainty_ms"] == 250


def test_persistent_floor_requires_explicit_initialization_and_cannot_recreate_it(tmp_path) -> None:
    path = tmp_path / "floor.sqlite"
    with pytest.raises(ClockHostError, match="persistent floor unavailable"):
        SqliteClockFloor(str(path))
    assert not path.exists()
    floor = SqliteClockFloor(str(path), initialize=True)
    assert floor.advance(1)
    path.unlink()
    with pytest.raises(ClockHostError, match="persistent floor unavailable"):
        floor.advance(2)
    assert not path.exists()


def test_clock_entrypoint_requires_sync_factory_and_honors_port_and_tls(monkeypatch, tmp_path, capsys) -> None:
    env = {
        "SMART_ADS_CLOCK_KEY_ID": _CONFIG.key_id,
        "SMART_ADS_CLOCK_KEY_REGISTRY": canonicalize_jcs(_CONFIG.key_registry_locator.to_dict()).decode(),
        "SMART_ADS_CLOCK_FLOOR_PATH": str(tmp_path / "floor.sqlite"),
        "SMART_ADS_CLOCK_INITIALIZE_FLOOR": "1",
        "PORT": "8765",
    }
    sign = lambda: lambda _: b"s" * 64
    assert clock_entrypoint.main(env, signer_supplier=sign) == 2
    assert "clock_startup_failed" in capsys.readouterr().err

    created = []

    class Server:
        def __init__(self, service, **kwargs):
            assert service.require_challenge_nonce is True
            assert service.attest("startup-clock-nonce")
            created.append(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def serve_forever(self):
            pass

    monkeypatch.setattr(clock_server, "ClockHttpServer", Server)
    monkeypatch.setattr(clock_server, "load_factory", lambda spec: lambda: _sample)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda ctx, cert, key: created.append((cert, key)))
    env.update({
        "SMART_ADS_CLOCK_SYNC_SAMPLE_FACTORY": "example:factory",
        "SMART_ADS_CLOCK_TLS_CERT": "/tmp/certificate.pem", "SMART_ADS_CLOCK_TLS_KEY": "/tmp/key.pem",
    })
    assert clock_entrypoint.main(env, signer_supplier=sign) == 0
    assert created[0] == ("/tmp/certificate.pem", "/tmp/key.pem")
    assert created[1]["host"] == "127.0.0.1" and created[1]["port"] == 8765
    assert created[1]["tls"].minimum_version == ssl.TLSVersion.TLSv1_2


def test_clock_listener_bounds_workers_before_tls_or_http(monkeypatch) -> None:
    monkeypatch.setattr(ClockHttpServer, "server_bind", lambda _: None)
    monkeypatch.setattr(ClockHttpServer, "server_activate", lambda _: None)
    workers = []
    monkeypatch.setattr(clock_server.threading, "Thread", lambda **kwargs: SimpleNamespace(start=lambda: workers.append(kwargs)))
    with ClockHttpServer(None, max_concurrent_requests=1) as server:
        with socket.socket() as admitted, socket.socket() as refused, socket.socket() as next_request:
            server.process_request(admitted, ())
            server.process_request(refused, ())
            assert refused.fileno() == -1 and len(workers) == 1
            monkeypatch.setattr(server, "process_request_thread", lambda *_: None)
            workers[0]["target"](*workers[0]["args"])
            server.process_request(next_request, ())
            assert len(workers) == 2


def test_clock_serves_header_challenge_over_verified_tls(tmp_path, http_loopback) -> None:
    key, certificate = tmp_path / "tls.key", tmp_path / "tls.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(certificate)],
        capture_output=True, check=True, timeout=15,
    )
    tls = clock_server._tls_context({"SMART_ADS_CLOCK_TLS_CERT": str(certificate), "SMART_ADS_CLOCK_TLS_KEY": str(key)})
    trust = ssl.create_default_context(cafile=str(certificate))
    service = ClockAttestationService(_CONFIG, signer=lambda _: b"s" * 64, floor=MemoryClockFloor(), sample_provider=_sample)
    with http_loopback(lambda: ClockHttpServer(service, tls=tls)) as port:
        conn = HTTPSConnection("127.0.0.1", port, context=trust, timeout=5)
        try:
            nonce = "verified-tls-nonce"
            conn.request("GET", "/clock/attestation", headers={"X-Smart-Ads-Clock-Challenge": nonce})
            with conn.getresponse() as response:
                assert response.status == 200 and response.getheader("X-Smart-Ads-Clock-Challenge") == nonce
                assert ClockAttestation.from_dict(loads_strict_json(response.read()), require_signed=True)
        finally:
            conn.close()
