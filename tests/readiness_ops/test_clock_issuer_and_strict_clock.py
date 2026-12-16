"""``ClockAttestationIssuer`` (real Ed25519) and strict ``SignedHttpClockAdapter`` modes over loopback."""
from __future__ import annotations

import base64
from collections.abc import Callable
import copy
import http.server
from pathlib import Path
import subprocess
import threading
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts import ArtifactLocator, ClosedValidationError, canonicalize_jcs
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.provider_runtime._world import us
from tools.governance import p1 as gov_p1
from tools.readiness_ops import (
    CLOCK_CHALLENGE_HEADER,
    AuthenticatedClockError,
    ClockAttestationIssuer,
    ClockIssuerConfig,
    ClockIssuerError,
    ClockReading,
    ClockReplayAndFloorState,
    SignedHttpClockAdapter,
    SignedHttpClockConfig,
    challenge_attestation_id,
)
from tools.readiness_ops.clock_issuer import _b64

DOMAIN = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
T0 = us("2026-11-11T03:02:00Z")
NONCE_A = "nonce-AAAAAAAAAAAAAAAA"
NONCE_B = "nonce-BBBBBBBBBBBBBBBB"


class _Key:
    def __init__(self, directory: Path) -> None:
        self.pem = directory / "clock.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.pem)], check=True, capture_output=True)
        self.raw32 = gov_p1.raw_public_key_from_pem(self.pem)
        self.key_id = gov_p1.key_id_for(self.raw32)
        self.sign_calls = 0

    def sign(self, message: bytes) -> bytes:
        self.sign_calls += 1
        return gov_p1._openssl_sign(self.pem, message)  # noqa: SLF001 - test-only signer callable


class _Ed25519Verifier:
    """Real Ed25519 P1SignatureVerifierPort pinned to one raw public key."""

    def __init__(self, raw32: bytes) -> None:
        self.raw32 = raw32

    def verify_p1_envelope_signature(self, *, envelope: Any, domain_prefix: str, store: Any) -> None:
        try:
            gov_p1.verify_envelope(copy.deepcopy(dict(envelope)), domain_prefix, self.raw32)
        except (KeyError, ValueError):
            raise ClosedValidationError("verifier: Ed25519 verification failed") from None


class _Source:
    def __init__(self, *readings: ClockReading | Exception) -> None:
        self.readings, self.calls = list(readings), 0

    def read_clock(self) -> ClockReading:
        item = self.readings[min(self.calls, len(self.readings) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture(scope="module")
def key(tmp_path_factory: pytest.TempPathFactory) -> _Key:
    return _Key(tmp_path_factory.mktemp("clock_key"))


def _registry(store: InMemoryCellObjectStore, key_id: str, tag: str = "a") -> ArtifactLocator:
    return store.put_json_artifact("smart_ads/key_authorization_registry/v1", {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [key_id], "tag": tag})


def _issuer(key: _Key, reg: ArtifactLocator, *readings: ClockReading | Exception, **cfg: Any) -> ClockAttestationIssuer:
    return ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg, **cfg), clock_source=_Source(*readings), signer=key.sign)


def test_issuer_signs_verifiable_bounded_envelopes_and_binds_challenge(key: _Key) -> None:
    reg = _registry(InMemoryCellObjectStore(), key.key_id)
    issuer = _issuer(key, reg, ClockReading(T0 + 500_000, 250), ClockReading(T0 + 2_000_000, 1000))
    env = issuer.issue()
    gov_p1.verify_envelope(copy.deepcopy(env), DOMAIN, key.raw32)
    att = ClockAttestation.from_dict(env, require_signed=True)
    assert (att.now_utc, att.uncertainty_ms, att.attestation_id) == ("2026-11-11T03:02:00.500000Z", 250, f"clock:issuer.{T0 + 500_000}")
    assert att.verify_freshness(configured_max_uncertainty_ms=250) == (T0 + 250_000, T0 + 750_000)
    bound = issuer.issue(challenge_nonce=NONCE_A)
    gov_p1.verify_envelope(copy.deepcopy(bound), DOMAIN, key.raw32)
    assert bound["attestation_id"] == challenge_attestation_id(NONCE_A) != challenge_attestation_id(NONCE_B)
    for raw in (b"", b"a", b"ab", b"abc", bytes(range(64)), bytes(range(256))):
        assert _b64(raw) == base64.b64encode(raw).decode("ascii")


@pytest.mark.parametrize(
    ("readings", "fragment"),
    [
        ((ClockReading(T0, 100), ClockReading(T0, 100)), "strictly above monotonic floor"),
        ((ClockReading(T0, 100), ClockReading(T0 - 1, 100)), "strictly above monotonic floor"),
        ((ClockReading(T0, 100), ClockReading(T0 + 1_000, 900)), "lower bound not strictly above monotonic floor"),
        ((ClockReading(T0, 100), ClockReading(T0 + 1_000, 101)), "lower bound not strictly above monotonic floor"),
        ((ClockReading(T0, 100), RuntimeError("source secret")), "clock_issuer: clock source failed$"),
        ((ClockReading(T0, 100), ClockIssuerError("source secret")), "clock_issuer: clock source failed$"),
        ((ClockReading(T0, 100), ClosedValidationError("source secret")), "clock_issuer: clock source failed$"),
    ],
    ids=["replay", "rewind", "lower_regress", "lower_equal", "source_error", "typed_issuer_error", "typed_contract_error"],
)
def test_issuer_monotonic_floor_fails_closed_without_signing(key: _Key, readings: tuple[Any, ...], fragment: str) -> None:
    issuer = _issuer(key, _registry(InMemoryCellObjectStore(), key.key_id), *readings)
    issuer.issue()
    before = key.sign_calls
    with pytest.raises(ClockIssuerError, match=fragment) as err:
        issuer.issue()
    assert key.sign_calls == before and "secret" not in str(err.value)


def test_issuer_rejects_out_of_bounds_uncertainty_bad_signers_and_key_material(key: _Key, tmp_path: Path) -> None:
    reg = _registry(InMemoryCellObjectStore(), key.key_id)
    with pytest.raises(ClockIssuerError, match="0..1000"):
        ClockReading(T0, 1001)
    with pytest.raises(ClockIssuerError, match="0..1000"):
        ClockReading(T0, -1)
    with pytest.raises(ClockIssuerError, match="max_uncertainty_ms"):
        ClockIssuerConfig(key.key_id, reg, max_uncertainty_ms=1001)
    with pytest.raises(ClockIssuerError, match="exceeds configured maximum"):
        _issuer(key, reg, ClockReading(T0, 600), max_uncertainty_ms=500).issue()
    with pytest.raises(ClockIssuerError, match="key registry"):
        ClockIssuerConfig(key.key_id, ArtifactLocator.from_digest("smart_ads/other/v1", "sha256:" + "1" * 64))
    for bad_signer in (str(key.pem), key.pem, key.pem.read_bytes()):
        with pytest.raises(ClockIssuerError, match="never key material"):
            ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 1)), signer=bad_signer)  # type: ignore[arg-type]
    short = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 1)), signer=lambda _m: b"x" * 63)
    with pytest.raises(ClockIssuerError, match="64 raw"):
        short.issue()
    with pytest.raises(AuthenticatedClockError, match="nonce"):
        _issuer(key, reg, ClockReading(T0, 1)).issue(challenge_nonce="short")
    floored = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 1)), signer=key.sign, floor_us=T0)
    with pytest.raises(ClockIssuerError, match="monotonic floor"):
        floored.issue()


class _IssuerServer:
    """Loopback clock endpoint answering with ``responder(challenge_header)`` bytes."""

    def __init__(self, responder: Callable[[str | None], bytes]) -> None:
        self.responder, self.seen_challenges = responder, []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def do_GET(self) -> None:
                challenge = self.headers.get(CLOCK_CHALLENGE_HEADER)
                outer.seen_challenges.append(challenge)
                body = outer.responder(challenge)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _Srv(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._httpd = _Srv(("127.0.0.1", 0), _Handler)
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/clock/attestation"

    def __enter__(self) -> _IssuerServer:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def test_strict_config_requires_registry_pin_and_bool_flags() -> None:
    with pytest.raises(AuthenticatedClockError, match="strict mode requires pinned_key_registry_locator"):
        SignedHttpClockConfig("https://clock.example.com/att", require_pinned_registry=True)
    with pytest.raises(AuthenticatedClockError, match="require_challenge_nonce must be bool"):
        SignedHttpClockConfig("https://clock.example.com/att", require_challenge_nonce=1)  # type: ignore[arg-type]
    loc = ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "2" * 64)
    cfg = SignedHttpClockConfig("https://clock.example.com/att", require_pinned_registry=True, pinned_key_registry_locator=loc)
    assert cfg.require_pinned_registry and not cfg.require_strict_monotonicity
    assert cfg.require_challenge_nonce is True and SignedHttpClockConfig("https://clock.example.com/att").require_challenge_nonce is True


def _strict_adapter(srv: _IssuerServer, store: Any, reg: ArtifactLocator, key: _Key, **kw: Any) -> SignedHttpClockAdapter:
    cfg = SignedHttpClockConfig(
        srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=reg, require_pinned_registry=True,
        require_strict_monotonicity=True, require_challenge_nonce=True,
    )
    return SignedHttpClockAdapter(cfg, store=store, signature_verifier=_Ed25519Verifier(key.raw32), **kw)


def test_strict_adapter_challenge_round_trip_mismatch_and_missing_nonce(key: _Key) -> None:
    store = InMemoryCellObjectStore()
    reg = _registry(store, key.key_id)
    readings = iter(ClockReading(T0 + i * 1_000_000, 100) for i in range(1, 50))
    issuer = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=lambda: next(readings), signer=key.sign)
    mode = {"echo": True}
    with _IssuerServer(lambda ch: canonicalize_jcs(issuer.issue(challenge_nonce=ch if mode["echo"] else NONCE_B))) as srv:
        nonces = iter(f"supplied-nonce-{i:04d}-xx" for i in range(100))
        adapter = _strict_adapter(srv, store, reg, key, challenge_supplier=lambda: next(nonces))
        att = adapter.sample_attestation(challenge_nonce=NONCE_A)
        assert att.attestation_id == challenge_attestation_id(NONCE_A) and srv.seen_challenges[-1] == NONCE_A
        state = adapter.get_authenticated_clock()
        assert state.attestation.attestation_id == challenge_attestation_id("supplied-nonce-0000-xx")
        mode["echo"] = False
        with pytest.raises(AuthenticatedClockError, match="echoed challenge nonce mismatch"):
            adapter.sample_attestation(challenge_nonce="nonce-CCCCCCCCCCCCCCCC")
        no_supplier = _strict_adapter(srv, store, reg, key)
        sent = len(srv.seen_challenges)
        with pytest.raises(AuthenticatedClockError, match="challenge nonce required"):
            no_supplier.sample_attestation()
        with pytest.raises(AuthenticatedClockError, match="nonce must be"):
            no_supplier.sample_attestation(challenge_nonce="bad\r\nX-Injected: 1")
        assert len(srv.seen_challenges) == sent


def test_strict_adapter_rejects_replay_regression_and_unpinned_registry(key: _Key) -> None:
    store = InMemoryCellObjectStore()
    reg, other_reg = _registry(store, key.key_id, "a"), _registry(store, key.key_id, "b")
    source = _Source(ClockReading(T0 + 10_000_000, 100), ClockReading(T0 + 20_000_000, 100))
    issuer = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=source, signer=key.sign)
    first, second = issuer.issue(), issuer.issue()
    early = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 100)), signer=key.sign).issue()
    foreign = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, other_reg), clock_source=_Source(ClockReading(T0 + 30_000_000, 100)), signer=key.sign).issue()
    served = {"doc": first}
    with _IssuerServer(lambda _ch: canonicalize_jcs(served["doc"])) as srv:
        cfg = SignedHttpClockConfig(srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=reg,
                                    require_pinned_registry=True, require_strict_monotonicity=True, require_challenge_nonce=False)
        strict = SignedHttpClockAdapter(cfg, store=store, signature_verifier=_Ed25519Verifier(key.raw32))
        lax = SignedHttpClockAdapter(SignedHttpClockConfig(srv.url, allow_insecure_loopback_http=True, require_challenge_nonce=False),
                                     store=store, signature_verifier=_Ed25519Verifier(key.raw32))
        assert strict.sample_attestation().now_utc == first["now_utc"]
        assert lax.sample_attestation() == lax.sample_attestation()  # non-strict tolerates an equal sample
        with pytest.raises(AuthenticatedClockError, match="strict monotonicity violated"):
            strict.sample_attestation()
        served["doc"] = second
        strict.sample_attestation()
        served["doc"] = early
        with pytest.raises(AuthenticatedClockError, match="regressed monotonically"):
            strict.sample_attestation()
        served["doc"] = foreign
        with pytest.raises(AuthenticatedClockError, match="untrusted attestation key registry locator"):
            strict.sample_attestation()
        served["doc"] = {**second, "uncertainty_ms": 99}
        with pytest.raises(AuthenticatedClockError, match="invalid or untrusted"):
            strict.sample_attestation()


def _counting_issuer(key: _Key, reg: ArtifactLocator, *, start_s: int = 1) -> ClockAttestationIssuer:
    readings = iter(ClockReading(T0 + i * 1_000_000, 100) for i in range(start_s, start_s + 50))
    return ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=lambda: next(readings), signer=key.sign)


def test_default_adapter_requires_a_nonce_and_never_sends_one_twice(key: _Key, monkeypatch: pytest.MonkeyPatch) -> None:
    """M8: the default config demands a challenge; a nonce is burned even when its request failed."""
    store = InMemoryCellObjectStore()
    reg = _registry(store, key.key_id)
    issuer = _counting_issuer(key, reg)
    broken = {"on": False}

    def respond(challenge: str | None) -> bytes:
        return b"{}" if broken["on"] else canonicalize_jcs(issuer.issue(challenge_nonce=challenge))

    with _IssuerServer(respond) as srv:
        def build(**kw: Any) -> SignedHttpClockAdapter:
            cfg = SignedHttpClockConfig(srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=reg)
            return SignedHttpClockAdapter(cfg, store=store, signature_verifier=_Ed25519Verifier(key.raw32), **kw)

        adapter = build()
        for sample in (adapter.sample_attestation, adapter.sample_interval, adapter.get_authenticated_clock):
            with pytest.raises(AuthenticatedClockError, match="challenge nonce required"):
                sample()
        assert srv.seen_challenges == []
        adapter.sample_attestation(challenge_nonce=NONCE_A)
        with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
            adapter.sample_attestation(challenge_nonce=NONCE_A)
        broken["on"] = True
        with pytest.raises(AuthenticatedClockError, match="invalid or untrusted"):
            adapter.sample_attestation(challenge_nonce=NONCE_B)
        broken["on"] = False
        with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
            adapter.sample_attestation(challenge_nonce=NONCE_B)
        assert srv.seen_challenges == [NONCE_A, NONCE_B]
        # A supplier that repeats itself is a replay too.
        stuck = build(challenge_supplier=lambda: NONCE_A)
        stuck.get_authenticated_clock()
        with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
            stuck.get_authenticated_clock()
        # The memory is bounded and fails closed when full; it never forgets a nonce to make room.
        monkeypatch.setattr("tools.readiness_ops.authenticated_clock.MAX_TRACKED_CHALLENGE_NONCES", 1)
        full = build()
        full.sample_attestation(challenge_nonce=NONCE_A)
        sent = len(srv.seen_challenges)
        with pytest.raises(AuthenticatedClockError, match="memory exhausted"):
            full.sample_attestation(challenge_nonce=NONCE_B)
        with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
            full.sample_attestation(challenge_nonce=NONCE_A)
        assert len(srv.seen_challenges) == sent


def test_replacement_adapter_with_shared_state_keeps_nonces_and_floor(key: _Key) -> None:
    """M8: a replayed signed response is refused by the adapter that replaces the one which accepted it."""
    store = InMemoryCellObjectStore()
    reg = _registry(store, key.key_id)
    issuer = _counting_issuer(key, reg)
    recorded: dict[str | None, bytes] = {}

    def respond(challenge: str | None) -> bytes:  # a replaying endpoint: the first answer to each nonce, for ever
        return recorded.setdefault(challenge, canonicalize_jcs(issuer.issue(challenge_nonce=challenge)))

    with _IssuerServer(respond) as srv:
        cfg = SignedHttpClockConfig(srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=reg)

        def build(**kw: Any) -> SignedHttpClockAdapter:
            return SignedHttpClockAdapter(cfg, store=store, signature_verifier=_Ed25519Verifier(key.raw32), **kw)

        old = build()
        old.sample_attestation(challenge_nonce=NONCE_A)
        old.sample_attestation(challenge_nonce=NONCE_B)
        replacement = build(replay_state=old.replay_state)
        sent = len(srv.seen_challenges)
        for nonce in (NONCE_A, NONCE_B):
            with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
                replacement.sample_attestation(challenge_nonce=nonce)
        assert len(srv.seen_challenges) == sent
        # The floor is carried too: a fresh nonce answered with an earlier time is a regression.
        early = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 100)), signer=key.sign)
        fresh = "nonce-CCCCCCCCCCCCCCCC"
        recorded[fresh] = canonicalize_jcs(early.issue(challenge_nonce=fresh))
        with pytest.raises(AuthenticatedClockError, match="regressed monotonically"):
            replacement.sample_attestation(challenge_nonce=fresh)
        # Sharing works in both directions, and the replacement still accepts new time.
        replacement.sample_attestation(challenge_nonce="nonce-DDDDDDDDDDDDDDDD")
        with pytest.raises(AuthenticatedClockError, match="challenge nonce replayed"):
            old.sample_attestation(challenge_nonce="nonce-DDDDDDDDDDDDDDDD")
        assert build().replay_state is not old.replay_state
        with pytest.raises(AuthenticatedClockError, match="replay_state must be"):
            build(replay_state=object())


def test_shared_floor_applies_strict_monotonicity_across_replacement() -> None:
    state = ClockReplayAndFloorState()
    state.advance_floor(10, 20, strict=False)
    state.advance_floor(10, 20, strict=False)
    for lower, now in ((10, 21), (11, 20)):
        with pytest.raises(AuthenticatedClockError, match="strict monotonicity violated"):
            state.advance_floor(lower, now, strict=True)
    state.advance_floor(11, 21, strict=True)
    with pytest.raises(AuthenticatedClockError, match="regressed monotonically"):
        state.advance_floor(10, 30, strict=False)


def test_concurrent_use_of_one_nonce_sends_a_single_request(key: _Key) -> None:
    store = InMemoryCellObjectStore()
    reg = _registry(store, key.key_id)
    issuer = _counting_issuer(key, reg)
    with _IssuerServer(lambda ch: canonicalize_jcs(issuer.issue(challenge_nonce=ch))) as srv:
        adapter = _strict_adapter(srv, store, reg, key)
        barrier, outcomes = threading.Barrier(4), []

        def run() -> None:
            barrier.wait()
            try:
                outcomes.append(adapter.sample_attestation(challenge_nonce=NONCE_A).attestation_id)
            except AuthenticatedClockError as exc:
                outcomes.append(str(exc))

        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert outcomes.count(challenge_attestation_id(NONCE_A)) == 1
        assert outcomes.count("clock_adapter: challenge nonce replayed") == 3
        assert srv.seen_challenges == [NONCE_A]


@pytest.mark.parametrize("exc_type", [RuntimeError, ClosedValidationError, AuthenticatedClockError, OSError])
def test_adapter_callback_exceptions_are_redacted_whatever_their_type(key: _Key, exc_type: type[Exception]) -> None:
    """M11: suppliers and the signature verifier may raise anything, including this package's own error types."""
    store = InMemoryCellObjectStore()
    reg = _registry(store, key.key_id)
    issuer = _counting_issuer(key, reg)

    def leak(*_a: Any, **_k: Any) -> Any:
        raise exc_type("vault://secret-path token=hunter2")

    class _LeakyVerifier:
        verify_p1_envelope_signature = staticmethod(leak)

    with _IssuerServer(lambda ch: canonicalize_jcs(issuer.issue(challenge_nonce=ch))) as srv:
        cfg = SignedHttpClockConfig(srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=reg)
        good = _Ed25519Verifier(key.raw32)
        cases = (
            (dict(signature_verifier=good, challenge_supplier=leak), None, "challenge supplier failed"),
            (dict(signature_verifier=good, token_supplier=leak), NONCE_A, "token supplier failed"),
            (dict(signature_verifier=_LeakyVerifier()), NONCE_A, "invalid or untrusted clock attestation"),
        )
        for kwargs, nonce, static in cases:
            with pytest.raises(AuthenticatedClockError) as err:
                SignedHttpClockAdapter(cfg, store=store, **kwargs).sample_attestation(challenge_nonce=nonce)  # type: ignore[arg-type]
            assert str(err.value) == f"clock_adapter: {static}"
            assert err.value.__cause__ is None and err.value.__suppress_context__


def test_issuer_signer_exceptions_are_redacted_and_leave_the_floor_untouched(key: _Key) -> None:
    reg = _registry(InMemoryCellObjectStore(), key.key_id)
    state = {"fail": True}

    def signer(message: bytes) -> bytes:
        if state["fail"]:
            raise ClockIssuerError("hsm pin 1234 rejected")
        return key.sign(message)

    issuer = ClockAttestationIssuer(ClockIssuerConfig(key.key_id, reg), clock_source=_Source(ClockReading(T0, 100)), signer=signer)
    with pytest.raises(ClockIssuerError) as err:
        issuer.issue()
    assert str(err.value) == "clock_issuer: signer failed" and err.value.__suppress_context__
    state["fail"] = False
    assert issuer.issue()["now_utc"] == "2026-11-11T03:02:00.000000Z"
