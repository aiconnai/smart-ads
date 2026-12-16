"""Pure signing issuer for ``smart_ads/clock_attestation/v1`` envelopes (NON-PRODUCTION).

``ClockAttestationIssuer`` never reads an ambient clock and never touches key material on disk:
time (``now_us`` + ``uncertainty_ms``) comes from an injected ``ClockSourcePort`` and the Ed25519
signature from an injected ``Callable[[bytes], bytes]`` that receives the exact P1 signing message
``UTF8(domain_prefix) || 0x00 || SHA-256(RFC8785(preimage))`` and returns 64 raw signature bytes.

Guarantees per issued envelope:

* ``0 <= uncertainty_ms <= max_uncertainty_ms <= 1000``;
* a strict monotonic floor: ``now_us`` and the interval lower bound both strictly increase across
  issues, so a ``require_strict_monotonicity`` consumer accepts every issued envelope (a stalled or
  rewound source fails closed and nothing is signed);
* an optional client ``challenge_nonce`` is bound inside the signed ``attestation_id`` as
  ``challenge_attestation_id(nonce)`` (the schema is closed, so no unsigned echo is used);
* the envelope passes ``ClockAttestation.from_dict(require_signed=True)`` and ``verify_freshness``
  before it is returned.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import datetime
import re
import threading
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, p1_content_digest, p1_signing_message
from smart_ads.contracts.scalars import ClosedValidationError, validate_ed25519_key_id
from smart_ads.ports.cell_runtime import ClockAttestation
from tools.readiness_ops.authenticated_clock import challenge_attestation_id

_CLOCK_DOMAIN_PREFIX: Final[str] = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
_KEY_REG_SCHEMA: Final[str] = "smart_ads/key_authorization_registry/v1"
_US_PER_S: Final[int] = 1_000_000
_MAX_UNCERTAINTY_MS: Final[int] = 1000
_ISSUER_REF_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
_UNIX_EPOCH: Final[datetime.datetime] = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_B64_ALPHABET: Final[bytes] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_MIN_EPOCH_US: Final[int] = 946_684_800 * _US_PER_S  # 2000-01-01T00:00:00Z: reject zero/garbage sources
_MAX_EPOCH_US: Final[int] = 253_402_300_799 * _US_PER_S  # 9999-12-31T23:59:59Z


class ClockIssuerError(ClosedValidationError):
    """Redacted issuer failure; nothing was signed."""


@dataclass(frozen=True, slots=True)
class ClockReading:
    """One reading of the trusted time source: UTC epoch microseconds and its uncertainty."""

    now_us: int
    uncertainty_ms: int

    def __post_init__(self) -> None:
        if type(self.now_us) is not int or not (_MIN_EPOCH_US <= self.now_us <= _MAX_EPOCH_US):
            raise ClockIssuerError("clock_issuer: now_us must be int epoch micros within 2000..9999")
        if type(self.uncertainty_ms) is not int or not (0 <= self.uncertainty_ms <= _MAX_UNCERTAINTY_MS):
            raise ClockIssuerError("clock_issuer: uncertainty_ms must be int in 0..1000")


@runtime_checkable
class ClockSourcePort(Protocol):
    """Injected trusted time source (GPS/PTP/NTS daemon adapter); the issuer never reads a wall clock."""

    def read_clock(self) -> ClockReading: ...


@dataclass(frozen=True, slots=True)
class ClockIssuerConfig:
    """Static issuer identity and envelope policy."""

    key_id: str
    key_registry_snapshot_locator: ArtifactLocator
    issuer_ref: str = "issuer"
    max_uncertainty_ms: int = _MAX_UNCERTAINTY_MS
    maximum_age_seconds: int = 60
    validity_slack_seconds: int = 2

    def __post_init__(self) -> None:
        try:
            validate_ed25519_key_id(self.key_id, field_name="clock_issuer.key_id")
        except ClosedValidationError:
            raise ClockIssuerError("clock_issuer: invalid key_id") from None
        loc = self.key_registry_snapshot_locator
        if type(loc) is not ArtifactLocator or loc.artifact_type != _KEY_REG_SCHEMA:
            raise ClockIssuerError("clock_issuer: key_registry_snapshot_locator must reference key registry")
        if type(self.issuer_ref) is not str or _ISSUER_REF_RE.fullmatch(self.issuer_ref) is None:
            raise ClockIssuerError("clock_issuer: issuer_ref must match [A-Za-z0-9_-]{1,64}")
        if type(self.max_uncertainty_ms) is not int or not (0 <= self.max_uncertainty_ms <= _MAX_UNCERTAINTY_MS):
            raise ClockIssuerError("clock_issuer: max_uncertainty_ms must be 0..1000")
        if type(self.validity_slack_seconds) is not int or not (0 <= self.validity_slack_seconds <= 300):
            raise ClockIssuerError("clock_issuer: validity_slack_seconds must be 0..300")
        floor_age = 2 * self.max_uncertainty_ms // 1000 + 2 + self.validity_slack_seconds
        if type(self.maximum_age_seconds) is not int or not (floor_age <= self.maximum_age_seconds <= 3600):
            raise ClockIssuerError("clock_issuer: maximum_age_seconds too small for uncertainty/slack or > 3600")


def _utc6(micros: int) -> str:
    dt = _UNIX_EPOCH + datetime.timedelta(microseconds=micros)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"


def _utc_seconds(micros: int, *, ceil: bool) -> str:
    sec = -(-micros // _US_PER_S) if ceil else micros // _US_PER_S
    return (_UNIX_EPOCH + datetime.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(raw: bytes) -> str:
    """RFC 4648 standard padded base64 without importing ``base64`` (outside the hygiene allowlist)."""
    out = bytearray()
    for idx in range(0, len(raw), 3):
        chunk = raw[idx : idx + 3]
        val = int.from_bytes(chunk + b"\x00" * (3 - len(chunk)), "big")
        quad = [_B64_ALPHABET[(val >> shift) & 0x3F] for shift in (18, 12, 6, 0)]
        out.extend(quad[: len(chunk) + 1] + [ord("=")] * (3 - len(chunk)))
    return out.decode("ascii")


class ClockAttestationIssuer:
    """Issue signed ``clock_attestation/v1`` envelopes from an injected source and signer."""

    def __init__(
        self,
        config: ClockIssuerConfig,
        *,
        clock_source: ClockSourcePort | Callable[[], ClockReading],
        signer: Callable[[bytes], bytes],
        floor_us: int | None = None,
    ) -> None:
        if type(config) is not ClockIssuerConfig:
            raise ClockIssuerError("clock_issuer: expected ClockIssuerConfig")
        if isinstance(signer, (str, bytes, bytearray)) or not callable(signer) or hasattr(signer, "__fspath__"):
            raise ClockIssuerError("clock_issuer: signer must be a Callable[[bytes], bytes], never key material or a path")
        if isinstance(clock_source, ClockSourcePort):
            self._read: Callable[[], ClockReading] = clock_source.read_clock
        elif callable(clock_source):
            self._read = clock_source
        else:
            raise ClockIssuerError("clock_issuer: clock_source must be ClockSourcePort or callable")
        if floor_us is not None and type(floor_us) is not int:
            raise ClockIssuerError("clock_issuer: floor_us must be int or None")
        self._config, self._signer = config, signer
        self._lock = threading.Lock()
        self._last_now_us: int | None = floor_us
        self._last_lower_us: int | None = floor_us

    def _reading(self) -> ClockReading:
        try:
            reading = self._read()
        except Exception:  # noqa: BLE001 - redact source internals, including typed errors it raises
            raise ClockIssuerError("clock_issuer: clock source failed") from None
        if type(reading) is not ClockReading:
            raise ClockIssuerError("clock_issuer: clock source must return ClockReading")
        if reading.uncertainty_ms > self._config.max_uncertainty_ms:
            raise ClockIssuerError("clock_issuer: uncertainty_ms exceeds configured maximum")
        return reading

    def _check_floor(self, now_us: int, lower_us: int) -> None:
        if self._last_now_us is not None and now_us <= self._last_now_us:
            raise ClockIssuerError("clock_issuer: now_us not strictly above monotonic floor")
        if self._last_lower_us is not None and lower_us <= self._last_lower_us:
            raise ClockIssuerError("clock_issuer: lower bound not strictly above monotonic floor")

    def _body(self, reading: ClockReading, challenge_nonce: str | None) -> dict[str, Any]:
        unc_us = reading.uncertainty_ms * 1000
        lower, upper = reading.now_us - unc_us, reading.now_us + unc_us
        cfg = self._config
        att_id = (
            challenge_attestation_id(challenge_nonce)
            if challenge_nonce is not None
            else f"clock:{cfg.issuer_ref}.{reading.now_us}"
        )
        unsigned = P1Integrity(key_id=cfg.key_id, key_registry_snapshot_locator=cfg.key_registry_snapshot_locator)
        return {
            "$schema": ClockAttestation.SCHEMA,
            "attestation_id": att_id,
            "now_utc": _utc6(reading.now_us),
            "uncertainty_ms": reading.uncertainty_ms,
            "issued_at_utc": _utc_seconds(lower, ceil=False),
            "valid_until_utc": _utc_seconds(upper + cfg.validity_slack_seconds * _US_PER_S, ceil=True),
            "maximum_age_seconds": cfg.maximum_age_seconds,
            "integrity": unsigned.to_dict(),
        }

    def _sign(self, body: dict[str, Any]) -> dict[str, Any]:
        message = p1_signing_message(body, _CLOCK_DOMAIN_PREFIX)
        try:
            sig = self._signer(message)
        except Exception:  # noqa: BLE001 - never leak signer internals
            raise ClockIssuerError("clock_issuer: signer failed") from None
        if type(sig) is not bytes or len(sig) != 64:
            raise ClockIssuerError("clock_issuer: signer must return 64 raw Ed25519 signature bytes")
        cfg = self._config
        integ = P1Integrity(cfg.key_id, cfg.key_registry_snapshot_locator, p1_content_digest(body), _b64(sig))
        return {**body, "integrity": integ.to_dict()}

    def issue(self, *, challenge_nonce: str | None = None) -> dict[str, Any]:
        """Read the source, enforce bounds and the monotonic floor, sign, self-verify, and return the envelope."""
        with self._lock:
            reading = self._reading()
            lower_us = reading.now_us - reading.uncertainty_ms * 1000
            self._check_floor(reading.now_us, lower_us)
            signed = self._sign(self._body(reading, challenge_nonce))
            try:
                att = ClockAttestation.from_dict(signed, require_signed=True)
                att.verify_freshness(configured_max_uncertainty_ms=self._config.max_uncertainty_ms)
            except ClosedValidationError:
                raise ClockIssuerError("clock_issuer: issued envelope failed self-verification") from None
            self._last_now_us, self._last_lower_us = reading.now_us, lower_us
            return signed
