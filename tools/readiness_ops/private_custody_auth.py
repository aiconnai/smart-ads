"""NON-PRODUCTION. Persistent independent SQLite custody for H1 ``private_contract`` references.

Authenticates custody records, time samples, and reusable H2 receipts with RFC 2104 HMAC-SHA256 over
externally pinned synthetic keys. Enforces monotone sequences, durable revocations, irreversible
terminal states, authenticated time floors, and replay/rollback defenses. No result grants authority
(``effect_authorized: false``, ``dispatch_available: false``, ``authorization: "NOT_GRANTED"``).
See ``PRIVATE_CUSTODY.md``.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import datetime
import hashlib
import hmac
from pathlib import Path
import re
import threading
from typing import Any, Final

from smart_ads.contracts.gate3 import MAXIMUM_AGE_SECONDS, MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from tools.governance.decomposition_fs import coerce_nofollow_path_str, validate_dir_nofollow
from tools.provider_runtime.backends import sqlite3 as _sqlite3
from tools.readiness_ops import ceremony, private_contract
from tools.readiness_ops.ceremony_identity import _digest

ConnectionFactory = Callable[[], Any]

CUSTODY_RECORD_SCHEMA: Final[str] = "smart_ads/private_custody_record/v1"
CLOCK_SAMPLE_SCHEMA: Final[str] = "smart_ads/private_clock_sample/v1"
RECEIPT_SCHEMA: Final[str] = "smart_ads/private_receipt/v1"
ASSESSMENT_REPORT_SCHEMA: Final[str] = "smart_ads/private_custody_report/v1"
CUSTODY_RECORD_DOMAIN: Final[str] = "SMART-ADS:PRIVATE-CUSTODY-RECORD:V1\n"
CLOCK_SAMPLE_DOMAIN: Final[str] = "SMART-ADS:PRIVATE-CLOCK-SAMPLE:V1\n"
RECEIPT_DOMAIN: Final[str] = "SMART-ADS:PRIVATE-RECEIPT:V1\n"
_KEY_PIN_DOMAIN: Final[bytes] = b"SMART-ADS:PRIVATE-KEY-PIN:V1\x00"
_ROW_MAC_DOMAIN: Final[bytes] = b"SMART-ADS:PRIVATE-CUSTODY-ROW:V1\x00"
HMAC_ALGORITHM: Final[str] = "hmac-sha256"
MIN_SYNTHETIC_KEY_BYTES: Final[int] = 32
DEFAULT_CLOCK_MAX_AGE_SECONDS: Final[int] = 60
SCHEMA_VERSION: Final[int] = 1
TERMINAL_STATES: Final[frozenset[str]] = frozenset({"stopped", "terminated"})
FINAL_STATE: Final[str] = "terminated"
DENIED_AUTHORITY: Final[dict[str, Any]] = {"effect_authorized": False, "dispatch_available": False, "authorization": "NOT_GRANTED"}
ACTIONS: Final[dict[str, str]] = {
    "authenticated_clock": "Obter amostra de relógio sintética assinada, vigente e sem repetição",
    "custody": "Verificar integridade do banco independente, chave fixada e âncora de custódia",
    **private_contract.ACTIONS,
}

_SHA_RE: Final[re.Pattern[str]] = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_MAC_RE: Final[re.Pattern[str]] = re.compile(r"\Ahmac-sha256:[0-9a-f]{64}\Z")
_KEY_ID_RE: Final[re.Pattern[str]] = re.compile(r"\Akey:hmac-sha256:synthetic-[a-z0-9_-]{1,64}\Z")
_ROLE_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-z][a-z0-9_-]{0,63}\Z")
_CUSTODY_ID_RE: Final[re.Pattern[str]] = re.compile(r"\Acustody:synthetic-[a-z0-9_-]{1,64}\Z")
_SAMPLE_ID_RE: Final[re.Pattern[str]] = re.compile(r"\Aclock:synthetic-[a-z0-9_.:-]{1,96}\Z")
_RECEIPT_ID_RE: Final[re.Pattern[str]] = re.compile(r"\Areceipt:synthetic-[a-z0-9_.:-]{1,96}\Z")
_RECEIPT_KIND_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_NONCE_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9_-]{16,128}\Z")
_REVOKED_ITEM_RE: Final[re.Pattern[str]] = re.compile(
    r"\A(?:sha256:[0-9a-f]{64}|principal:[a-z0-9_-]{1,64}|slot:synthetic-[a-z0-9_-]{1,54})\Z"
)
_UNIX_EPOCH: Final[datetime.datetime] = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_INTEGRITY_KEYS: Final[frozenset[str]] = frozenset({"algorithm", "domain", "key_id", "content_digest", "signature"})
_CLOCK_KEYS: Final[frozenset[str]] = frozenset(
    {"$schema", "sample_id", "at", "uncertainty_ms", "issued_at_utc", "valid_until_utc", "maximum_age_seconds", "challenge", "integrity"}
)
_RECORD_KEYS: Final[frozenset[str]] = frozenset(
    {"$schema", "custody_id", "contract_digest", "subject_digest", "sequence", "predecessor_record_digest",
     "reference_digest", "reference", "clock_sample_digest", "recorded_at_utc", "recorded_uncertainty_ms", "reason", "integrity"}
)
_RECEIPT_KEYS: Final[frozenset[str]] = frozenset(
    {"$schema", "receipt_id", "receipt_kind", "role", "custody_id", "contract_digest", "subject_digest", "custody_sequence",
     "custody_record_digest", "reference_digest", "nonce", "time_floor", "clock_sample_digest", "issued_at_utc",
     "valid_until_utc", "payload", "authority", "integrity"}
)
_SQLITE_PRAGMAS: Final[tuple[str, ...]] = ("foreign_keys", "recursive_triggers")
_HIST_MATCH_COLS: Final[str] = "contract_digest, sequence, reference_digest, record_digest, state, floor_instant_us, floor_lower_us, row_mac"
_GUARD_MARKERS: Final[tuple[str, ...]] = (
    "custody_meta_", "custody_head_", "custody_history_", "custody_revocation_",
    "custody_clock_sample_", "custody_receipt_nonce_", "custody_revoked_key_", "foreign key constraint",
)
_REPLAY_TABLES: Final[tuple[str, ...]] = ("custody_clock_sample.", "custody_receipt_nonce.")


class PrivateCustodyError(ClosedValidationError): """Base redacted error for offline synthetic private custody."""
class CustodySignatureError(PrivateCustodyError): """HMAC signature, key pin, role, domain, or envelope integrity failed."""
class CustodyConflictError(PrivateCustodyError): """Duplicate enrollment, unexpected sequence/predecessor, or CAS conflict."""
class CustodyRollbackError(PrivateCustodyError): """Rollback to an older sequence, reference, or older database copy."""
class CustodyReplayError(PrivateCustodyError): """Replayed clock sample, challenge nonce, receipt digest, id, or nonce."""
class CustodyRevokedError(PrivateCustodyError): """Contract, subject item, principal, slot, descriptor, receipt, or key revoked."""
class CustodyTerminalStateError(PrivateCustodyError): """Contract stopped or terminated; reopening or post-termination write forbidden."""
class CustodyClockError(PrivateCustodyError): """Authenticated clock sample malformed, expired, uncertain, or regressed."""
class CustodyTamperError(PrivateCustodyError): """Persisted SQLite schema, triggers, row MAC, or hash chain tampered."""


def _hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.digest(key, message, "sha256")


_const_eq = hmac.compare_digest


def _strict_object(value: Any, *, err: type[PrivateCustodyError] = PrivateCustodyError, label: str = "document") -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise err(f"custody: {label} must be a JSON object")
    try:
        captured = loads_strict_json(canonicalize_jcs(dict(value)))
    except Exception:  # noqa: BLE001 - never echo caller input
        raise err(f"custody: {label} is not strict canonical JSON") from None
    if type(captured) is not dict:
        raise err(f"custody: {label} must decode to a JSON object")
    return captured


def _utc_timestamp(micros: int) -> str:
    if type(micros) is not int or not (0 <= micros <= MAX_JCS_SAFE_INT):
        raise CustodyClockError("custody: timestamp microseconds out of bounds")
    dt = _UNIX_EPOCH + datetime.timedelta(microseconds=micros)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}Z" if dt.microsecond == 0 else f"{base}.{dt.microsecond:06d}Z"


def _match(pattern: re.Pattern[str], value: Any, *, err: type[PrivateCustodyError], label: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise err(f"custody: invalid {label}")
    return value


def _check_reason(value: Any) -> str:
    if type(value) is not str or not (1 <= len(value) <= 256) or value != value.strip() or any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value):
        raise PrivateCustodyError("custody: invalid reason")
    return value


def _parse_us(value: Any, *, label: str) -> int:
    try:
        return ceremony._us(value)
    except Exception:  # noqa: BLE001
        raise CustodyClockError(f"custody: invalid UTC timestamp for {label}") from None


def _check_time_floor(value: Any) -> dict[str, int]:
    if type(value) is not dict or set(value) != {"instant_us", "lower_us"}:
        raise CustodyClockError("custody: malformed time_floor")
    instant, lower = value["instant_us"], value["lower_us"]
    if type(instant) is not int or type(lower) is not int or lower > instant:
        raise CustodyClockError("custody: invalid time_floor bounds")
    return {"instant_us": instant, "lower_us": lower}


@dataclass(frozen=True, slots=True)
class PinnedKey:
    """Externally pinned synthetic HMAC-SHA256 key. Secret bytes are never printed or persisted."""

    key_id: str
    role: str
    secret: bytes = field(repr=False)

    def __post_init__(self) -> None:
        _match(_KEY_ID_RE, self.key_id, err=CustodySignatureError, label="key_id")
        _match(_ROLE_RE, self.role, err=CustodySignatureError, label="role")
        if type(self.secret) is not bytes or len(self.secret) < MIN_SYNTHETIC_KEY_BYTES:
            raise CustodySignatureError("custody: synthetic key secret must be bytes >= 32 bytes")

    @property
    def pin_digest(self) -> str:
        raw = _KEY_PIN_DOMAIN + self.key_id.encode("ascii") + b"\x00" + self.role.encode("ascii") + b"\x00" + self.secret
        return "sha256:" + hashlib.sha256(raw).hexdigest()


class SyntheticKeyring:
    """Immutable externally pinned synthetic HMAC keyring with strict per-key secret separation."""

    def __init__(self, keys: Sequence[PinnedKey]) -> None:
        if not isinstance(keys, Sequence) or isinstance(keys, (str, bytes)) or not keys:
            raise CustodySignatureError("custody: keyring requires a non-empty sequence of PinnedKey")
        by_id, seen_secrets = {}, set()
        for item in keys:
            if type(item) is not PinnedKey or item.key_id in by_id or hmac.digest(item.secret, b"synthetic-separation", "sha256") in seen_secrets:
                raise CustodySignatureError("custody: invalid, duplicate, or shared-secret keyring entry")
            by_id[item.key_id] = item
            seen_secrets.add(hmac.digest(item.secret, b"synthetic-separation", "sha256"))
        self._keys: dict[str, PinnedKey] = by_id

    def __repr__(self) -> str:
        return f"SyntheticKeyring([{', '.join(f'{k.key_id}({k.role})' for k in self._keys.values())}])"

    def get(self, key_id: str, *, expected_role: str | None = None) -> PinnedKey:
        _match(_KEY_ID_RE, key_id, err=CustodySignatureError, label="key_id")
        found = self._keys.get(key_id)
        if found is None or (expected_role is not None and found.role != expected_role):
            raise CustodySignatureError("custody: unknown synthetic key_id or role mismatch")
        return found

    def keys_for_role(self, role: str) -> tuple[PinnedKey, ...]:
        _match(_ROLE_RE, role, err=CustodySignatureError, label="role")
        return tuple(k for k in self._keys.values() if k.role == role)

    def single_for_role(self, role: str) -> PinnedKey:
        matches = self.keys_for_role(role)
        if len(matches) != 1:
            raise CustodySignatureError("custody: expected exactly one pinned key for role")
        return matches[0]

    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._keys)


def _require_keyring(value: Any) -> SyntheticKeyring:
    if type(value) is not SyntheticKeyring:
        raise CustodySignatureError("custody: expected SyntheticKeyring")
    return value


def sign_envelope(payload: Mapping[str, Any], keyring: SyntheticKeyring, *, key_id: str, role: str, domain: str) -> dict[str, Any]:
    """Return a detached, closed HMAC-SHA256 authenticated copy of ``payload``."""
    ring = _require_keyring(keyring)
    if type(domain) is not str or not domain:
        raise CustodySignatureError("custody: domain must be non-empty str")
    key = ring.get(key_id, expected_role=role)
    body = _strict_object(payload, err=CustodySignatureError, label="payload")
    if "integrity" in body:
        raise CustodySignatureError("custody: unsigned payload must not contain integrity")
    header = {"algorithm": HMAC_ALGORITHM, "domain": domain, "key_id": key.key_id}
    digest_raw = hashlib.sha256(canonicalize_jcs({**body, "integrity": header})).digest()
    mac = _hmac_sha256(key.secret, domain.encode("utf-8") + b"\x00" + digest_raw)
    return {**body, "integrity": {**header, "content_digest": "sha256:" + digest_raw.hex(), "signature": f"{HMAC_ALGORITHM}:" + mac.hex()}}


def verify_envelope(
    envelope: Any, keyring: SyntheticKeyring, *, expected_domain: str, expected_role: str | None = None,
    expected_key_id: str | None = None, revoked_keys: Sequence[str] = (),
) -> dict[str, Any]:
    """Detach and verify closed HMAC-SHA256 integrity, domain, role, key pin, and revocations."""
    ring = _require_keyring(keyring)
    if type(expected_domain) is not str or not expected_domain:
        raise CustodySignatureError("custody: expected_domain must be non-empty str")
    saved = _strict_object(envelope, err=CustodySignatureError, label="envelope")
    integ = saved.get("integrity")
    if type(integ) is not dict or set(integ) != _INTEGRITY_KEYS or integ["algorithm"] != HMAC_ALGORITHM or integ["domain"] != expected_domain:
        raise CustodySignatureError("custody: invalid HMAC integrity block or domain")
    kid = _match(_KEY_ID_RE, integ["key_id"], err=CustodySignatureError, label="integrity.key_id")
    if expected_key_id is not None and kid != expected_key_id:
        raise CustodySignatureError("custody: unexpected signer key_id")
    cdig = _match(_SHA_RE, integ["content_digest"], err=CustodySignatureError, label="content_digest")
    sig = _match(_MAC_RE, integ["signature"], err=CustodySignatureError, label="signature")
    key = ring.get(kid, expected_role=expected_role)
    header = {"algorithm": HMAC_ALGORITHM, "domain": expected_domain, "key_id": key.key_id}
    digest_raw = hashlib.sha256(canonicalize_jcs({**{k: v for k, v in saved.items() if k != "integrity"}, "integrity": header})).digest()
    expected_mac = _hmac_sha256(key.secret, expected_domain.encode("utf-8") + b"\x00" + digest_raw)
    if not _const_eq(bytes.fromhex(cdig[7:]), digest_raw) or not _const_eq(bytes.fromhex(sig[12:]), expected_mac):
        raise CustodySignatureError("custody: HMAC signature verification failed")
    if kid in revoked_keys:
        raise CustodyRevokedError("custody: signer synthetic key is revoked")
    return saved


@dataclass(frozen=True, slots=True)
class VerifiedClockSample:
    """Verified synthetic authenticated time sample. Never read from a wall clock."""

    sample_id: str
    at: str
    at_us: int
    uncertainty_ms: int
    lower_us: int
    upper_us: int
    challenge: str | None
    key_id: str
    sample_digest: str
    envelope: dict[str, Any] = field(repr=False)


def issue_clock_sample(
    keyring: SyntheticKeyring, *, key_id: str, sample_id: str, at: str, uncertainty_ms: int,
    issued_at_utc: str | None = None, valid_until_utc: str | None = None,
    maximum_age_seconds: int = DEFAULT_CLOCK_MAX_AGE_SECONDS, challenge: str | None = None,
) -> dict[str, Any]:
    """Issue and self-verify a synthetic ``smart_ads/private_clock_sample/v1`` signed by a ``clock`` key."""
    _match(_SAMPLE_ID_RE, sample_id, err=CustodyClockError, label="sample_id")
    if type(uncertainty_ms) is not int or not (0 <= uncertainty_ms <= MAXIMUM_CLOCK_UNCERTAINTY_MS):
        raise CustodyClockError("custody: uncertainty_ms must be int in 0..1000")
    if type(maximum_age_seconds) is not int or not (1 <= maximum_age_seconds <= MAXIMUM_AGE_SECONDS):
        raise CustodyClockError("custody: maximum_age_seconds out of bounds")
    if challenge is not None:
        _match(_NONCE_RE, challenge, err=CustodyClockError, label="challenge")
    at_us = _parse_us(at, label="clock.at")
    low, high = at_us - uncertainty_ms * 1000, at_us + uncertainty_ms * 1000
    body = {
        "$schema": CLOCK_SAMPLE_SCHEMA, "sample_id": sample_id, "at": at, "uncertainty_ms": uncertainty_ms,
        "issued_at_utc": _utc_timestamp(low) if issued_at_utc is None else issued_at_utc,
        "valid_until_utc": _utc_timestamp(high + 2_000_000) if valid_until_utc is None else valid_until_utc,
        "maximum_age_seconds": maximum_age_seconds, "challenge": challenge,
    }
    signed = sign_envelope(body, keyring, key_id=key_id, role="clock", domain=CLOCK_SAMPLE_DOMAIN)
    verify_clock_sample(signed, keyring, expected_challenge=challenge)
    return signed


def verify_clock_sample(
    sample: Any, keyring: SyntheticKeyring, *, expected_challenge: str | None = None,
    min_instant_us: int | None = None, min_lower_us: int | None = None,
    strict_monotonic: bool = False, revoked_keys: Sequence[str] = (),
) -> VerifiedClockSample:
    """Verify HMAC signature (role ``clock``), bounds, age, challenge echo, and optional time floor."""
    saved = verify_envelope(sample, keyring, expected_domain=CLOCK_SAMPLE_DOMAIN, expected_role="clock", revoked_keys=revoked_keys)
    if set(saved) != _CLOCK_KEYS or saved["$schema"] != CLOCK_SAMPLE_SCHEMA:
        raise CustodyClockError("custody: invalid clock sample schema")
    sid = _match(_SAMPLE_ID_RE, saved["sample_id"], err=CustodyClockError, label="sample_id")
    unc, max_age, challenge = saved["uncertainty_ms"], saved["maximum_age_seconds"], saved["challenge"]
    if type(unc) is not int or not (0 <= unc <= MAXIMUM_CLOCK_UNCERTAINTY_MS) or type(max_age) is not int or not (1 <= max_age <= MAXIMUM_AGE_SECONDS):
        raise CustodyClockError("custody: clock uncertainty_ms or maximum_age_seconds out of bounds")
    if challenge is not None:
        _match(_NONCE_RE, challenge, err=CustodyClockError, label="challenge")
    if expected_challenge is not None and (_match(_NONCE_RE, expected_challenge, err=CustodyClockError, label="expected_challenge") != challenge):
        raise CustodyClockError("custody: clock challenge mismatch")
    at_us, iss_us, end_us = _parse_us(saved["at"], label="at"), _parse_us(saved["issued_at_utc"], label="issued"), _parse_us(saved["valid_until_utc"], label="until")
    low, high = at_us - unc * 1000, at_us + unc * 1000
    if not (iss_us <= low <= high <= end_us and iss_us < end_us) or high - iss_us > max_age * 1_000_000:
        raise CustodyClockError("custody: clock sample outside validity bounds or max age")
    if (min_instant_us is not None and (at_us <= min_instant_us if strict_monotonic else at_us < min_instant_us)) or (
        min_lower_us is not None and (low <= min_lower_us if strict_monotonic else low < min_lower_us)
    ):
        raise CustodyClockError("custody: clock sample regressed below monotonic floor")
    return VerifiedClockSample(sid, saved["at"], at_us, unc, low, high, challenge, saved["integrity"]["key_id"], _digest(saved), saved)


@dataclass(frozen=True, slots=True)
class CustodyRecord:
    """Verified HMAC-authenticated custody record wrapping one H1 ``private_reference/v1``."""

    custody_id: str
    contract_digest: str
    subject_digest: str
    sequence: int
    predecessor_record_digest: str | None
    reference_digest: str
    record_digest: str
    state: str
    time_floor: dict[str, int]
    revoked: tuple[str, ...]
    clock_sample_digest: str
    recorded_at_utc: str
    recorded_uncertainty_ms: int
    reason: str
    key_id: str
    reference: dict[str, Any]
    envelope: dict[str, Any] = field(repr=False)


def verify_custody_record(
    record: Any, keyring: SyntheticKeyring, *, expected_custody_id: str | None = None,
    expected_contract_digest: str | None = None, expected_key_id: str | None = None, revoked_keys: Sequence[str] = (),
) -> CustodyRecord:
    """Verify a custodian-signed ``smart_ads/private_custody_record/v1`` and its embedded H1 reference."""
    saved = verify_envelope(record, keyring, expected_domain=CUSTODY_RECORD_DOMAIN, expected_role="custodian",
                            expected_key_id=expected_key_id, revoked_keys=revoked_keys)
    if set(saved) != _RECORD_KEYS or saved["$schema"] != CUSTODY_RECORD_SCHEMA:
        raise CustodySignatureError("custody: invalid custody record schema")
    cid = _match(_CUSTODY_ID_RE, saved["custody_id"], err=CustodySignatureError, label="custody_id")
    if expected_custody_id is not None and cid != expected_custody_id:
        raise CustodyConflictError("custody: record belongs to a different custody store")
    cdig = _match(_SHA_RE, saved["contract_digest"], err=CustodySignatureError, label="contract_digest")
    if expected_contract_digest is not None and cdig != expected_contract_digest:
        raise CustodyConflictError("custody: record contract_digest mismatch")
    sdig = _match(_SHA_RE, saved["subject_digest"], err=CustodySignatureError, label="subject_digest")
    ref = saved["reference"]
    try:
        private_contract._valid_reference(ref)
        if ceremony._us(ref["issued_at_utc"]) >= ceremony._us(ref["valid_until_utc"]):
            raise ValueError("inverted window")
    except Exception:  # noqa: BLE001
        raise CustodySignatureError("custody: embedded H1 reference failed validation") from None
    seq, pred = saved["sequence"], saved["predecessor_record_digest"]
    if type(seq) is not int or seq != ref["sequence"] or ref["contract_digest"] != cdig:
        raise CustodySignatureError("custody: record sequence or contract binding mismatch")
    if (seq == 1 and pred is not None) or (seq > 1 and _match(_SHA_RE, pred, err=CustodySignatureError, label="predecessor") != pred):
        raise CustodySignatureError("custody: invalid predecessor_record_digest")
    rdig = _match(_SHA_RE, saved["reference_digest"], err=CustodySignatureError, label="reference_digest")
    clk_dig = _match(_SHA_RE, saved["clock_sample_digest"], err=CustodySignatureError, label="clock_sample_digest")
    _parse_us(saved["recorded_at_utc"], label="recorded_at_utc")
    unc = saved["recorded_uncertainty_ms"]
    if rdig != _digest(ref) or type(unc) is not int or not (0 <= unc <= MAXIMUM_CLOCK_UNCERTAINTY_MS):
        raise CustodySignatureError("custody: invalid reference_digest or recorded_uncertainty_ms")
    return CustodyRecord(
        cid, cdig, sdig, seq, pred, rdig, _digest(saved), ref["state"], dict(ref["time_floor"]), tuple(ref["revoked"]),
        clk_dig, saved["recorded_at_utc"], unc, _check_reason(saved["reason"]), saved["integrity"]["key_id"],
        loads_strict_json(canonicalize_jcs(ref)), saved,
    )


@dataclass(frozen=True, slots=True)
class VerifiedReceipt:
    """Verified reusable authenticated receipt for H2 B/C/D consumers (never authorizes effects)."""

    receipt_id: str
    receipt_kind: str
    role: str
    key_id: str
    custody_id: str
    contract_digest: str
    subject_digest: str
    custody_sequence: int
    custody_record_digest: str
    reference_digest: str
    nonce: str
    time_floor: dict[str, int]
    clock_sample_digest: str
    issued_at_utc: str
    valid_until_utc: str
    payload: dict[str, Any]
    receipt_digest: str
    effect_authorized: bool = False
    dispatch_available: bool = False
    authorization: str = "NOT_GRANTED"
    envelope: dict[str, Any] = field(repr=False, default_factory=dict)


def _check_window_fresh(issued_at_utc: str, valid_until_utc: str, clock: VerifiedClockSample) -> None:
    try:
        ceremony._Inventory({}, {}, clock.at, clock.uncertainty_ms).window(
            {"issued_at_utc": issued_at_utc, "valid_until_utc": valid_until_utc}
        )
    except ceremony._Expired:
        raise CustodyClockError("custody: validity window expired for dispatch margin") from None
    except Exception:  # noqa: BLE001
        raise CustodyClockError("custody: validity window invalid at authenticated clock") from None


def issue_receipt(
    keyring: SyntheticKeyring, *, key_id: str, role: str, receipt_kind: str, custody_record: Mapping[str, Any],
    clock_sample: Mapping[str, Any], nonce: str, valid_until_utc: str, payload: Mapping[str, Any],
    receipt_id: str | None = None, allow_non_open: bool = False, revoked_keys: Sequence[str] = (),
) -> dict[str, Any]:
    """Sign a reusable ``smart_ads/private_receipt/v1`` bound to a verified custody record and clock sample."""
    if type(allow_non_open) is not bool:
        raise PrivateCustodyError("custody: allow_non_open must be bool")
    rec = verify_custody_record(custody_record, keyring, revoked_keys=revoked_keys)
    clock = verify_clock_sample(clock_sample, keyring, min_instant_us=rec.time_floor["instant_us"],
                                min_lower_us=rec.time_floor["lower_us"], revoked_keys=revoked_keys)
    if rec.state != "open" and not allow_non_open:
        raise CustodyTerminalStateError("custody: cannot issue receipt for stopped or terminated contract")
    _match(_RECEIPT_KIND_RE, receipt_kind, err=PrivateCustodyError, label="receipt_kind")
    _match(_NONCE_RE, nonce, err=PrivateCustodyError, label="nonce")
    rid = _match(_RECEIPT_ID_RE, f"receipt:synthetic-{receipt_kind}-{nonce[:32]}" if receipt_id is None else receipt_id,
                 err=PrivateCustodyError, label="receipt_id")
    issued_at_utc = _utc_timestamp(clock.lower_us)
    _check_window_fresh(issued_at_utc, valid_until_utc, clock)
    if not allow_non_open:
        _check_window_fresh(rec.reference["issued_at_utc"], rec.reference["valid_until_utc"], clock)
    signed = sign_envelope({
        "$schema": RECEIPT_SCHEMA, "receipt_id": rid, "receipt_kind": receipt_kind, "role": role,
        "custody_id": rec.custody_id, "contract_digest": rec.contract_digest, "subject_digest": rec.subject_digest,
        "custody_sequence": rec.sequence, "custody_record_digest": rec.record_digest, "reference_digest": rec.reference_digest,
        "nonce": nonce, "time_floor": {"instant_us": clock.at_us, "lower_us": clock.lower_us},
        "clock_sample_digest": clock.sample_digest, "issued_at_utc": issued_at_utc, "valid_until_utc": valid_until_utc,
        "payload": _strict_object(payload, err=PrivateCustodyError, label="receipt.payload"), "authority": dict(DENIED_AUTHORITY),
    }, keyring, key_id=key_id, role=role, domain=RECEIPT_DOMAIN)
    _verify_receipt_core(signed, keyring, clock.envelope, expected_kind=receipt_kind, expected_role=role,
                   expected_key_id=key_id, expected_custody_id=rec.custody_id, expected_contract_digest=rec.contract_digest,
                   expected_subject_digest=rec.subject_digest, expected_custody_record_digest=rec.record_digest,
                   min_custody_sequence=rec.sequence, expected_challenge=None, revoked_keys=revoked_keys)
    return signed


def _verify_receipt_core(
    receipt: Any, keyring: SyntheticKeyring, clock_sample: Mapping[str, Any], *, expected_kind: str | None,
    expected_role: str | None, expected_key_id: str | None, expected_custody_id: str | None,
    expected_contract_digest: str | None, expected_subject_digest: str | None,
    expected_custody_record_digest: str | None, min_custody_sequence: int | None,
    expected_challenge: str | None, revoked_keys: Sequence[str],
) -> tuple[VerifiedReceipt, VerifiedClockSample]:
    saved = verify_envelope(receipt, keyring, expected_domain=RECEIPT_DOMAIN, expected_role=expected_role,
                            expected_key_id=expected_key_id, revoked_keys=revoked_keys)
    if set(saved) != _RECEIPT_KEYS or saved["$schema"] != RECEIPT_SCHEMA or canonicalize_jcs(saved["authority"]) != canonicalize_jcs(DENIED_AUTHORITY):
        raise CustodySignatureError("custody: invalid receipt schema or authority block")
    role = _match(_ROLE_RE, saved["role"], err=CustodySignatureError, label="receipt.role")
    key = keyring.get(saved["integrity"]["key_id"], expected_role=role)
    seq = saved["custody_sequence"]
    if type(seq) is not int or not (1 <= seq <= MAX_JCS_SAFE_INT) or type(saved["payload"]) is not dict:
        raise CustodySignatureError("custody: invalid custody_sequence or payload")
    parsed = VerifiedReceipt(
        _match(_RECEIPT_ID_RE, saved["receipt_id"], err=CustodySignatureError, label="receipt_id"),
        _match(_RECEIPT_KIND_RE, saved["receipt_kind"], err=CustodySignatureError, label="receipt_kind"), role, key.key_id,
        _match(_CUSTODY_ID_RE, saved["custody_id"], err=CustodySignatureError, label="custody_id"),
        _match(_SHA_RE, saved["contract_digest"], err=CustodySignatureError, label="contract_digest"),
        _match(_SHA_RE, saved["subject_digest"], err=CustodySignatureError, label="subject_digest"), seq,
        _match(_SHA_RE, saved["custody_record_digest"], err=CustodySignatureError, label="custody_record_digest"),
        _match(_SHA_RE, saved["reference_digest"], err=CustodySignatureError, label="reference_digest"),
        _match(_NONCE_RE, saved["nonce"], err=CustodySignatureError, label="nonce"), _check_time_floor(saved["time_floor"]),
        _match(_SHA_RE, saved["clock_sample_digest"], err=CustodySignatureError, label="clock_sample_digest"),
        saved["issued_at_utc"], saved["valid_until_utc"], loads_strict_json(canonicalize_jcs(saved["payload"])),
        _digest(saved), envelope=saved,
    )
    clock = verify_clock_sample(clock_sample, keyring, expected_challenge=expected_challenge,
                                min_instant_us=parsed.time_floor["instant_us"], min_lower_us=parsed.time_floor["lower_us"],
                                revoked_keys=revoked_keys)
    for exp, act, lbl in ((expected_kind, parsed.receipt_kind, "receipt_kind"), (expected_custody_id, parsed.custody_id, "custody_id"),
                          (expected_contract_digest, parsed.contract_digest, "contract_digest"),
                          (expected_subject_digest, parsed.subject_digest, "subject_digest"),
                          (expected_custody_record_digest, parsed.custody_record_digest, "custody_record_digest")):
        if exp is not None and act != exp:
            raise CustodyConflictError(f"custody: receipt {lbl} mismatch")
    if min_custody_sequence is not None:
        if type(min_custody_sequence) is not int or min_custody_sequence < 1:
            raise PrivateCustodyError("custody: min_custody_sequence must be positive int")
        if parsed.custody_sequence < min_custody_sequence:
            raise CustodyRollbackError("custody: receipt sequence is behind required floor")
    _check_window_fresh(parsed.issued_at_utc, parsed.valid_until_utc, clock)
    return parsed, clock
