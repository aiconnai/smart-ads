"""Offline synthetic external attestation gate for Smart Ads H3.1.

Verification only: never signs, loads secrets, queries a clock, manages
reservations, or authorizes operational effects, retries, or release.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
import hashlib
import re
from types import MappingProxyType
from typing import Any

from smart_ads.contracts.jcs import canonicalize_jcs
from tools.governance._openssl_ed25519 import try_verify_ed25519

SCHEMA = "smart_ads/h31_synthetic_attestation/v1"
REQUIRED_ROLES: tuple[str, ...] = ("reviewer", "custodian", "approver")
ROLE_DOMAINS: Mapping[str, bytes] = MappingProxyType({
    "reviewer": b"smart_ads/h31_synthetic_attestation/v1/role/reviewer\x00",
    "custodian": b"smart_ads/h31_synthetic_attestation/v1/role/custodian\x00",
    "approver": b"smart_ads/h31_synthetic_attestation/v1/role/approver\x00",
})
MAX_WINDOW = timedelta(hours=2)
MAX_IMAGE_PINS = 16

_ROLE_SET = frozenset(REQUIRED_ROLES)
_ZERO_KEY = b"\x00" * 32
_MANIFEST_KEYS = frozenset({
    "schema",
    "synthetic_run_digest",
    "image_pins",
    "pair_digest",
    "authority_intent_digest",
    "issued_utc",
    "expires_utc",
    "operational",
    "synthetic",
    "effect_authorized",
})

_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_KEY_ID_RE = re.compile(r"\Akey:ed25519:[0-9a-f]{64}\Z", re.ASCII)
_PIN_NAME_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z", re.ASCII)
_UTC_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z\Z",
    re.ASCII,
)

_SAFE_REASONS = frozenset({
    "invalid_time",
    "invalid_manifest",
    "invalid_window",
    "not_yet_valid",
    "expired",
    "operational_not_blocked",
    "not_synthetic",
    "effect_not_forbidden",
    "canonicalization_failed",
    "invalid_trusted_keys",
    "reused_key",
    "invalid_signatures",
    "replayed_signature",
    "invalid_revoked",
    "revoked",
    "verifier_unavailable",
    "invalid_signature",
    "invalid_role",
    "invalid_key",
})


class H31IdentityError(ValueError):
    """Fail-closed attestation rejection emitting only closed reason codes."""

    def __init__(self, reason: str) -> None:
        safe = reason if reason in _SAFE_REASONS else "verification_rejected"
        self.reason = safe
        super().__init__(f"h31_attestation_rejected:{safe}")


def _parse_utc_str(value: Any, *, reason: str) -> datetime:
    if type(value) is not str or _UTC_RE.fullmatch(value) is None:
        raise H31IdentityError(reason)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise H31IdentityError(reason) from None
    if parsed.tzinfo != timezone.utc:
        raise H31IdentityError(reason)
    return parsed


def _parse_at(at: Any) -> datetime:
    if type(at) is str:
        return _parse_utc_str(at, reason="invalid_time")
    if type(at) is datetime:
        try:
            offset = at.utcoffset()
        except Exception:
            raise H31IdentityError("invalid_time") from None
        if at.tzinfo is None or offset != timedelta(0):
            raise H31IdentityError("invalid_time")
        return at.astimezone(timezone.utc)
    raise H31IdentityError("invalid_time")


def _require_digest(value: Any) -> str:
    if type(value) is not str or _DIGEST_RE.fullmatch(value) is None:
        raise H31IdentityError("invalid_manifest")
    return value


def _validate_manifest(manifest: Any) -> tuple[dict[str, Any], datetime, datetime]:
    if type(manifest) is not dict:
        raise H31IdentityError("invalid_manifest")
    if not all(type(k) is str for k in manifest) or set(manifest) != _MANIFEST_KEYS:
        raise H31IdentityError("invalid_manifest")

    schema = manifest["schema"]
    if type(schema) is not str or schema != SCHEMA:
        raise H31IdentityError("invalid_manifest")

    operational = manifest["operational"]
    if type(operational) is not str or operational != "BLOCKED":
        raise H31IdentityError("operational_not_blocked")

    if manifest["synthetic"] is not True:
        raise H31IdentityError("not_synthetic")

    if manifest["effect_authorized"] is not False:
        raise H31IdentityError("effect_not_forbidden")

    run_digest = _require_digest(manifest["synthetic_run_digest"])
    pair_digest = _require_digest(manifest["pair_digest"])
    intent_digest = _require_digest(manifest["authority_intent_digest"])

    raw_pins = manifest["image_pins"]
    if type(raw_pins) is not dict or not (1 <= len(raw_pins) <= MAX_IMAGE_PINS):
        raise H31IdentityError("invalid_manifest")
    image_pins: dict[str, str] = {}
    for pin_name, pin_digest in raw_pins.items():
        if type(pin_name) is not str or _PIN_NAME_RE.fullmatch(pin_name) is None:
            raise H31IdentityError("invalid_manifest")
        image_pins[pin_name] = _require_digest(pin_digest)

    issued_raw = manifest["issued_utc"]
    expires_raw = manifest["expires_utc"]
    issued = _parse_utc_str(issued_raw, reason="invalid_manifest")
    expires = _parse_utc_str(expires_raw, reason="invalid_manifest")
    window = expires - issued
    if window <= timedelta(0) or window > MAX_WINDOW:
        raise H31IdentityError("invalid_window")

    clean = {
        "schema": schema,
        "synthetic_run_digest": run_digest,
        "image_pins": image_pins,
        "pair_digest": pair_digest,
        "authority_intent_digest": intent_digest,
        "issued_utc": issued_raw,
        "expires_utc": expires_raw,
        "operational": operational,
        "synthetic": True,
        "effect_authorized": False,
    }
    return clean, issued, expires


def _canonicalize(clean_manifest: dict[str, Any]) -> bytes:
    try:
        raw = canonicalize_jcs(clean_manifest)
    except Exception:
        raise H31IdentityError("canonicalization_failed") from None
    if type(raw) is not bytes or not raw:
        raise H31IdentityError("canonicalization_failed")
    return raw


def _validate_role_mapping(mapping: Any, *, reason: str) -> dict[str, Any]:
    if not isinstance(mapping, Mapping):
        raise H31IdentityError(reason)
    try:
        keys = list(mapping.keys())
    except Exception:
        raise H31IdentityError(reason) from None
    if (
        len(keys) != len(REQUIRED_ROLES)
        or not all(type(k) is str for k in keys)
        or set(keys) != _ROLE_SET
    ):
        raise H31IdentityError(reason)
    try:
        return {role: mapping[role] for role in REQUIRED_ROLES}
    except Exception:
        raise H31IdentityError(reason) from None


def _validate_trusted(trusted: Any) -> dict[str, bytes]:
    trusted = _validate_role_mapping(trusted, reason="invalid_trusted_keys")
    pinned: dict[str, bytes] = {}
    for role in REQUIRED_ROLES:
        raw_pub = trusted[role]
        if type(raw_pub) is not bytes or len(raw_pub) != 32 or raw_pub == _ZERO_KEY:
            raise H31IdentityError("invalid_trusted_keys")
        pinned[role] = raw_pub
    if len(set(pinned.values())) != len(REQUIRED_ROLES):
        raise H31IdentityError("reused_key")
    return pinned


def _validate_signatures(signatures: Any) -> dict[str, bytes]:
    signatures = _validate_role_mapping(signatures, reason="invalid_signatures")
    parsed: dict[str, bytes] = {}
    for role in REQUIRED_ROLES:
        sig = signatures[role]
        if type(sig) is not bytes or len(sig) != 64:
            raise H31IdentityError("invalid_signatures")
        parsed[role] = sig
    if len(set(parsed.values())) != len(REQUIRED_ROLES):
        raise H31IdentityError("replayed_signature")
    return parsed


def _validate_revoked(revoked: Any) -> frozenset[str]:
    if type(revoked) not in (set, frozenset, tuple, list):
        raise H31IdentityError("invalid_revoked")
    items: set[str] = set()
    for item in revoked:
        if type(item) is not str:
            raise H31IdentityError("invalid_revoked")
        if _DIGEST_RE.fullmatch(item) is None and _KEY_ID_RE.fullmatch(item) is None:
            raise H31IdentityError("invalid_revoked")
        items.add(item)
    return frozenset(items)


def canonical_manifest(manifest: dict[str, Any]) -> bytes:
    """Validate `manifest` against the H3.1 schema and return JCS canonical bytes."""
    clean, _, _ = _validate_manifest(manifest)
    return _canonicalize(clean)


def verification_message(role: str, canonical_bytes: bytes) -> bytes:
    """Build the role-separated verification payload over JCS canonical manifest bytes."""
    if type(role) is not str or role not in ROLE_DOMAINS:
        raise H31IdentityError("invalid_role")
    if type(canonical_bytes) is not bytes or not canonical_bytes:
        raise H31IdentityError("invalid_manifest")
    return ROLE_DOMAINS[role] + canonical_bytes


def key_digest(raw_public_key: bytes) -> str:
    """Return the `sha256:` digest of a raw 32-byte Ed25519 public key."""
    if type(raw_public_key) is not bytes or len(raw_public_key) != 32 or raw_public_key == _ZERO_KEY:
        raise H31IdentityError("invalid_key")
    return "sha256:" + hashlib.sha256(raw_public_key).hexdigest()


def key_id(raw_public_key: bytes) -> str:
    """Return the `key:ed25519:` identifier of a raw 32-byte Ed25519 public key."""
    return "key:ed25519:" + key_digest(raw_public_key).removeprefix("sha256:")


def verify(
    manifest: dict[str, Any],
    signatures: Mapping[str, bytes],
    trusted: Mapping[str, bytes],
    *,
    at: datetime | str,
    revoked: set[str] | frozenset[str] | tuple[str, ...] | list[str],
) -> str:
    """Verify an offline synthetic H3.1 attestation and return its `sha256:` digest."""
    eval_at = _parse_at(at)
    clean, issued, expires = _validate_manifest(manifest)
    if eval_at < issued:
        raise H31IdentityError("not_yet_valid")
    if eval_at >= expires:
        raise H31IdentityError("expired")

    pinned = _validate_trusted(trusted)
    sigs = _validate_signatures(signatures)
    revoked_items = _validate_revoked(revoked)

    canonical = _canonicalize(clean)
    digest = "sha256:" + hashlib.sha256(canonical).hexdigest()

    bound_identifiers = {
        digest,
        clean["synthetic_run_digest"],
        clean["pair_digest"],
        clean["authority_intent_digest"],
        *clean["image_pins"].values(),
    }
    for raw_pub in pinned.values():
        bound_identifiers.add(key_id(raw_pub))
        bound_identifiers.add(key_digest(raw_pub))

    if not revoked_items.isdisjoint(bound_identifiers):
        raise H31IdentityError("revoked")

    for role in REQUIRED_ROLES:
        message = verification_message(role, canonical)
        try:
            verified = try_verify_ed25519(pinned[role], message, sigs[role])
        except Exception:
            raise H31IdentityError("verifier_unavailable") from None
        if verified is None:
            raise H31IdentityError("verifier_unavailable")
        if verified is not True:
            raise H31IdentityError("invalid_signature")

    return digest


__all__ = [
    "H31IdentityError",
    "MAX_IMAGE_PINS",
    "MAX_WINDOW",
    "REQUIRED_ROLES",
    "ROLE_DOMAINS",
    "SCHEMA",
    "canonical_manifest",
    "key_digest",
    "key_id",
    "verification_message",
    "verify",
]
