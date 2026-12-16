"""P1 preimage / digest / message + Ed25519 signing and verification via openssl.

Implements ADR-0001 section on the P1 signing profile: the preimage `P` is the
envelope `E` with exactly the two members at JSON pointers
`/integrity/content_digest` and `/integrity/signature_base64` deleted (not
blanked, siblings kept). `C = RFC8785(P)`, `D = SHA-256(C)` (raw 32 bytes),
`content_digest = "sha256:" + lowercase_hex(D)`, and the signed message is
`M = UTF8(domain_prefix) || 0x00 || D`. There is no `cryptography` dependency
available in this environment, so all Ed25519 operations shell out to the
`openssl` CLI (3.x) via `subprocess`.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Protocol

from tools.governance import _openssl_ed25519
from tools.governance.jcs import canonicalize
from tools.governance.locator import exact_fields, timestamp

DOMAIN_PREFIXES: dict[str, str] = {
    "key_authorization_registry/v1": "SMART-ADS:KEY-REGISTRY:V1\n",
    "gate2_authority_policy/v1": "SMART-ADS:GATE2-AUTHORITY-POLICY:V1\n",
    "protected_merge_evidence/v1": "SMART-ADS:PROTECTED-MERGE:V1\n",
    "gate2_approval_receipt/v1": "SMART-ADS:GATE2-RECEIPT:V1\n",
    "migration_run_context/v1": "SMART-ADS:RUN-CONTEXT:V1\n",
    "delivery_mode_decision_receipt/v1": "SMART-ADS:DELIVERY-MODE:V1\n",
    "legacy_step2_implementation_evidence/v1": "SMART-ADS:LEGACY-STEP2-EVIDENCE:V1\n",
}

_DER_ED25519_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")
_KEY_ID = re.compile(r"key:ed25519:[0-9a-f]{64}")


def preimage(envelope: dict[str, Any]) -> dict[str, Any]:
    """Return a new envelope with exactly the two P1 integrity members removed."""
    if "integrity" not in envelope or not isinstance(envelope["integrity"], dict):
        raise ValueError(
            "p1.preimage: envelope must contain an object member 'integrity'"
        )
    result = copy.deepcopy(envelope)
    integrity = result["integrity"]
    integrity.pop("content_digest", None)
    integrity.pop("signature_base64", None)
    return result


def _digest_bytes(envelope: dict[str, Any]) -> bytes:
    pre = preimage(envelope)
    canonical = canonicalize(pre)
    return hashlib.sha256(canonical).digest()


def content_digest(envelope: dict[str, Any]) -> str:
    """Return the P1 content digest string 'sha256:<hex>' for `envelope`."""
    return "sha256:" + _digest_bytes(envelope).hex()


def message(envelope: dict[str, Any], domain_prefix: str) -> bytes:
    """Return the P1 signed message M = UTF8(domain_prefix) || 0x00 || D."""
    return domain_prefix.encode("utf-8") + b"\x00" + _digest_bytes(envelope)


def key_id_for(raw32: bytes) -> str:
    if len(raw32) != 32:
        raise ValueError(f"p1.key_id_for: expected 32 raw public key bytes, got {len(raw32)}")
    return "key:ed25519:" + hashlib.sha256(raw32).hexdigest()


def _raw_public_key_from_pem_cli(path: Path) -> bytes:
    """Extract the raw 32-byte Ed25519 public key via `openssl pkey` CLI."""
    try:
        lines = [ln.strip() for ln in path.read_text(encoding="ascii").splitlines() if ln.strip()]
        is_pub = bool(lines and lines[0] == "-----BEGIN PUBLIC KEY-----")
    except (OSError, UnicodeDecodeError):
        is_pub = False
    cmd = ["openssl", "pkey"]
    if is_pub:
        cmd.append("-pubin")
    cmd.extend(["-in", str(path), "-pubout", "-outform", "DER"])
    proc = subprocess.run(cmd, check=True, capture_output=True)
    der = proc.stdout
    if len(der) != 44 or der[:12] != _DER_ED25519_SPKI_HEADER:
        raise ValueError(
            "p1.raw_public_key_from_pem: unexpected DER SubjectPublicKeyInfo "
            f"(len={len(der)}, header={der[:12].hex()}); expected a 44-byte "
            "Ed25519 SPKI structure"
        )
    return der[12:]


def raw_public_key_from_pem(path: Path) -> bytes:
    """Extract the raw 32-byte Ed25519 public key from a PEM private or public key."""
    fast = _openssl_ed25519.try_raw_public_key_from_pem(Path(path))
    if fast is not None:
        return fast
    return _raw_public_key_from_pem_cli(Path(path))


def _openssl_sign_cli(private_key_pem_path: Path, msg: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmpdir:
        msg_path = Path(tmpdir) / "message.bin"
        sig_path = Path(tmpdir) / "signature.bin"
        msg_path.write_bytes(msg)
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign",
                "-inkey", str(private_key_pem_path),
                "-rawin", "-in", str(msg_path),
                "-out", str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        sig = sig_path.read_bytes()
    if len(sig) != 64:
        raise ValueError(
            f"p1._openssl_sign: expected a 64-byte Ed25519 signature, got {len(sig)}"
        )
    return sig


def _openssl_sign(private_key_pem_path: Path, msg: bytes) -> bytes:
    fast = _openssl_ed25519.try_sign_ed25519_pem(Path(private_key_pem_path), msg)
    if fast is not None:
        if len(fast) != 64:
            raise ValueError(
                f"p1._openssl_sign: expected a 64-byte Ed25519 signature, got {len(fast)}"
            )
        return fast
    return _openssl_sign_cli(private_key_pem_path, msg)


def _openssl_verify_cli(raw32: bytes, msg: bytes, sig: bytes) -> bool:
    with tempfile.TemporaryDirectory() as tmpdir:
        der_path = Path(tmpdir) / "pub.der"
        msg_path = Path(tmpdir) / "message.bin"
        sig_path = Path(tmpdir) / "signature.bin"
        der_path.write_bytes(_DER_ED25519_SPKI_HEADER + raw32)
        msg_path.write_bytes(msg)
        sig_path.write_bytes(sig)
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-inkey", str(der_path), "-keyform", "DER",
                "-rawin", "-in", str(msg_path),
                "-sigfile", str(sig_path),
            ],
            capture_output=True,
        )
    return proc.returncode == 0


def _openssl_verify(raw32: bytes, msg: bytes, sig: bytes) -> bool:
    fast = _openssl_ed25519.try_verify_ed25519(raw32, msg, sig)
    if fast is not None:
        return fast
    return _openssl_verify_cli(raw32, msg, sig)


def _with_signature(envelope: dict[str, Any], sig: bytes) -> dict[str, Any]:
    result = copy.deepcopy(envelope)
    result["integrity"]["content_digest"] = content_digest(envelope)
    result["integrity"]["signature_base64"] = base64.b64encode(sig).decode("ascii")
    return result


def sign_envelope(
    envelope: dict[str, Any], domain_prefix: str, private_key_pem_path: Path
) -> dict[str, Any]:
    """Return a NEW envelope with integrity.content_digest/signature_base64 set."""
    msg = message(envelope, domain_prefix)
    return _with_signature(envelope, _openssl_sign(Path(private_key_pem_path), msg))


class P1SignerPort(Protocol):
    """Custody boundary (HSM, KMS, agent): sign the exact P1 message and return 64 raw Ed25519 bytes.

    The port receives `message()` verbatim — UTF8(domain_prefix) || 0x00 || SHA-256(JCS(preimage)) — and
    must not hash or frame it again. This toolkit never sees the private key.
    """

    def __call__(self, message: bytes, /) -> bytes: ...


def _bare_schema(schema: object) -> str:
    if not isinstance(schema, str) or not schema:
        raise ValueError("p1: schema must be a non-empty string")
    return schema.removeprefix("smart_ads/")


def domain_prefix_for(schema: str) -> str:
    """Return the exact ADR-0001 section 12.7 domain prefix for `schema`, failing closed when it is unknown."""
    # Imported here because these modules import `p1`.
    from tools.governance.decomposition_d4_builders import D4_CLI_P1_DOMAIN_PREFIXES
    from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

    bare = _bare_schema(schema)
    for table in (DOMAIN_PREFIXES, PR45_CLI_P1_DOMAIN_PREFIXES, D4_CLI_P1_DOMAIN_PREFIXES):
        prefix = table.get(bare) or table.get(f"smart_ads/{bare}")
        if prefix is not None:
            return prefix
    raise ValueError(f"p1: no P1 domain prefix for schema {schema!r}")


def sign_p1_with_port(
    payload: dict[str, Any],
    *,
    schema: str,
    signer_port: P1SignerPort,
    key_id: str,
    public_key_raw32: bytes | None = None,
) -> dict[str, Any]:
    """Sign `payload` through an injected port; output is byte-identical to `sign_envelope` with the same key.

    `key_id` must match `integrity.key_id` (filled in when the draft leaves it null or absent). With
    `public_key_raw32` the returned signature is also verified before the envelope is released, which
    catches a port bound to another key.
    """
    if not isinstance(payload, dict) or _bare_schema(payload.get("$schema")) != _bare_schema(schema):
        raise ValueError(f"p1.sign_p1_with_port: payload $schema does not match {schema!r}")
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise ValueError("p1.sign_p1_with_port: key_id must be 'key:ed25519:<64 hex>'")
    prefix = domain_prefix_for(schema)
    draft = preimage(payload)
    declared = draft["integrity"].get("key_id")
    if declared is not None and declared != key_id:
        raise ValueError("p1.sign_p1_with_port: key_id does not match integrity.key_id")
    draft["integrity"]["key_id"] = key_id
    sig = signer_port(message(draft, prefix))
    if not isinstance(sig, bytes) or len(sig) != 64:
        raise ValueError("p1.sign_p1_with_port: signer port must return exactly 64 signature bytes")
    signed = _with_signature(draft, sig)
    if public_key_raw32 is not None:
        verify_envelope(signed, prefix, public_key_raw32)
    return signed


def _strict_base64_decode(value: str) -> bytes:
    if "-" in value or "_" in value:
        raise ValueError(
            "p1._strict_base64_decode: base64url characters '-'/'_' are not allowed"
        )
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:  # binascii.Error etc.
        raise ValueError(f"p1._strict_base64_decode: invalid base64: {exc}") from exc
    # Reject unpadded / non-canonical encodings by round-tripping.
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError(
            "p1._strict_base64_decode: value is not RFC 4648 standard, padded base64"
        )
    return raw


def verify_envelope(
    envelope: dict[str, Any], domain_prefix: str, public_key_raw32: bytes
) -> None:
    """Verify `envelope` against `domain_prefix` and `public_key_raw32`.

    Raises ValueError on any failure: digest mismatch, malformed/base64url/
    unpadded signature, wrong length, signature verification failure, or
    key_id mismatch.
    """
    if "integrity" not in envelope or not isinstance(envelope["integrity"], dict):
        raise ValueError("p1.verify_envelope: envelope missing object member 'integrity'")
    integrity = envelope["integrity"]

    expected_digest = content_digest(envelope)
    actual_digest = integrity.get("content_digest")
    if actual_digest != expected_digest:
        raise ValueError(
            f"p1.verify_envelope: content_digest mismatch (expected {expected_digest!r}, "
            f"got {actual_digest!r})"
        )

    sig_b64 = integrity.get("signature_base64")
    if not isinstance(sig_b64, str):
        raise ValueError("p1.verify_envelope: signature_base64 missing or not a string")
    sig = _strict_base64_decode(sig_b64)
    if len(sig) != 64:
        raise ValueError(
            f"p1.verify_envelope: signature must decode to 64 bytes, got {len(sig)}"
        )

    expected_key_id = key_id_for(public_key_raw32)
    actual_key_id = integrity.get("key_id")
    if actual_key_id != expected_key_id:
        raise ValueError(
            f"p1.verify_envelope: key_id mismatch (expected {expected_key_id!r}, "
            f"got {actual_key_id!r})"
        )

    msg = message(envelope, domain_prefix)
    if not _openssl_verify(public_key_raw32, msg, sig):
        raise ValueError("p1.verify_envelope: Ed25519 signature verification failed")


def decode_public_key_entry(value: dict[str, Any], label: str = "p1") -> bytes:
    """Validate and decode a canonical 32-byte Ed25519 public key object with sha256 pin."""
    if not isinstance(value, dict):
        raise ValueError(f"{label}: public key entry must be a JSON object")
    pub_b64 = value.get("public_key_base64")
    if not isinstance(pub_b64, str):
        raise ValueError(f"{label}: invalid public key encoding")
    raw = _strict_base64_decode(pub_b64)
    if len(raw) != 32:
        raise ValueError(f"{label}: public key must be canonical 32-byte Ed25519")
    expected_sha = "sha256:" + hashlib.sha256(raw).hexdigest()
    if value.get("public_key_sha256") != expected_sha:
        raise ValueError(f"{label}: public key hash mismatch")
    return raw


def verify_historical_signer(
    envelope: dict[str, Any],
    registry: dict[str, Any],
    domain_prefix: str,
    action: str,
    issued_at_utc: str,
    *,
    required_role: str | None = None,
    label: str = "governance",
) -> dict[str, Any]:
    """Verify `envelope` against its historical `registry` snapshot at `issued_at_utc`."""
    if not isinstance(envelope, dict) or not isinstance(registry, dict):
        raise ValueError(f"{label}: envelope and registry must be JSON objects")
    schema = envelope.get("$schema")
    if not isinstance(schema, str) or not schema:
        raise ValueError(f"{label}: envelope missing string $schema")
    integrity = envelope.get("integrity")
    if not isinstance(integrity, dict):
        raise ValueError(f"{label}: envelope missing integrity object")
    signer_key_id = integrity.get("key_id")
    if not isinstance(signer_key_id, str) or not signer_key_id:
        raise ValueError(f"{label}: envelope missing string signer key_id")
    if not isinstance(domain_prefix, str) or not domain_prefix:
        raise ValueError(f"{label}: domain_prefix must be a non-empty string")
    if not isinstance(action, str) or not action:
        raise ValueError(f"{label}: action must be a non-empty string")
    when = timestamp(issued_at_utc)
    if timestamp(registry.get("issued_at_utc")) > when:
        raise ValueError(f"{label}: registry issued after artifact")
    entries = registry.get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"{label}: registry entries must be a list")
    matches: list[dict[str, Any]] = []
    for candidate in entries:
        if (
            not isinstance(candidate, dict)
            or not isinstance(candidate.get("key_id"), str)
            or not candidate["key_id"]
        ):
            raise ValueError(f"{label}: registry entry is missing key_id")
        if candidate["key_id"] == signer_key_id:
            matches.append(candidate)
    if len(matches) != 1:
        raise ValueError(f"{label}: signer must match exactly one historical registry entry")
    entry = matches[0]
    if entry.get("lifecycle_state") != "active":
        raise ValueError(f"{label}: historical signer lifecycle mismatch")
    if required_role is not None and entry.get("role") != required_role:
        raise ValueError(f"{label}: historical signer role mismatch")
    allowed_actions = entry.get("allowed_actions")
    if not isinstance(allowed_actions, list) or {"schema": schema, "action": action} not in allowed_actions:
        raise ValueError(f"{label}: signer lacks exact action")
    validity = entry.get("validity")
    exact_fields(validity, {"from", "until"}, "validity")
    if not timestamp(validity["from"]) <= when < timestamp(validity["until"]):
        raise ValueError(f"{label}: signer outside historical validity interval")
    verify_envelope(envelope, domain_prefix, decode_public_key_entry(entry, label))
    return entry
