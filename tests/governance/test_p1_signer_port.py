"""P1 signer port: byte parity with the PEM signer while no private key exists on disk."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import subprocess
from typing import Any

import pytest

from tools.governance import _openssl_ed25519, artifacts, p1
from tools.governance.jcs import canonicalize
from tools.governance.locator import make_locator

REGISTRY = "smart_ads/key_authorization_registry/v1"
CONTEXT = "smart_ads/migration_run_context/v1"
_PKCS8_SEED_HEADER = bytes.fromhex("302e020100300506032b657004220420")

# Minimal RFC 8032 Ed25519 signer: the in-memory key custodian of these tests.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _Q) % _Q
_BY = 4 * pow(5, -1, _Q) % _Q
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_Point = tuple[int, int, int, int]


def _add(a: _Point, b: _Point) -> _Point:
    e1, e2 = (a[1] - a[0]) * (b[1] - b[0]) % _Q, (a[1] + a[0]) * (b[1] + b[0]) % _Q
    c, d = 2 * a[3] * b[3] * _D % _Q, 2 * a[2] * b[2] % _Q
    e, f, g, h = e2 - e1, d - c, d + c, e2 + e1
    return e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q


def _mul_base(scalar: int) -> bytes:
    acc: _Point = (0, 1, 1, 0)
    point: _Point = (_BX, _BY, 1, _BX * _BY % _Q)
    while scalar:
        if scalar & 1:
            acc = _add(acc, point)
        point = _add(point, point)
        scalar >>= 1
    inv = pow(acc[2], -1, _Q)
    x, y = acc[0] * inv % _Q, acc[1] * inv % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


class MemorySigner:
    """Port holding the seed only in memory and recording every message it is asked to sign."""

    def __init__(self, seed: bytes) -> None:
        digest = hashlib.sha512(seed).digest()
        self._scalar = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
        self._nonce_prefix = digest[32:]
        self.public = _mul_base(self._scalar)
        self.messages: list[bytes] = []

    def __call__(self, message: bytes, /) -> bytes:
        self.messages.append(message)
        r = int.from_bytes(hashlib.sha512(self._nonce_prefix + message).digest(), "little") % _L
        point = _mul_base(r)
        k = int.from_bytes(hashlib.sha512(point + self.public + message).digest(), "little") % _L
        return point + ((r + k * self._scalar) % _L).to_bytes(32, "little")


def _ephemeral_key(tmp_path: Path, name: str = "ephemeral") -> tuple[Path, bytes]:
    """Generate a throwaway PEM and return it with its raw seed."""
    pem = tmp_path / f"{name}.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", str(pem), "-outform", "DER"], check=True, capture_output=True).stdout
    assert der[: len(_PKCS8_SEED_HEADER)] == _PKCS8_SEED_HEADER and len(der) == len(_PKCS8_SEED_HEADER) + 32
    return pem, der[len(_PKCS8_SEED_HEADER) :]


def _drafts(key_id: str) -> dict[str, dict[str, Any]]:
    registry = artifacts.build_key_registry(
        trust_anchor_id="port-anchor", epoch=1, issued_at_utc="2026-01-01T00:00:00Z", entries=[], signer_key_id=key_id,
    )
    context = {
        "$schema": CONTEXT, "run_id": "run-ç-1",
        "integrity": {"key_id": key_id, "key_registry_snapshot_locator": make_locator(REGISTRY, b"registry")},
    }
    return {REGISTRY: registry, CONTEXT: context}


def test_memory_signer_matches_rfc8032_vector() -> None:
    signer = MemorySigner(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    assert signer.public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert signer(b"").hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )


def test_port_signature_is_byte_identical_to_pem_signature_without_pem_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pem, seed = _ephemeral_key(tmp_path)
    signer = MemorySigner(seed)
    assert signer.public == p1.raw_public_key_from_pem(pem)
    drafts = _drafts(p1.key_id_for(signer.public))
    from_pem = {schema: p1.sign_envelope(draft, p1.domain_prefix_for(schema), pem) for schema, draft in drafts.items()}

    pem.unlink()
    assert list(tmp_path.iterdir()) == []

    def _forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("port signing must not reach the PEM signer or the filesystem")

    for owner, name in (
        (p1, "_openssl_sign"), (p1, "_openssl_sign_cli"), (_openssl_ed25519, "try_sign_ed25519_pem"),
        (p1.tempfile, "TemporaryDirectory"), (Path, "read_bytes"), (Path, "write_bytes"),
    ):
        monkeypatch.setattr(owner, name, _forbidden)

    for schema, draft in drafts.items():
        before = copy.deepcopy(draft)
        signed = p1.sign_p1_with_port(draft, schema=schema, signer_port=signer, key_id=draft["integrity"]["key_id"])
        assert canonicalize(signed) == canonicalize(from_pem[schema])
        assert draft == before
        digest = hashlib.sha256(canonicalize(p1.preimage(draft))).digest()
        assert signer.messages[-1] == p1.domain_prefix_for(schema).encode("utf-8") + b"\x00" + digest
    assert len(signer.messages) == len(drafts)
    monkeypatch.undo()
    for schema, signed in from_pem.items():
        p1.verify_envelope(signed, p1.domain_prefix_for(schema), signer.public)
    assert list(tmp_path.iterdir()) == []


def test_port_accepts_bare_schema_fills_missing_key_id_and_resigns_cleanly(tmp_path: Path) -> None:
    signer = MemorySigner(b"\x07" * 32)
    key_id = p1.key_id_for(signer.public)
    draft = _drafts(key_id)[CONTEXT]
    expected = p1.sign_p1_with_port(draft, schema=CONTEXT, signer_port=signer, key_id=key_id, public_key_raw32=signer.public)
    anonymous = copy.deepcopy(draft)
    anonymous["integrity"]["key_id"] = None
    assert p1.sign_p1_with_port(anonymous, schema="migration_run_context/v1", signer_port=signer, key_id=key_id) == expected
    assert p1.sign_p1_with_port(expected, schema=CONTEXT, signer_port=signer, key_id=key_id) == expected


@pytest.mark.parametrize(
    ("schema", "key_id", "match"),
    [
        (REGISTRY, None, "does not match"),
        ("smart_ads/unknown/v1", None, "does not match"),
        (CONTEXT, "key:ed25519:" + "0" * 64, "key_id does not match"),
        (CONTEXT, "key:ed25519:XYZ", "key_id must be"),
        (CONTEXT, "", "key_id must be"),
    ],
)
def test_port_rejects_bad_schema_or_key_id_before_signing(schema: str, key_id: str | None, match: str) -> None:
    signer = MemorySigner(b"\x07" * 32)
    own = p1.key_id_for(signer.public)
    with pytest.raises(ValueError, match=match):
        p1.sign_p1_with_port(_drafts(own)[CONTEXT], schema=schema, signer_port=signer, key_id=own if key_id is None else key_id)
    assert signer.messages == []


def test_port_rejects_schema_without_domain_prefix_before_signing() -> None:
    signer = MemorySigner(b"\x07" * 32)
    key_id = p1.key_id_for(signer.public)
    draft = {"$schema": "smart_ads/unknown/v1", "integrity": {"key_id": key_id}}
    with pytest.raises(ValueError, match="no P1 domain prefix"):
        p1.sign_p1_with_port(draft, schema="smart_ads/unknown/v1", signer_port=signer, key_id=key_id)
    assert signer.messages == []


@pytest.mark.parametrize("reply", [b"", b"\x00" * 63, b"\x00" * 65, "0" * 64, None, bytearray(64)])
def test_port_rejects_malformed_signatures(reply: Any) -> None:
    key_id = "key:ed25519:" + "a" * 64
    with pytest.raises(ValueError, match="exactly 64 signature bytes"):
        p1.sign_p1_with_port(_drafts(key_id)[CONTEXT], schema=CONTEXT, signer_port=lambda _m: reply, key_id=key_id)


def test_port_bound_to_another_key_is_caught_by_the_public_key_check() -> None:
    expected, other = MemorySigner(b"\x01" * 32), MemorySigner(b"\x02" * 32)
    key_id = p1.key_id_for(expected.public)
    with pytest.raises(ValueError, match="signature verification failed"):
        p1.sign_p1_with_port(
            _drafts(key_id)[CONTEXT], schema=CONTEXT, signer_port=other, key_id=key_id, public_key_raw32=expected.public,
        )
