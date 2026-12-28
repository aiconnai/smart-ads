from __future__ import annotations

import ast
from datetime import date, datetime, timedelta, timezone
import hashlib
import inspect
import shutil
import subprocess
from types import MappingProxyType

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tools.governance._openssl_ed25519 import is_available
from tools.runtime_host import h31_identity
from tools.runtime_host.h31_identity import (
    H31IdentityError,
    REQUIRED_ROLES,
    ROLE_DOMAINS,
    SCHEMA,
    canonical_manifest,
    key_digest,
    key_id,
    verification_message,
    verify,
)

_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")
_ISSUED = "2026-12-28T12:00:00Z"
_EXPIRES = "2026-12-28T14:00:00Z"
_AT = "2026-12-28T12:30:00Z"


def _digest(ch: str) -> str:
    return "sha256:" + ch * 64


def _valid_manifest(**overrides) -> dict:
    doc = {
        "schema": SCHEMA,
        "synthetic_run_digest": _digest("1"),
        "image_pins": {
            "candidate": _digest("2"),
            "reference": _digest("3"),
        },
        "pair_digest": _digest("4"),
        "authority_intent_digest": _digest("5"),
        "issued_utc": _ISSUED,
        "expires_utc": _EXPIRES,
        "operational": "BLOCKED",
        "synthetic": True,
        "effect_authorized": False,
    }
    doc.update(overrides)
    return doc


@pytest.fixture(scope="module")
def openssl_signers(tmp_path_factory):
    """Test-only local OpenSSL Ed25519 signers; zero network, never used in runtime."""
    return make_signers(tmp_path_factory.mktemp("h31_synthetic_keys"))


def make_signers(workdir):
    openssl = shutil.which("openssl")
    assert openssl is not None, "local openssl binary is required for Ed25519 test signers"
    assert is_available() is True, "OpenSSL 3 libcrypto is required for Ed25519 verification"

    priv_paths: dict[str, object] = {}
    pub_keys: dict[str, bytes] = {}
    counter = 0

    for name in (*REQUIRED_ROLES, "outsider"):
        priv = workdir / f"{name}-private.pem"
        pub_der_path = workdir / f"{name}-public.der"
        subprocess.run(
            [openssl, "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
            capture_output=True,
            check=True,
            timeout=10,
        )
        subprocess.run(
            [openssl, "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der_path)],
            capture_output=True,
            check=True,
            timeout=10,
        )
        pub_der = pub_der_path.read_bytes()
        assert len(pub_der) == 44 and pub_der[:12] == _SPKI_HEADER
        priv_paths[name] = priv
        pub_keys[name] = pub_der[12:]

    def sign(signer_name: str, message: bytes) -> bytes:
        nonlocal counter
        counter += 1
        msg_path = workdir / f"msg-{counter}.bin"
        msg_path.write_bytes(message)
        sig = subprocess.run(
            [openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(priv_paths[signer_name]), "-in", str(msg_path)],
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout
        assert len(sig) == 64
        return sig

    def sign_raw_manifest(manifest: dict, signer_by_role: dict[str, str] | None = None) -> dict[str, bytes]:
        canonical = canonicalize_jcs(manifest)
        mapping = signer_by_role or {role: role for role in REQUIRED_ROLES}
        return {
            role: sign(mapping[role], ROLE_DOMAINS[role] + canonical)
            for role in REQUIRED_ROLES
        }

    trusted = {role: pub_keys[role] for role in REQUIRED_ROLES}
    return trusted, pub_keys, sign, sign_raw_manifest


def test_verify_accepts_valid_manifest_jcs_order_and_utc_boundaries(openssl_signers) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    signatures = sign_manifest(manifest)
    expected = "sha256:" + hashlib.sha256(canonical_manifest(manifest)).hexdigest()

    assert verify(manifest, signatures, trusted, at=_AT, revoked=frozenset()) == expected
    assert verify(
        manifest,
        MappingProxyType(signatures),
        MappingProxyType(trusted),
        at=datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc),
        revoked=[_digest("f")],
    ) == expected
    assert verify(
        manifest,
        signatures,
        trusted,
        at="2026-12-28T13:59:59.999999Z",
        revoked=(),
    ) == expected

    reordered = {k: manifest[k] for k in reversed(list(manifest))}
    reordered["image_pins"] = {"reference": _digest("3"), "candidate": _digest("2")}
    assert verify(reordered, signatures, trusted, at=_AT, revoked=set()) == expected


def test_rejects_replay_across_roles_wrong_domain_and_tampering(openssl_signers) -> None:
    trusted, _, sign, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    canonical = canonical_manifest(manifest)
    signatures = sign_manifest(manifest)

    replayed = {**signatures, "custodian": signatures["reviewer"]}
    with pytest.raises(H31IdentityError, match="replayed_signature"):
        verify(manifest, replayed, trusted, at=_AT, revoked=())

    swapped_sigs = {**signatures, "reviewer": signatures["custodian"], "custodian": signatures["reviewer"]}
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, swapped_sigs, trusted, at=_AT, revoked=())

    swapped_keys = {**trusted, "reviewer": trusted["custodian"], "custodian": trusted["reviewer"]}
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, swapped_sigs, swapped_keys, at=_AT, revoked=())

    wrong_domain = {**signatures, "custodian": sign("custodian", verification_message("reviewer", canonical))}
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, wrong_domain, trusted, at=_AT, revoked=())

    no_domain = {role: sign(role, canonical) for role in REQUIRED_ROLES}
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, no_domain, trusted, at=_AT, revoked=())

    bad_byte = bytearray(signatures["approver"])
    bad_byte[0] ^= 0x01
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, {**signatures, "approver": bytes(bad_byte)}, trusted, at=_AT, revoked=())

    outsider_sigs = sign_manifest(manifest, {"reviewer": "reviewer", "custodian": "custodian", "approver": "outsider"})
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, outsider_sigs, trusted, at=_AT, revoked=())

    tampered = _valid_manifest(pair_digest=_digest("9"))
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(tampered, signatures, trusted, at=_AT, revoked=())


@pytest.mark.parametrize(("role_a", "role_b"), [("reviewer", "custodian"), ("reviewer", "approver"), ("custodian", "approver")])
def test_rejects_reused_keys_even_with_valid_signatures(openssl_signers, role_a, role_b) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    reused_trusted = {**trusted, role_b: trusted[role_a]}
    reused_sigs = sign_manifest(manifest, {role: (role_a if role == role_b else role) for role in REQUIRED_ROLES})
    with pytest.raises(H31IdentityError, match="reused_key"):
        verify(manifest, reused_sigs, reused_trusted, at=_AT, revoked=())


def test_rejects_time_window_and_expiration_violations(openssl_signers) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    signatures = sign_manifest(manifest)

    with pytest.raises(H31IdentityError, match="not_yet_valid"):
        verify(manifest, signatures, trusted, at="2026-12-28T11:59:59.999999Z", revoked=())
    with pytest.raises(H31IdentityError, match="expired"):
        verify(manifest, signatures, trusted, at=_EXPIRES, revoked=())
    with pytest.raises(H31IdentityError, match="expired"):
        verify(manifest, signatures, trusted, at="2026-12-28T14:00:01Z", revoked=())

    for bad_expires in ("2026-12-28T14:00:00.000001Z", _ISSUED, "2026-12-28T11:59:59Z"):
        bad_manifest = _valid_manifest(expires_utc=bad_expires)
        with pytest.raises(H31IdentityError, match="invalid_window"):
            verify(bad_manifest, sign_manifest(bad_manifest), trusted, at=_AT, revoked=())

    for bad_at in (
        datetime(2026, 12, 28, 12, 30, 0),
        datetime(2026, 12, 28, 9, 30, 0, tzinfo=timezone(timedelta(hours=-3))),
        "2026-12-28T12:30:00+00:00",
        "2026-12-28 12:30:00Z",
        "2026-12-28T12:30:00Z\n",
        date(2026, 12, 28),
        1798461000,
        None,
    ):
        with pytest.raises(H31IdentityError, match="invalid_time"):
            verify(manifest, signatures, trusted, at=bad_at, revoked=())  # type: ignore[arg-type]


def test_rejects_revoked_identifiers_and_malformed_revocation_sets(openssl_signers) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    signatures = sign_manifest(manifest)
    manifest_digest = "sha256:" + hashlib.sha256(canonical_manifest(manifest)).hexdigest()

    revocation_targets = [
        manifest_digest,
        manifest["synthetic_run_digest"],
        manifest["image_pins"]["candidate"],
        manifest["image_pins"]["reference"],
        manifest["pair_digest"],
        manifest["authority_intent_digest"],
        key_id(trusted["reviewer"]),
        key_digest(trusted["custodian"]),
        key_id(trusted["approver"]),
    ]
    for target in revocation_targets:
        with pytest.raises(H31IdentityError, match=r":revoked\Z"):
            verify(manifest, signatures, trusted, at=_AT, revoked={target})

    for bad_revoked in (None, manifest_digest, b"sha256:" + b"a" * 64, {manifest_digest: True}, {"SHA256:" + "a" * 64}, {"bad"}):
        with pytest.raises(H31IdentityError, match="invalid_revoked"):
            verify(manifest, signatures, trusted, at=_AT, revoked=bad_revoked)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"operational": "OPEN"}, "operational_not_blocked"),
        ({"operational": ""}, "operational_not_blocked"),
        ({"synthetic": False}, "not_synthetic"),
        ({"synthetic": 1}, "not_synthetic"),
        ({"effect_authorized": True}, "effect_not_forbidden"),
        ({"effect_authorized": 0}, "effect_not_forbidden"),
    ],
)
def test_rejects_non_blocked_non_synthetic_or_authorized_effects(openssl_signers, overrides, expected_reason) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest(**overrides)
    with pytest.raises(H31IdentityError, match=expected_reason):
        verify(manifest, sign_manifest(manifest), trusted, at=_AT, revoked=())


def test_rejects_wrong_inputs_for_manifest_trusted_and_signatures(openssl_signers) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    signatures = sign_manifest(manifest)

    for bad_manifest in (
        None,
        ["not", "a", "dict"],
        {k: v for k, v in manifest.items() if k != "pair_digest"},
        {**manifest, "release": True},
        _valid_manifest(schema="smart_ads/other/v1"),
        _valid_manifest(synthetic_run_digest="sha256:" + "A" * 64),
        _valid_manifest(image_pins={}),
        _valid_manifest(image_pins={f"img{i}": _digest("2") for i in range(17)}),
        _valid_manifest(image_pins={"BadName": _digest("2")}),
        _valid_manifest(issued_utc="2026-02-30T12:00:00Z"),
        _valid_manifest(issued_utc="٢٠٢٦-١٢-٢٨T١٢:٠٠:٠٠Z"),
    ):
        with pytest.raises(H31IdentityError, match="invalid_manifest"):
            verify(bad_manifest, signatures, trusted, at=_AT, revoked=())  # type: ignore[arg-type]

    for bad_trusted in (
        None,
        {role: trusted[role] for role in ("reviewer", "custodian")},
        {**trusted, "extra": b"x" * 32},
        {**trusted, "reviewer": trusted["reviewer"][:-1]},
        {**trusted, "reviewer": trusted["reviewer"].hex()},
        {**trusted, "reviewer": b"\x00" * 32},
    ):
        with pytest.raises(H31IdentityError, match="invalid_trusted_keys"):
            verify(manifest, signatures, bad_trusted, at=_AT, revoked=())  # type: ignore[arg-type]

    for bad_sigs in (
        None,
        {role: signatures[role] for role in ("reviewer", "custodian")},
        {**signatures, "extra": b"x" * 64},
        {**signatures, "approver": signatures["approver"][:-1]},
        {**signatures, "approver": signatures["approver"].hex()},
    ):
        with pytest.raises(H31IdentityError, match="invalid_signatures"):
            verify(manifest, bad_sigs, trusted, at=_AT, revoked=())  # type: ignore[arg-type]


def test_fails_closed_on_verifier_errors_non_bool_and_redacts_secrets(openssl_signers, monkeypatch) -> None:
    trusted, _, _, sign_manifest = openssl_signers
    manifest = _valid_manifest()
    signatures = sign_manifest(manifest)

    monkeypatch.setattr(h31_identity, "try_verify_ed25519", lambda *_: None)
    with pytest.raises(H31IdentityError, match="verifier_unavailable"):
        verify(manifest, signatures, trusted, at=_AT, revoked=())

    monkeypatch.setattr(h31_identity, "try_verify_ed25519", lambda *_: 1)
    with pytest.raises(H31IdentityError, match=r":invalid_signature\Z"):
        verify(manifest, signatures, trusted, at=_AT, revoked=())

    def exploding_verifier(*_):
        raise RuntimeError("CANARY-INTERNAL-SECRET-42")

    monkeypatch.setattr(h31_identity, "try_verify_ed25519", exploding_verifier)
    with pytest.raises(H31IdentityError) as exc_info:
        verify(manifest, signatures, trusted, at=_AT, revoked=())
    assert exc_info.value.reason == "verifier_unavailable"
    assert "CANARY" not in str(exc_info.value)
    assert exc_info.value.__cause__ is None

    with pytest.raises(H31IdentityError) as canary_exc:
        verify(_valid_manifest(schema="CANARY-PAYLOAD-99"), signatures, trusted, at=_AT, revoked=())
    assert "CANARY" not in str(canary_exc.value)


def test_runtime_module_contains_no_signing_or_secret_loading() -> None:
    tree = ast.parse(inspect.getsource(h31_identity))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module.split(".")[0])
            imported.update(alias.name for alias in node.names)

    forbidden = {
        "subprocess",
        "os",
        "pathlib",
        "socket",
        "http",
        "urllib",
        "secrets",
        "try_sign_ed25519_pem",
        "try_raw_public_key_from_pem",
    }
    assert imported.isdisjoint(forbidden)
    assert all("sign" not in name.lower() for name in h31_identity.__all__)


@pytest.mark.parametrize("reason", ["invalid_trusted_keys", "invalid_signatures"])
def test_unavailable_role_value_is_redacted(openssl_signers, reason):
    class Broken(dict):
        def __getitem__(self, key):
            raise RuntimeError("CANARY-SECRET")

    trusted, _, _, sign = openssl_signers
    manifest = _valid_manifest()
    signatures = sign(manifest)
    if reason == "invalid_signatures":
        signatures = Broken(signatures)
    else:
        trusted = Broken(trusted)
    with pytest.raises(H31IdentityError) as exc:
        verify(manifest, signatures, trusted, at=_AT, revoked=[])
    assert exc.value.reason == reason and "CANARY" not in str(exc.value)
    assert exc.value.__cause__ is None
