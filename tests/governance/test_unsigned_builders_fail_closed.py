"""`build-registry` and `build-live-read-activation`: private keys and malformed drafts never reach disk."""
from __future__ import annotations

import base64
import copy
import hashlib
from pathlib import Path
import subprocess
from typing import Any

import pytest

from smart_ads.contracts.activation_reconciliation import SmartAdsLiveReadActivationReceipt
from tools.governance import artifacts, cli, p1
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import make_locator

ACTIVATION = "smart_ads/smart_ads_live_read_activation_receipt/v1"
SECRET = "TOPSECRETMATERIAL"
# Assembled at run time so that no PEM private-key marker is committed to the repository.
PEM = f"-----BEGIN {'PRIVATE'} KEY-----\n{SECRET}\n-----END {'PRIVATE'} KEY-----\n"
OPENSSH_PEM = PEM.replace("BEGIN ", "BEGIN OPENSSH ").replace("END ", "END OPENSSH ")
REF_DIGEST = "sha256:" + "1" * 64


def _entry() -> dict[str, Any]:
    raw = b"\x02" * 32
    digest = hashlib.sha256(raw).hexdigest()
    return {
        "key_id": f"key:ed25519:{digest}", "public_key_base64": base64.b64encode(raw).decode("ascii"),
        "public_key_sha256": f"sha256:{digest}", "principal": "principal:ronaldo", "tenant": "tenant:mbras",
        "role": "gate2_approver", "validity": {"from": "2026-01-01T00:00:00Z", "until": "2027-01-01T00:00:00Z"},
        "lifecycle_state": "active", "allowed_actions": [{"schema": "gate2_approval_receipt/v1", "action": "gate2_approve"}],
    }


def _registry_params() -> dict[str, Any]:
    return {
        "trust_anchor_id": "trust-anchor:t8", "epoch": 1, "issued_at_utc": "2026-01-01T00:00:00Z",
        "entries": [_entry()], "signer_key_id": "key:ed25519:" + "a" * 64,
    }


def _activation_params() -> dict[str, Any]:
    def loc(name: str) -> dict[str, Any]:
        return make_locator(f"smart_ads/{name}/v1", name.encode("ascii"))

    return {
        "activation_id": "activation-t8-001",
        "migration_run_context_locator": loc("migration_run_context"),
        "wheel_build_provenance_locator": loc("wheel_build_provenance"),
        "wheel_digest": REF_DIGEST,
        "legacy_seam_release_locator": loc("legacy_seam_release"),
        "consumer_commit_sha": "c" * 40,
        "ibvi_ads_delegation_contract_locator": loc("ibvi_ads_delegation_contract"),
        "consumer_feature_flag_contract_locator": loc("consumer_feature_flag_contract"),
        "read_plane_scope": "scope:read-plane-t8",
        "approving_principal_ref": "principal:ronaldo",
        "legacy_step2_evidence_locator": loc("legacy_step2_implementation_evidence"),
        "issued_at_utc": "2026-10-01T00:00:00Z",
        "valid_until_utc": "2026-10-02T00:00:00Z",
        "key_registry_snapshot_locator": loc("key_authorization_registry"),
        "signer_key_id": "key:ed25519:" + "a" * 64,
    }


def _run(tmp_path: Path, command: str, params: Any, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str, Path]:
    params_path, out = tmp_path / "params.json", tmp_path / "out.json"
    params_path.write_bytes(canonicalize(params))
    capsys.readouterr()
    rc = cli.main([command, "--params", str(params_path), "--out", str(out)])
    captured = capsys.readouterr()
    return rc, captured.out, captured.err, out


def _set(params: dict[str, Any], path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    result = copy.deepcopy(params)
    node: Any = result
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return result


_REGISTRY_SECRETS = {
    "top_level_field": (("private_key",), SECRET),
    "top_level_camel": (("privateKey",), SECRET),
    "entry_field": (("entries", 0, "private_key_base64"), SECRET),
    "entry_secret_key": (("entries", 0, "secret-key"), SECRET),
    "validity_nested": (("entries", 0, "validity", "signingPrivateKey"), SECRET),
    "action_signing_camel": (("entries", 0, "allowed_actions", 0, "signingKey"), SECRET),
    "action_signing_kebab": (("entries", 0, "allowed_actions", 0, "signing-key"), SECRET),
    "entry_signing_suffixed": (("entries", 0, "signingKeyBase64"), SECRET),
    "entry_priv_pem_camel": (("entries", 0, "privPem"), SECRET),
    "entry_signer_pem_camel": (("entries", 0, "signerKeyPem"), SECRET),
    "action_nested": (("entries", 0, "allowed_actions", 0, "private_key_pem"), SECRET),
    "deeply_nested": (("entries", 0, "allowed_actions", 0, "meta"), {"a": [{"b": {"PRIVATE_KEY": SECRET}}]}),
    "pem_in_known_field": (("entries", 0, "principal"), PEM),
    "pem_in_trust_anchor_id": (("trust_anchor_id",), PEM),
    "pem_lowercase": (("entries", 0, "tenant"), PEM.lower()),
    "pem_openssh": (("entries", 0, "role"), OPENSSH_PEM),
    "pem_in_list": (("entries", 0, "allowed_actions"), [["ok", PEM]]),
    "pem_as_member_name": (("entries", 0, PEM), "x"),
}


@pytest.mark.parametrize("case", sorted(_REGISTRY_SECRETS))
def test_build_registry_rejects_private_key_material_before_writing(
    case: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, value = _REGISTRY_SECRETS[case]
    params = _set(_registry_params(), path, value)
    rc, stdout, err, out = _run(tmp_path, "build-registry", params, capsys)
    assert rc == 1 and stdout == "" and not out.exists()
    assert "private key" in err and "forbidden" in err
    assert SECRET.lower() not in err.lower()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["params.json"]
    if set(params) == set(_registry_params()):
        with pytest.raises(ValueError, match="private key .*forbidden") as exc:
            artifacts.build_key_registry(**params)
        assert SECRET.lower() not in str(exc.value).lower()


def test_build_registry_rejection_keeps_an_existing_output_untouched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "out.json").write_bytes(b"previous")
    rc, _, _, out = _run(tmp_path, "build-registry", _set(_registry_params(), ("entries", 0, "private_key"), SECRET), capsys)
    assert rc == 1 and out.read_bytes() == b"previous"


def test_build_registry_rejects_unknown_members_and_accepts_the_clean_draft(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for path in (("note",), ("entries", 0, "note"), ("entries", 0, "allowed_actions", 0, "note"), ("entries", 0, "validity", "note")):
        rc, _, _, out = _run(tmp_path, "build-registry", _set(_registry_params(), path, "harmless"), capsys)
        assert rc == 1 and not out.exists()
    rc, _, err, out = _run(tmp_path, "build-registry", _registry_params(), capsys)
    assert rc == 0, err
    assert loads_strict(out.read_text("utf-8"))["entries"] == [_entry()]


@pytest.mark.parametrize(
    "grants",
    [None, {}, ["sign"], [{"schema": "x/v1"}], [{"action": "sign"}], [{"schema": "", "action": "sign"}], [{"schema": "x/v1", "action": 1}]],
    ids=repr,
)
def test_build_registry_closes_the_allowed_actions_shape(grants: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = _set(_registry_params(), ("entries", 0, "allowed_actions"), grants)
    rc, _, err, out = _run(tmp_path, "build-registry", params, capsys)
    assert rc == 1 and not out.exists() and "allowed_actions" in err


@pytest.mark.parametrize(
    ("issued", "until"),
    [
        ("2026-10-01T00:00:00.123456Z", "2026-10-02T00:00:00.654321Z"),
        ("2026-10-01T00:00:00.123456Z", "2026-10-02T00:00:00Z"),
        ("2026-10-01T00:00:00Z", "2026-10-01T00:00:00.000001Z"),
    ],
)
def test_activation_accepts_the_microsecond_instants_of_the_contract(
    issued: str, until: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    params = {**_activation_params(), "issued_at_utc": issued, "valid_until_utc": until}
    rc, _, err, out = _run(tmp_path, "build-live-read-activation", params, capsys)
    assert rc == 0, err
    receipt = SmartAdsLiveReadActivationReceipt.from_dict(loads_strict(out.read_text("utf-8")), require_signed=False)
    assert (receipt.issued_at_utc, receipt.valid_until_utc) == (issued, until)


def test_activation_draft_is_unsigned_eligibility_only_and_accepted_by_the_contract() -> None:
    params = _activation_params()
    before = copy.deepcopy(params)
    draft = artifacts.build_live_read_activation_receipt(**params)
    assert params == before
    assert set(draft) == SmartAdsLiveReadActivationReceipt.KEYS
    assert draft["$schema"] == ACTIVATION and draft["eligibility_only"] is True and "effect_authorized" not in draft
    assert set(draft["integrity"]) == {"key_id", "key_registry_snapshot_locator"}
    for stem in ("legacy_seam_release", "ibvi_ads_delegation_contract", "consumer_feature_flag_contract", "legacy_step2_evidence"):
        assert draft[f"{stem}_digest"] == draft[f"{stem}_locator"]["content_digest"]
    receipt = SmartAdsLiveReadActivationReceipt.from_dict(draft, require_signed=False)
    assert receipt.eligibility_only is True and receipt.consumer_repository == draft["consumer_repository"]


def test_activation_cli_draft_signs_verifies_and_satisfies_the_signed_contract(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pem = tmp_path / "approver.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
    raw = p1.raw_public_key_from_pem(pem)
    params = {**_activation_params(), "signer_key_id": p1.key_id_for(raw), "effect_authorized": False}
    rc, stdout, err, out = _run(tmp_path, "build-live-read-activation", params, capsys)
    assert rc == 0, err
    info = loads_strict(stdout)
    assert (info["signed"], info["eligibility_only"], info["effect_authorized"]) == (False, True, False)
    signed = tmp_path / "signed.json"
    assert cli.main(["sign", "--schema", ACTIVATION, "--key", str(pem), "--in", str(out), "--out", str(signed)]) == 0
    pub = base64.b64encode(raw).decode("ascii")
    assert cli.main(["verify", "--schema", ACTIVATION, "--pubkey-raw-base64", pub, "--in", str(signed)]) == 0
    envelope = loads_strict(signed.read_text("utf-8"))
    SmartAdsLiveReadActivationReceipt.from_dict(envelope, require_signed=True)
    p1.verify_envelope(envelope, SmartAdsLiveReadActivationReceipt.P1_DOMAIN_PREFIX, raw)


_WRONG_LOCATOR = make_locator("smart_ads/gate2_approval_receipt/v1", b"wrong")
_ACTIVATION_NEGATIVES: dict[str, tuple[str, Any]] = {
    **{f"wrong_type_{name}": (name, _WRONG_LOCATOR) for name in _activation_params() if name.endswith("_locator")},
    "locator_null": ("legacy_seam_release_locator", None),
    "activation_id_empty": ("activation_id", ""),
    "activation_id_padded": ("activation_id", " id "),
    "wheel_digest_bare": ("wheel_digest", "1" * 64),
    "wheel_digest_upper": ("wheel_digest", "sha256:" + "A" * 64),
    "commit_short": ("consumer_commit_sha", "c" * 39),
    "commit_upper": ("consumer_commit_sha", "C" * 40),
    "scope_prefix": ("read_plane_scope", "principal:read-plane"),
    "principal_prefix": ("approving_principal_ref", "scope:ronaldo"),
    "principal_not_string": ("approving_principal_ref", 1),
    "issued_offset": ("issued_at_utc", "2026-10-01T00:00:00+00:00"),
    "issued_impossible_date": ("issued_at_utc", "2026-02-30T00:00:00Z"),
    "issued_milliseconds": ("issued_at_utc", "2026-10-01T00:00:00.123Z"),
    "issued_nanoseconds": ("issued_at_utc", "2026-10-01T00:00:00.123456789Z"),
    "issued_non_ascii_digits": ("issued_at_utc", "2026-10-01T00:00:00.12345\u0666Z"),
    "issued_trailing_newline": ("issued_at_utc", "2026-10-01T00:00:00Z\n"),
    "until_before_issue_by_micros": ("valid_until_utc", "2026-09-30T23:59:59.999999Z"),
    "expired_before_issue": ("valid_until_utc", "2026-09-30T00:00:00Z"),
    "zero_length_window": ("valid_until_utc", "2026-10-01T00:00:00Z"),
    "key_id": ("signer_key_id", "key:ed25519:zz"),
    "effect_true": ("effect_authorized", True),
    "effect_zero": ("effect_authorized", 0),
    "effect_null": ("effect_authorized", None),
    "eligibility_override": ("eligibility_only", False),
    "consumer_repository_override": ("consumer_repository", "other/repo"),
    "digest_override": ("legacy_seam_release_digest", REF_DIGEST),
    "unknown_member": ("note", "x"),
}


@pytest.mark.parametrize("case", sorted(_ACTIVATION_NEGATIVES))
def test_activation_builder_rejects_schema_violations_without_writing(
    case: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name, value = _ACTIVATION_NEGATIVES[case]
    params = {**_activation_params(), name: value}
    rc, stdout, err, out = _run(tmp_path, "build-live-read-activation", params, capsys)
    assert rc == 1 and stdout == "" and err.startswith("error: ") and not out.exists()
    with pytest.raises((TypeError, ValueError)):
        artifacts.build_live_read_activation_receipt(**params)


@pytest.mark.parametrize("missing", sorted(_activation_params()))
def test_activation_cli_requires_every_parameter(missing: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = {k: v for k, v in _activation_params().items() if k != missing}
    rc, _, _, out = _run(tmp_path, "build-live-read-activation", params, capsys)
    assert rc == 1 and not out.exists()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("private_key",), SECRET),
        (("wheel_build_provenance_locator", "private_key_pem"), SECRET),
        (("key_registry_snapshot_locator", "meta"), [{"privateKey": SECRET}]),
        (("approving_principal_ref",), PEM),
        (("migration_run_context_locator", PEM), "x"),
    ],
    ids=["top-level", "in-locator", "nested-list", "pem-value", "pem-member-name"],
)
def test_activation_builder_rejects_private_key_material(
    path: tuple[Any, ...], value: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    params = _set(_activation_params(), path, value)
    rc, _, err, out = _run(tmp_path, "build-live-read-activation", params, capsys)
    assert rc == 1 and not out.exists() and "private key" in err and SECRET not in err
    if set(params) == set(_activation_params()):
        with pytest.raises(ValueError, match="private key"):
            artifacts.build_live_read_activation_receipt(**params)
