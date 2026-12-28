"""Regression tests for Smart Ads H3.1 offline synthetic supervisor CLI."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tests.contract.test_h31_profile import profile
from tests.runtime_host.test_h31_identity import openssl_signers  # noqa: F401
from tests.runtime_host.test_h31_pair import example
from tools.runtime_host import h31_identity, h31_pair, h31_rehearsal

REPO_ROOT = Path(__file__).resolve().parents[2]
DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def packet(
    signers: tuple[Any, ...],
    profile_data: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a valid signed (trust, envelope) synthetic H3.1 rehearsal packet."""
    trusted, _pub_keys, _sign, sign_raw_manifest = signers
    files, pins, observations = profile_data
    pair = example()
    at = observations["authority"]["at"]
    run = "sha256:" + hashlib.sha256(
        canonicalize_jcs({"files": files, "pins": pins, "observations": observations})
    ).hexdigest()
    intent_obj = {
        "run": run,
        "files": files,
        "pins": pins,
        "observations": observations,
    }
    authority_intent_digest = "sha256:" + hashlib.sha256(
        canonicalize_jcs(intent_obj)
    ).hexdigest()
    pair_digest = "sha256:" + hashlib.sha256(canonicalize_jcs(pair)).hexdigest()
    image_pins = {
        kind: pins["images"][kind].rsplit("@", 1)[1]
        for kind in ("executor", "clock")
    }
    manifest = {
        "schema": h31_identity.SCHEMA,
        "synthetic_run_digest": run,
        "image_pins": image_pins,
        "pair_digest": pair_digest,
        "authority_intent_digest": authority_intent_digest,
        "issued_utc": at,
        "expires_utc": pins["expiry"],
        "operational": "BLOCKED",
        "synthetic": True,
        "effect_authorized": False,
    }
    raw_sigs = sign_raw_manifest(manifest)
    signatures = {role: raw_sigs[role].hex() for role in h31_identity.REQUIRED_ROLES}
    trust = {
        "keys": {role: trusted[role].hex() for role in h31_identity.REQUIRED_ROLES},
        "revoked": [],
        "at": at,
        "run": run,
        "files": files,
        "pins": pins,
        "observations": observations,
    }
    envelope = {
        "manifest": manifest,
        "signatures": signatures,
        "pair": pair,
    }
    return trust, envelope


def _resign(signers: tuple[Any, ...], envelope: dict[str, Any]) -> None:
    _trusted, _pub_keys, _sign, sign_raw_manifest = signers
    raw_sigs = sign_raw_manifest(envelope["manifest"])
    envelope["signatures"] = {role: raw_sigs[role].hex() for role in h31_identity.REQUIRED_ROLES}


def _setup_authority(tmp_path: Path, trust: dict[str, Any], name: str = "authority") -> Path:
    auth_dir = tmp_path / name
    auth_dir.mkdir(mode=0o700)
    auth_dir.chmod(0o700)
    (auth_dir / "trusted.json").write_bytes(json.dumps(trust, sort_keys=True).encode("utf-8"))
    (auth_dir / "trusted.json").chmod(0o600)
    return auth_dir


def _run_cli_process(auth_dir: Path, payload: bytes) -> tuple[int, dict[str, Any], str, bytes]:
    proc = subprocess.run(
        [sys.executable, "-m", "tools.runtime_host.h31_rehearsal", str(auth_dir)],
        input=payload,
        capture_output=True,
        cwd=str(REPO_ROOT),
        env={"PYTHONPATH": str(REPO_ROOT / "src"), "PATH": os.defpath},
        timeout=30,
        check=False,
    )
    raw_out = proc.stdout.decode("utf-8")
    return proc.returncode, json.loads(raw_out), raw_out, proc.stderr


def _run_cli_inproc(auth_dir: Path, payload: bytes) -> tuple[int, dict[str, Any], str]:
    out = io.StringIO()
    code = h31_rehearsal.main(
        [str(auth_dir)],
        stdin_stream=io.BytesIO(payload),
        stdout_stream=out,
    )
    raw_out = out.getvalue()
    return code, json.loads(raw_out), raw_out


def _assert_safe_invariants(result: dict[str, Any], expected_state: str) -> None:
    assert result["schema"] == h31_rehearsal.RESULT_SCHEMA
    assert result["state"] == expected_state
    assert result["synthetic"] is True
    assert result["operational"] == "BLOCKED"
    assert result["dispatch_available"] is False
    assert result["release"] is False
    assert result["retry"] is False
    assert result["effect_authorized"] is False
    assert DIGEST_RE.fullmatch(result["digests"]["output_digest"])


def test_cli_fresh_process_verified_and_replay_blocked(tmp_path: Path, openssl_signers) -> None:
    trust, envelope = packet(openssl_signers, profile())
    auth_dir = _setup_authority(tmp_path, trust)
    payload = json.dumps(envelope).encode("utf-8")

    code, res, raw_out, stderr = _run_cli_process(auth_dir, payload)
    assert code == 0
    assert stderr == b""
    _assert_safe_invariants(res, "VERIFIED_OFFLINE")
    assert res["reason_code"] == "OK"
    for key in (
        "synthetic_run_digest",
        "manifest_digest",
        "authority_intent_digest",
        "pair_digest",
        "trust_snapshot_digest",
        "pair_result_digest",
        "pair_canonical_digest",
        "output_digest",
    ):
        assert DIGEST_RE.fullmatch(res["digests"][key])
    assert res["digests"]["synthetic_run_digest"] == trust["run"]

    # Ensure no raw payloads, host/app metadata, keys, or signatures leak.
    for forbidden in (
        "syn:camp_001",
        "registry.invalid",
        "smart-ads-h31",
        trust["keys"]["reviewer"],
        envelope["signatures"]["reviewer"],
    ):
        assert forbidden not in raw_out

    run_hex = trust["run"].removeprefix("sha256:")
    claim_path = auth_dir / run_hex
    intent_path = claim_path.with_suffix(".intent")
    result_path = claim_path.with_suffix(".result")
    assert claim_path.is_file()
    assert intent_path.is_file()
    assert result_path.is_file()
    assert stat.S_IMODE(result_path.stat().st_mode) == 0o400
    saved_result = json.loads(result_path.read_text(encoding="utf-8"))
    assert saved_result == res

    # Replay must fail closed without altering immutable .result.
    code2, res2, _raw2, stderr2 = _run_cli_process(auth_dir, payload)
    assert code2 == 1
    assert stderr2 == b""
    _assert_safe_invariants(res2, "BLOCKED")
    assert res2["reason_code"] == "RUN_ALREADY_RESERVED"
    assert json.loads(result_path.read_text(encoding="utf-8")) == saved_result


def test_cli_blocks_insecure_dir_symlinks_and_non_canonical_hex(
    tmp_path: Path, openssl_signers
) -> None:
    trust, envelope = packet(openssl_signers, profile())
    payload = json.dumps(envelope).encode("utf-8")

    # Non-0700 directory must fail closed.
    loose_dir = _setup_authority(tmp_path, trust, name="loose")
    loose_dir.chmod(0o755)
    code, res, _, _ = _run_cli_process(loose_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "INSECURE_AUTHORITY_DIR"

    # Symlinked authority directory must fail closed.
    real_dir = _setup_authority(tmp_path, trust, name="real_auth")
    link_dir = tmp_path / "link_auth"
    link_dir.symlink_to(real_dir)
    code, res, _, _ = _run_cli_process(link_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "SYMLINK_NOT_ALLOWED"

    # Symlinked trusted.json must fail closed.
    sym_dir = tmp_path / "sym_trust"
    sym_dir.mkdir(mode=0o700)
    sym_dir.chmod(0o700)
    external = tmp_path / "external_trust.json"
    external.write_bytes(json.dumps(trust).encode("utf-8"))
    (sym_dir / "trusted.json").symlink_to(external)
    code, res, _, _ = _run_cli_process(sym_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")

    assert res["reason_code"] == "TRUST_UNAVAILABLE"

    # Uppercase hex public key in trusted.json must fail closed.
    bad_trust = json.loads(json.dumps(trust))
    bad_trust["keys"]["reviewer"] = bad_trust["keys"]["reviewer"].upper()
    upper_key_dir = _setup_authority(tmp_path, bad_trust, name="upper_key")
    code, res, _, _ = _run_cli_process(upper_key_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "INVALID_TRUST_KEYS"

    # Uppercase hex signature in envelope must fail closed.
    bad_env = json.loads(json.dumps(envelope))
    bad_env["signatures"]["approver"] = bad_env["signatures"]["approver"].upper()
    code, res, _, _ = _run_cli_process(real_dir, json.dumps(bad_env).encode("utf-8"))
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "INVALID_SIGNATURES"


@pytest.mark.parametrize(
    "mutation",
    [
        "pair_after_sign",
        "bad_run_binding",
        "bad_intent_binding",
        "bad_image_pins",
        "bad_expiry",
        "profile_egress",
        "revoked_key",
    ],
)
def test_cli_fresh_process_mutations_blocked_without_reservation(
    tmp_path: Path, openssl_signers, mutation: str
) -> None:
    files, pins, obs = profile()
    if mutation == "profile_egress":
        obs["executor"]["provider_egress"] = True
    trust, envelope = packet(openssl_signers, (files, pins, obs))

    if mutation == "pair_after_sign":
        envelope["pair"]["candidate"]["rows"][0]["clicks"] += 1
    elif mutation == "bad_run_binding":
        envelope["manifest"]["synthetic_run_digest"] = "sha256:" + "9" * 64
        _resign(openssl_signers, envelope)
    elif mutation == "bad_intent_binding":
        envelope["manifest"]["authority_intent_digest"] = "sha256:" + "8" * 64
        _resign(openssl_signers, envelope)
    elif mutation == "bad_image_pins":
        envelope["manifest"]["image_pins"]["clock"] = envelope["manifest"]["image_pins"]["executor"]
        _resign(openssl_signers, envelope)
    elif mutation == "bad_expiry":
        envelope["manifest"]["expires_utc"] = "2026-12-28T15:59:59Z"
        _resign(openssl_signers, envelope)
    elif mutation == "revoked_key":
        trusted, _pub, _sign, _sign_raw = openssl_signers
        trust["revoked"] = [h31_identity.key_id(trusted["custodian"])]

    auth_dir = _setup_authority(tmp_path, trust, name=f"mut_{mutation}")
    code, res, _, _ = _run_cli_process(auth_dir, json.dumps(envelope).encode("utf-8"))
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == {
        "pair_after_sign": "PAIR_DIGEST_MISMATCH", "bad_run_binding": "RUN_DIGEST_MISMATCH",
        "bad_intent_binding": "INTENT_DIGEST_MISMATCH", "bad_image_pins": "IMAGE_PINS_MISMATCH",
        "bad_expiry": "EXPIRY_MISMATCH", "profile_egress": "PROFILE_BLOCKED", "revoked_key": "ATTESTATION_REVOKED",
    }[mutation]
    run_hex = trust["run"].removeprefix("sha256:")
    assert not (auth_dir / run_hex).exists()
    assert not (auth_dir / f"{run_hex}.result").exists()


def test_cli_pair_mismatch_keeps_reservation_and_blocks_replay(
    tmp_path: Path, openssl_signers
) -> None:
    trust, envelope = packet(openssl_signers, profile())
    envelope["pair"]["candidate"]["rows"][0]["clicks"] += 1
    envelope["manifest"]["pair_digest"] = "sha256:" + hashlib.sha256(
        canonicalize_jcs(envelope["pair"])
    ).hexdigest()
    _resign(openssl_signers, envelope)

    auth_dir = _setup_authority(tmp_path, trust)
    payload = json.dumps(envelope).encode("utf-8")
    code, res, _, _ = _run_cli_process(auth_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "PAIR_BLOCKED"

    run_hex = trust["run"].removeprefix("sha256:")
    assert (auth_dir / run_hex).is_file()
    assert (auth_dir / f"{run_hex}.intent").is_file()
    assert not (auth_dir / f"{run_hex}.result").exists()

    code2, res2, _, _ = _run_cli_process(auth_dir, payload)
    assert code2 == 1
    _assert_safe_invariants(res2, "BLOCKED")
    assert res2["reason_code"] == "RUN_ALREADY_RESERVED"


def test_crash_during_compare_preserves_reservation_and_blocks_replay(
    tmp_path: Path, openssl_signers, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust, envelope = packet(openssl_signers, profile())
    auth_dir = _setup_authority(tmp_path, trust)
    payload = json.dumps(envelope).encode("utf-8")

    def boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("secret-crash-detail-must-not-leak")

    monkeypatch.setattr(h31_pair, "compare", boom)
    code, res, raw_out = _run_cli_inproc(auth_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == "PAIR_EXECUTION_FAILED"
    assert "secret-crash-detail" not in raw_out

    run_hex = trust["run"].removeprefix("sha256:")
    assert (auth_dir / run_hex).is_file()
    assert (auth_dir / f"{run_hex}.intent").is_file()
    assert not (auth_dir / f"{run_hex}.result").exists()

    # Fresh process replay with healthy comparator must still stop.
    code2, res2, _, _ = _run_cli_process(auth_dir, payload)
    assert code2 == 1
    _assert_safe_invariants(res2, "BLOCKED")
    assert res2["reason_code"] == "RUN_ALREADY_RESERVED"
    assert not (auth_dir / f"{run_hex}.result").exists()


@pytest.mark.parametrize("mode", ["revoke", "drift", "swap_inode"])
def test_trust_mutation_during_execution_blocks_closure(
    tmp_path: Path, openssl_signers, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    trust, envelope = packet(openssl_signers, profile())
    auth_dir = _setup_authority(tmp_path, trust, name=f"mid_{mode}")
    payload = json.dumps(envelope).encode("utf-8")
    real_compare = h31_pair.compare
    trusted, _pub, _sign, _sign_raw = openssl_signers

    def mutating_compare(*args: Any, **kwargs: Any) -> dict[str, Any]:
        trust_path = auth_dir / "trusted.json"
        if mode == "revoke":
            mutated = json.loads(trust_path.read_text(encoding="utf-8"))
            mutated["revoked"] = [h31_identity.key_id(trusted["reviewer"])]
            trust_path.write_bytes(json.dumps(mutated, sort_keys=True).encode("utf-8"))
        elif mode == "drift":
            mutated = json.loads(trust_path.read_text(encoding="utf-8"))
            mutated["observations"]["executor"]["provider_egress"] = True
            trust_path.write_bytes(json.dumps(mutated, sort_keys=True).encode("utf-8"))
        else:
            raw = trust_path.read_bytes()
            tmp_file = auth_dir / "trusted.swap"
            tmp_file.write_bytes(raw)
            tmp_file.chmod(0o600)
            os.replace(tmp_file, trust_path)
        return real_compare(*args, **kwargs)

    monkeypatch.setattr(h31_pair, "compare", mutating_compare)
    code, res, _ = _run_cli_inproc(auth_dir, payload)
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    expected_code = {
        "revoke": "ATTESTATION_REVOKED",
        "drift": "PROFILE_BLOCKED",
        "swap_inode": "TRUST_SNAPSHOT_DRIFT",
    }[mode]
    assert res["reason_code"] == expected_code

    run_hex = trust["run"].removeprefix("sha256:")
    assert (auth_dir / run_hex).is_file()
    assert not (auth_dir / f"{run_hex}.result").exists()


@pytest.mark.parametrize(
    ("ticks", "expected_reason"),
    [
        ([100.0, 100.5, 99.9], "CLOCK_REGRESSION"),
        ([100.0, 100.5, 7300.0], "EXPIRED"),
        ([100.0, 100.5, 101.0, 7300.0], "EXPIRED"),
    ],
)
def test_monotonic_clock_regression_and_expiry_crossing(
    tmp_path: Path,
    openssl_signers,
    monkeypatch: pytest.MonkeyPatch,
    ticks: list[float],
    expected_reason: str,
) -> None:
    trust, envelope = packet(openssl_signers, profile())
    auth_dir = _setup_authority(tmp_path, trust, name=f"clk_{expected_reason}")
    seq = iter(ticks)
    monkeypatch.setattr(h31_rehearsal, "_monotonic", lambda: next(seq))

    code, res, _ = _run_cli_inproc(auth_dir, json.dumps(envelope).encode("utf-8"))
    assert code == 1
    _assert_safe_invariants(res, "BLOCKED")
    assert res["reason_code"] == expected_reason
    run_hex = trust["run"].removeprefix("sha256:")
    assert (auth_dir / run_hex).is_file()
    assert not (auth_dir / f"{run_hex}.result").exists()


def test_runtime_module_forbids_pytest_db_network_and_wall_clock() -> None:
    src = (REPO_ROOT / "tools/runtime_host/h31_rehearsal.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden_modules = {"pytest", "sqlite3", "socket", "http", "urllib", "requests", "httpx"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"now", "utcnow", "time"}


@pytest.mark.parametrize("failure", ["substitution", "permissions", "writable", "fifo"])
def test_no_closure_on_untrusted_input_or_staging_failure(tmp_path, openssl_signers, monkeypatch, failure):
    trust, envelope = packet(openssl_signers, profile())
    root = _setup_authority(tmp_path, trust)
    trusted = root / "trusted.json"
    if failure == "fifo":
        trusted.unlink()
        os.mkfifo(trusted)
    elif failure == "writable":
        trusted.chmod(0o666)
    elif failure == "permissions":
        def fail(*args):
            raise OSError("closed")
        monkeypatch.setattr(os, "fchmod", fail)
    else:
        compare = h31_pair.compare

        def replace(pair, **kwargs):
            result = compare(pair, **kwargs)
            result["digests"]["result_sha256"] = "a" * 64
            return result
        monkeypatch.setattr(h31_pair, "compare", replace)

    code, result, _ = _run_cli_inproc(root, json.dumps(envelope).encode())
    assert code == 1 and result["state"] == "BLOCKED"
    assert result["reason_code"] == {
        "substitution": "PAIR_BLOCKED", "permissions": "PERSIST_FAILED",
        "fifo": "INSECURE_TRUST_FILE", "writable": "INSECURE_TRUST_FILE",
    }[failure]
    if failure == "substitution":
        assert result["digests"]["pair_result_digest"] is None
    assert not list(root.glob("*.result"))
    assert (root / trust["run"][7:]).exists() == (failure in ("permissions", "substitution"))
