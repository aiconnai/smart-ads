"""Tests for isolated PR 4 / PR 5 wheel runner, AST budgets, and OpenSSL P1 core."""
from __future__ import annotations

import ast
import copy
import os
from pathlib import Path
import tempfile
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from tests.governance._pr45_fixtures import (
    REPO_ROOT,
    build_clean_wheel,
    make_ed25519_signer,
    sign_and_store_envelope,
    tamper_wheel_member,
)
from tools.governance import gov1_wheel, pr45_wheel_runner, pr45_worker_core
from tools.governance.jcs import canonicalize

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("pr45_whl"))


def _iter_pr45_tool_files() -> list[Path]:
    return sorted(
        p for p in _TOOLS_GOV.iterdir()
        if p.suffix == ".py" and (p.name.startswith("pr4") or p.name.startswith("pr5"))
    )


def _iter_pr45_test_files() -> list[Path]:
    return sorted(
        p for p in _TESTS_GOV.iterdir()
        if p.suffix == ".py" and (p.name.startswith("_pr45") or p.name.startswith("test_pr45"))
    )


def _check_ast_tree(
    tree: ast.AST,
    *,
    label: str,
    forbidden_import_roots: tuple[str, ...],
    forbid_assert: bool,
    max_func_lines: int = 49,
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in forbidden_import_roots, f"{label}: forbidden import {alias.name}"
                assert not alias.name.startswith(forbidden_import_roots), f"{label}: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_import_roots), f"{label}: {node.module}"
        elif forbid_assert and isinstance(node, ast.Assert):
            pytest.fail(f"{label}:{node.lineno}: ast.Assert forbidden")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= max_func_lines, f"{label}:{node.name} has {span} lines (> {max_func_lines})"


def test_ast_invariants_pr45_modules_and_embedded_sources() -> None:
    tool_files = _iter_pr45_tool_files()
    assert len(tool_files) >= 2
    for path in tool_files:
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{path.name} exceeds 550 lines"
        _check_ast_tree(
            ast.parse(src, filename=str(path)),
            label=path.name,
            forbidden_import_roots=("smart_ads",),
            forbid_assert=True,
        )

    for path in _iter_pr45_test_files():
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{path.name} exceeds 550 lines"
        _check_ast_tree(
            ast.parse(src, filename=str(path)),
            label=path.name,
            forbidden_import_roots=(),
            forbid_assert=False,
        )

    core_tree = ast.parse(pr45_worker_core.WORKER_CORE_SOURCE, filename="WORKER_CORE_SOURCE")
    _check_ast_tree(
        core_tree,
        label="WORKER_CORE_SOURCE",
        forbidden_import_roots=("tools.governance", "tools"),
        forbid_assert=True,
    )


def test_normalize_timeouts() -> None:
    assert pr45_wheel_runner.normalize_worker_timeout(None) == 60
    assert pr45_wheel_runner.normalize_worker_timeout(5) == 5
    assert pr45_wheel_runner.normalize_worker_timeout(300) == 300
    for bad in (4, 301, True, False, "60", 12.5):
        with pytest.raises(ValueError):
            pr45_wheel_runner.normalize_worker_timeout(bad)

    assert pr45_wheel_runner.normalize_duckdb_timeout(None) == 30
    assert pr45_wheel_runner.normalize_duckdb_timeout(1) == 1
    assert pr45_wheel_runner.normalize_duckdb_timeout(300) == 300
    for bad in (0, 301, True, "30"):
        with pytest.raises(ValueError):
            pr45_wheel_runner.normalize_duckdb_timeout(bad)


def test_invoke_pr45_worker_rejects_tampered_wheel(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    FilesystemCellObjectStore(store_root)
    tampered = tamper_wheel_member(built_wheel, tmp_path / gov1_wheel.EXPECTED_WHEEL_FILENAME)
    with pytest.raises(ValueError, match="RECORD|hash|mismatch"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=tampered,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={},
        )

    wrong_name = tmp_path / "wrong_name-0.1.0-py3-none-any.whl"
    wrong_name.write_bytes(built_wheel.read_bytes())
    with pytest.raises(ValueError, match="filename|smart_ads"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=wrong_name,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={},
        )


def test_invoke_pr45_worker_rejects_symlinks(built_wheel: Path, tmp_path: Path) -> None:
    store_root = tmp_path / "store"
    FilesystemCellObjectStore(store_root)

    sym_wheel = tmp_path / gov1_wheel.EXPECTED_WHEEL_FILENAME
    os.symlink(built_wheel, sym_wheel)
    with pytest.raises(ValueError, match="symlink"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=sym_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={},
        )

    sym_store = tmp_path / "sym_store"
    os.symlink(store_root, sym_store)
    with pytest.raises(ValueError, match="symlink"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=sym_store,
            action="self_test_p1_verifier",
            params={},
        )

    sym_out = tmp_path / "sym_out.json"
    real_out = tmp_path / "real_out.json"
    real_out.write_text("{}", encoding="utf-8")
    os.symlink(real_out, sym_out)
    with pytest.raises(ValueError, match="symlink"):
        pr45_wheel_runner.atomic_write_jcs_json(sym_out, {"a": 1}, allow_overwrite=True)


def test_invoke_pr45_worker_enforces_timeout_and_cleans_tempdir(
    built_wheel: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_root = tmp_path / "store"
    FilesystemCellObjectStore(store_root)
    captured_dirs: list[Path] = []
    orig_tempdir = tempfile.TemporaryDirectory

    class _RecordingTempDir:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._inner = orig_tempdir(*args, **kwargs)

        def __enter__(self) -> str:
            path = self._inner.__enter__()
            captured_dirs.append(Path(path))
            return path

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
            return self._inner.__exit__(exc_type, exc_val, exc_tb)

    monkeypatch.setattr(pr45_wheel_runner.tempfile, "TemporaryDirectory", _RecordingTempDir)
    monkeypatch.setattr(pr45_wheel_runner, "_resolve_subprocess_timeout", lambda _t: 0.25)

    sleep_ops = "\n".join(
        [
            "import time",
            "def _op_sleep(_ctx):",
            "    time.sleep(5.0)",
            "    return {'status': 'PASS'}",
            "ACTION_HANDLERS = {'sleep_forever': _op_sleep}",
            "if __name__ == '__main__':",
            "    raise SystemExit(_run_worker_main(ACTION_HANDLERS))",
        ]
    )
    with pytest.raises(ValueError, match="timed out"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="sleep_forever",
            params={},
            ops_source=sleep_ops,
        )
    assert len(captured_dirs) == 1
    assert not captured_dirs[0].exists()


def _signed_test_envelope(
    store: FilesystemCellObjectStore, signer: dict[str, Any], *, created_at: str = "2026-11-10T00:00:00Z"
) -> tuple[dict[str, Any], Any]:
    raw_env = {
        "$schema": "smart_ads/retention_root/v1",
        "root_id": "root:test-001",
        "created_at_utc": created_at,
        "pinned_object_refs": ["cell-object:sha256:" + ("0" * 64)],
        "pinned_object_set_digest": "sha256:" + ("1" * 64),
    }
    return sign_and_store_envelope(
        store,
        raw_env,
        signer["priv_pem"],
        registry_locator=signer["reg_locator"],
        key_id=signer["key_id"],
    )


def test_openssl_p1_verifier_roundtrip_and_tamper(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)
    signer = make_ed25519_signer(tmp_path / "keys", store)
    signed_env, env_loc = _signed_test_envelope(store, signer)

    res = pr45_wheel_runner.invoke_pr45_worker(
        wheel_path=built_wheel,
        store_root=store_root,
        action="self_test_p1_verifier",
        params={"mode": "verify", "envelope": signed_env, "locator": env_loc.to_dict()},
        require_signed=True,
        pubkey_raw_base64=signer["pubkey_b64"],
    )
    assert res["status"] == "PASS"
    assert res["verified_schema"] == "smart_ads/retention_root/v1"
    resolved_smart_ads = Path(res["smart_ads_file"]).resolve()
    assert not resolved_smart_ads.is_relative_to((REPO_ROOT / "src").resolve())
    assert "pr45-worker-" in str(resolved_smart_ads)

    tampered_body = copy.deepcopy(signed_env)
    tampered_body["root_id"] = "root:tampered"
    with pytest.raises(ValueError, match="content_digest"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": tampered_body},
            require_signed=True,
            pubkey_raw_base64=signer["pubkey_b64"],
        )


def test_openssl_p1_verifier_signature_domain_and_pubkey_mismatch(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)
    signer = make_ed25519_signer(tmp_path / "keys", store)
    signed_env, _ = _signed_test_envelope(store, signer)

    tampered_sig = copy.deepcopy(signed_env)
    orig_sig = tampered_sig["integrity"]["signature_base64"]
    bad_char = "B" if orig_sig[0] != "B" else "C"
    tampered_sig["integrity"]["signature_base64"] = bad_char + orig_sig[1:]
    with pytest.raises(ValueError, match="signature|Ed25519|verify"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": tampered_sig},
            require_signed=True,
        )

    with pytest.raises(ValueError, match="domain_prefix"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={
                "mode": "verify",
                "envelope": signed_env,
                "domain_prefix": "SMART-ADS:WRONG:V1\n",
            },
            require_signed=True,
        )

    other_signer = make_ed25519_signer(tmp_path / "other_keys", store, name="other")
    with pytest.raises(ValueError, match="key_id|pubkey"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": signed_env},
            require_signed=True,
            pubkey_raw_base64=other_signer["pubkey_b64"],
        )


def test_openssl_p1_verifier_registry_policy(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)

    revoked = make_ed25519_signer(
        tmp_path / "rev", store, lifecycle_state="revoked", name="rev"
    )
    rev_env, _ = _signed_test_envelope(store, revoked)
    with pytest.raises(ValueError, match="lifecycle_state|active"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": rev_env},
            require_signed=True,
        )

    no_act = make_ed25519_signer(
        tmp_path / "noact",
        store,
        actions=[("smart_ads/dataset_snapshot/v1", "sign")],
        name="noact",
    )
    no_act_env, _ = _signed_test_envelope(store, no_act)
    with pytest.raises(ValueError, match="allowed_actions"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": no_act_env},
            require_signed=True,
        )


def test_openssl_p1_verifier_validity_and_readonly_store(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)

    expired = make_ed25519_signer(
        tmp_path / "exp",
        store,
        valid_from_utc="2026-01-01T00:00:00Z",
        valid_until_utc="2026-11-05T00:00:00Z",
        name="exp",
    )
    exp_env, _ = _signed_test_envelope(store, expired, created_at="2026-11-10T00:00:00Z")
    with pytest.raises(ValueError, match="validity"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel,
            store_root=store_root,
            action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": exp_env},
            require_signed=True,
        )

    for method in ("put_bytes", "put_json_artifact"):
        with pytest.raises(ValueError, match="ReadOnlyGuardStore"):
            pr45_wheel_runner.invoke_pr45_worker(
                wheel_path=built_wheel,
                store_root=store_root,
                action="self_test_p1_verifier",
                params={"mode": "readonly_put_guard", "method": method},
            )


def test_pr45_cli_p1_domain_prefixes_exact_parity() -> None:
    from smart_ads.application import PREDECESSOR_P1_DOMAIN_PREFIXES
    from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES

    expected = {**ADR_P1_DOMAIN_PREFIXES, **PREDECESSOR_P1_DOMAIN_PREFIXES}
    assert dict(pr45_wheel_runner.PR45_CLI_P1_DOMAIN_PREFIXES) == expected
    shared = set(ADR_P1_DOMAIN_PREFIXES) & set(PREDECESSOR_P1_DOMAIN_PREFIXES)  # merge order must never change a prefix
    if "smart_ads/deployment_config_execution_result/v1" not in shared or any(ADR_P1_DOMAIN_PREFIXES[s] != PREDECESSOR_P1_DOMAIN_PREFIXES[s] for s in shared):
        raise AssertionError(f"shared prefix check failed: {sorted(shared)}")


def test_atomic_write_jcs_json_refuses_overwrite_without_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_file = tmp_path / "sub" / "result.json"
    info1 = pr45_wheel_runner.atomic_write_jcs_json(
        out_file, {"b": 2, "a": 1}, allow_overwrite=False
    )
    assert out_file.read_bytes() == b'{"a":1,"b":2}'
    assert info1["size_bytes"] == len(b'{"a":1,"b":2}')

    with pytest.raises(ValueError, match="exists|overwrite"):
        pr45_wheel_runner.atomic_write_jcs_json(
            out_file, {"a": 99}, allow_overwrite=False
        )
    assert out_file.read_bytes() == b'{"a":1,"b":2}'

    pr45_wheel_runner.atomic_write_jcs_json(
        out_file, {"a": 99}, allow_overwrite=True
    )
    assert out_file.read_bytes() == b'{"a":99}'

    rc = pr45_wheel_runner.emit_cli_json_result({"z": 1, "a": 2}, out_path=None, allow_overwrite=False)
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.out.strip().encode("utf-8") == canonicalize({"z": 1, "a": 2})


def test_atomic_write_jcs_json_allows_system_tmp_parent() -> None:
    tmp_out = Path("/tmp") / f"pr45-atomic-test-{os.getpid()}.json"
    tmp_out.unlink(missing_ok=True)
    try:
        info = pr45_wheel_runner.atomic_write_jcs_json(
            tmp_out, {"ok": True}, allow_overwrite=False
        )
        assert info["path"] == str(tmp_out)
        assert tmp_out.read_bytes() == b'{"ok":true}'
    finally:
        tmp_out.unlink(missing_ok=True)


def test_verifier_rejects_missing_registry_temporal_bounds_and_empty_action(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)
    bad_action = make_ed25519_signer(
        tmp_path / "ba", store, actions=[("smart_ads/retention_root/v1", "")], name="ba"
    )
    bad_env, _ = _signed_test_envelope(store, bad_action)
    with pytest.raises(ValueError, match="allowed_actions"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel, store_root=store_root, action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": bad_env}, require_signed=True,
        )

    base = make_ed25519_signer(tmp_path / "base", store, name="base")
    no_val_reg = copy.deepcopy(base["registry"])
    del no_val_reg["entries"][0]["validity"]
    from tools.governance import p1 as gov_p1
    no_val_signed = gov_p1.sign_envelope(
        no_val_reg, gov_p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], base["anchor_priv_pem"]
    )
    reg_loc = store.put_json_artifact("smart_ads/key_authorization_registry/v1", no_val_signed)
    env_no_val, _ = sign_and_store_envelope(
        store,
        {
            "$schema": "smart_ads/retention_root/v1",
            "root_id": "root:no-val",
            "created_at_utc": "2026-11-10T00:00:00Z",
            "pinned_object_refs": ["cell-object:sha256:" + ("0" * 64)],
            "pinned_object_set_digest": "sha256:" + ("1" * 64),
        },
        base["priv_pem"],
        registry_locator=reg_loc,
        key_id=base["key_id"],
    )
    with pytest.raises(ValueError, match="validity"):
        pr45_wheel_runner.invoke_pr45_worker(
            wheel_path=built_wheel, store_root=store_root, action="self_test_p1_verifier",
            params={"mode": "verify", "envelope": env_no_val}, require_signed=True,
        )


def test_worker_core_store_and_intelligence_fail_closed(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    FilesystemCellObjectStore(store_root)
    probe_ops = "\n".join(
        [
            "def _op_probe(ctx):",
            "    try:",
            "        ReadOnlyGuardStore(ctx['store'], verifier=None, require_signed=True)",
            "        raise RuntimeError('store failed to reject missing verifier')",
            "    except ClosedValidationError:",
            "        pass",
            "    prov = AlgorithmProvenanceIdentity(",
            "        'algorithm:1', '1.0.0', ArtifactLocator.from_digest('smart_ads/git_artifact_provenance/v1', 'sha256:' + '1'*64),",
            "        'aiconnai/smart-ads', 'a'*40, 'src/a.py', 'b'*40, 'sha256:' + '2'*64, 'cpython-3.12', 'smart_ads/finding/v1'",
            "    )",
            "    intel = BuiltinRuleOfflineIntelligence(prov)",
            "    try:",
            "        intel.evaluate_offline(context=None, evidence=())",
            "        raise RuntimeError('intel failed to reject empty evidence')",
            "    except ClosedValidationError:",
            "        return {'status': 'PASS'}",
            "ACTION_HANDLERS = {'probe_core': _op_probe}",
            "if __name__ == '__main__':",
            "    raise SystemExit(_run_worker_main(ACTION_HANDLERS))",
        ]
    )
    res = pr45_wheel_runner.invoke_pr45_worker(
        wheel_path=built_wheel,
        store_root=store_root,
        action="probe_core",
        params={},
        ops_source=probe_ops,
    )
    assert res["status"] == "PASS"


def test_verifier_rejects_expired_and_future_registry_on_non_utc_ts_keys(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store = FilesystemCellObjectStore(store_root)
    expired = make_ed25519_signer(
        tmp_path / "exp", store, issued_at_utc="2026-01-01T00:00:00Z",
        valid_from_utc="2026-01-01T00:00:00Z", valid_until_utc="2026-11-05T00:00:00Z", name="exp",
    )
    future_reg = make_ed25519_signer(
        tmp_path / "fut", store, issued_at_utc="2026-12-01T00:00:00Z",
        valid_from_utc="2026-01-01T00:00:00Z", valid_until_utc="2028-01-01T00:00:00Z", name="fut",
    )
    for schema_id, ts_key in (
        ("smart_ads/dataset_snapshot/v1", "created_at"),
        ("smart_ads/decomposition_manifest/v1", "generated_at"),
        ("smart_ads/clock_attestation/v1", "now_utc"),
    ):
        for signer, pattern in ((expired, "validity"), (future_reg, "issued_at_utc")):
            env, _ = sign_and_store_envelope(
                store, {"$schema": schema_id, ts_key: "2026-11-10T00:00:00Z"},
                signer["priv_pem"], registry_locator=signer["reg_locator"], key_id=signer["key_id"],
            )
            with pytest.raises(ValueError, match=pattern):
                pr45_wheel_runner.invoke_pr45_worker(
                    wheel_path=built_wheel, store_root=store_root, action="self_test_p1_verifier",
                    params={"mode": "verify", "envelope": env}, require_signed=True,
                )
