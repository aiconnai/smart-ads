"""Subprocess and E2E tests for B2 D4 and Stage 4/5 CLI subcommands."""
from __future__ import annotations

import ast
import base64
import copy
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from tools.governance import cli, decomposition as dec, decomposition_scope as scope
from tools.governance.decomposition_d4_builders import DECOMPOSITION_HEAD_SCHEMA
from tools.governance.decomposition_envelope import build_decomposition_manifest_envelope
from tools.governance.decomposition_head import (
    DECOMPOSITION_HEAD_DOMAIN_PREFIX,
    build_decomposition_head_envelope,
)
from tools.governance.decomposition_local_runtime import LocalFileProtectedRuntime
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    HEAD,
    INVENTORY,
    MANIFEST,
    STATE,
    ClockInterval,
)
from tools.governance.jcs import canonicalize, loads_strict

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    REPO_ROOT,
    build_ephemeral_b2_world,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)
from tests.governance.test_decomposition_head_and_b2_cli import (
    _make_44_path_source_and_entries,
)

_B2_SUBCOMMANDS = (
    "build-d4-trust-anchor-config",
    "build-d4-bootstrap-envelope",
    "init-local-d4-runtime",
    "advance-d4-key-state",
    "build-decomposition-manifest-envelope",
    "verify-decomposition-admission",
    "build-decomposition-head",
    "verify-decomposition-head",
)


def _run_cli(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    opt = ["-O"] if sys.flags.optimize else []
    return subprocess.run(
        [sys.executable, *opt, "-m", "tools.governance.cli", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def _write_bytes(path: Path, raw: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


def _cli_json(
    capsys: pytest.CaptureFixture[str], argv: list[str], expected_rc: int = 0
) -> dict[str, Any]:
    capsys.readouterr()
    rc = cli.main(argv)
    captured = capsys.readouterr()
    assert rc == expected_rc, f"rc={rc}, stderr={captured.err}"
    return loads_strict(captured.out) if captured.out.strip() else {}


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _make_44_path_git_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, list[dict[str, Any]]]:
    repo = tmp_path / "legacy_44_cli"
    repo.mkdir()
    for cmd in (
        ["init", "-q"],
        ["config", "user.name", "fixture"],
        ["config", "user.email", "f@example.invalid"],
        ["config", "commit.gpgsign", "false"],
    ):
        _git(repo, *cmd)
    pre_source, _ = _make_44_path_source_and_entries()
    for rel, raw in pre_source.files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "baseline")
    monkeypatch.setattr(scope, "BASELINE", _git(repo, "rev-parse", "HEAD"))
    monkeypatch.setattr(scope, "TREE", _git(repo, "rev-parse", "HEAD^{tree}"))
    _, entries = _make_44_path_source_and_entries()
    return repo, entries


def _sign_and_store_via_cli(
    tmp_path: Path,
    *,
    tag: str,
    schema: str,
    key_pem: Path,
    unsigned_path: Path,
    store_root: Path,
    pub_b64: str,
) -> tuple[Path, Path, dict[str, Any]]:
    signed_path = tmp_path / f"{tag}_signed.json"
    p_sign = _run_cli(
        "sign", "--schema", schema, "--key", str(key_pem),
        "--in", str(unsigned_path), "--out", str(signed_path),
    )
    assert p_sign.returncode == 0, p_sign.stderr
    p_ver = _run_cli(
        "verify", "--schema", schema, "--pubkey-raw-base64", pub_b64, "--in", str(signed_path)
    )
    assert p_ver.returncode == 0, p_ver.stderr
    p_put = _run_cli("store-put", "--root", str(store_root), "--in", str(signed_path))
    assert p_put.returncode == 0, p_put.stderr
    loc = loads_strict(p_put.stdout)
    return signed_path, _write_json(tmp_path / f"{tag}_loc.json", loc), loc


def _write_world_files(tmp_path: Path, world: dict[str, Any]) -> dict[str, Path]:
    return {
        "adr": _write_bytes(tmp_path / "adr.md", world["adr_bytes"]),
        "pins": _write_json(tmp_path / "pins.json", world["pins"].to_dict()),
        "cfg": _write_json(tmp_path / "config.json", world["config"]),
        "reg_loc": _write_json(tmp_path / "reg_loc.json", world["registry"][1]),
        "inv_loc": _write_json(tmp_path / "inv_loc.json", world["inventory"][1]),
        "ckpt_loc": _write_json(tmp_path / "ckpt_loc.json", world["checkpoint"][1]),
        "head_loc": _write_json(tmp_path / "key_head_loc.json", world["head"][1]),
    }


def _build_bootstrap_d4_via_cli(
    tmp_path: Path, world: dict[str, Any], files: dict[str, Path]
) -> dict[str, Path]:
    anchor_pub = base64.b64encode(world["anchor_key"][1]).decode("ascii")
    common = {
        "trust_anchor_id": world["config"]["trust_anchor_id"],
        "cell_id": world["config"]["cell_id"],
        "issued_at_utc": DEFAULT_NOW,
        "valid_until_utc": "2026-09-07T10:10:00Z",
        "maximum_age_seconds": 600,
        "signer_key_id": world["anchor_key"][2],
    }
    reg2 = dict(world["registry"][0], epoch=6)
    _, reg2_loc_p, _ = _sign_and_store_via_cli(
        tmp_path, tag="reg2", schema="key_authorization_registry/v1",
        key_pem=world["anchor_key"][0], unsigned_path=_write_json(tmp_path / "reg2_u.json", reg2),
        store_root=world["store_root"], pub_b64=anchor_pub,
    )
    reg2_loc = loads_strict(reg2_loc_p.read_text())
    specs = [
        ("inv2", "inventory", INVENTORY, {**common, "epoch": 2, "predecessor_inventory_locator": world["inventory"][1], "registry_locator": reg2_loc}),
        ("st2", "key-state", STATE, {**common, "epoch": 2, "registry_locator": reg2_loc, "predecessor_state_locator": world["state"][1]}),
    ]
    out: dict[str, Path] = {}
    for tag, kind, sch, params in specs:
        u_path = tmp_path / f"{tag}_u.json"
        cmd = ["build-d4-bootstrap-envelope", "--kind", kind, "--params", str(_write_json(tmp_path / f"{tag}_p.json", params)), "--store-root", str(world["store_root"]), "--out", str(u_path)]
        if kind == "inventory":
            cmd.extend(["--adr", str(files["adr"])])
        assert _run_cli(*cmd).returncode == 0
        _, loc_p, _ = _sign_and_store_via_cli(tmp_path, tag=tag, schema=sch, key_pem=world["anchor_key"][0], unsigned_path=u_path, store_root=world["store_root"], pub_b64=anchor_pub)
        out[f"{tag}_u"], out[f"{tag}_loc"] = u_path, loc_p
    kh2_u = tmp_path / "kh2_u.json"
    kh2_p = _write_json(tmp_path / "kh2_p.json", {**common, "epoch": 2, "current_state_locator": loads_strict(out["st2_loc"].read_text()), "predecessor_head_locator": world["head"][1]})
    assert _run_cli("build-d4-bootstrap-envelope", "--kind", "key-state-head", "--params", str(kh2_p), "--store-root", str(world["store_root"]), "--out", str(kh2_u)).returncode == 0
    _, kh2_loc_p, kh2_loc = _sign_and_store_via_cli(tmp_path, tag="kh2", schema=HEAD, key_pem=world["anchor_key"][0], unsigned_path=kh2_u, store_root=world["store_root"], pub_b64=anchor_pub)
    ck2_u = tmp_path / "ck2_u.json"
    ck2_p = _write_json(tmp_path / "ck2_p.json", {**common, "highest_seen_epoch": 2, "head_digest": kh2_loc["content_digest"]})
    assert _run_cli("build-d4-bootstrap-envelope", "--kind", "checkpoint", "--params", str(ck2_p), "--store-root", str(world["store_root"]), "--out", str(ck2_u)).returncode == 0
    _, ck2_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="ck2", schema=CHECKPOINT, key_pem=world["anchor_key"][0], unsigned_path=ck2_u, store_root=world["store_root"], pub_b64=anchor_pub)
    out.update({"kh2_u": kh2_u, "kh2_loc": kh2_loc_p, "ck2_u": ck2_u, "ck2_loc": ck2_loc_p})
    return out


def _seed_sample_head(tmp_path: Path, world: dict[str, Any]) -> tuple[Path, Path, dict[str, Any]]:
    source, entries = make_sample_source_and_entries()
    man_env = build_decomposition_manifest_envelope(
        source, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    _, man_loc = sign_and_put(world["store"], man_env, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    head_u = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=man_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    _, head_loc = sign_and_put(world["store"], head_u, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    return _write_json(tmp_path / "s_man_loc.json", man_loc), _write_json(tmp_path / "s_head_loc.json", head_loc), head_loc


def test_ast_invariants_b2_cli_and_tests() -> None:
    tools_dir, tests_dir = REPO_ROOT / "tools" / "governance", REPO_ROOT / "tests" / "governance"
    b2_gov = (
        "decomposition_fs.py", "decomposition_d4_builders.py", "decomposition_local_runtime.py",
        "decomposition_manifest_chain.py", "decomposition_envelope.py", "decomposition_head.py", "decomposition_b2_cli.py",
    )
    for name in b2_gov:
        src = (tools_dir / name).read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, name
        for node in ast.walk(ast.parse(src, filename=name)):
            assert not isinstance(node, ast.Assert), f"{name}:{node.lineno}: ast.Assert"
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod = getattr(node, "module", "") or ""
                assert not mod.startswith("smart_ads") and (not isinstance(node, ast.Import) or all(not a.name.startswith("smart_ads") for a in node.names))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert (node.end_lineno or node.lineno) - node.lineno + 1 <= 49, f"{name}:{node.name}"

    cli_tree = ast.parse((tools_dir / "cli.py").read_text(encoding="utf-8"))
    for node in ast.walk(cli_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in {
            "_resolve_cli_p1_domain_prefix", "cmd_sign", "cmd_verify", "build_parser", "_reject_schema_mismatch"
        }:
            assert (node.end_lineno or node.lineno) - node.lineno + 1 <= 49, f"cli.py:{node.name}"

    for tname in (
        "_decomposition_b2_fixtures.py", "test_decomposition_d4_and_local_runtime.py",
        "test_decomposition_envelope_and_admission.py", "test_decomposition_head_and_b2_cli.py",
        "test_decomposition_b2_cli.py", "test_decomposition_b2_security_and_parity.py",
        "test_decomposition_b2_parity_extra.py",
    ):
        t_src = (tests_dir / tname).read_text(encoding="utf-8")
        assert len(t_src.splitlines()) <= 550, tname
        for node in ast.walk(ast.parse(t_src, filename=tname)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert (node.end_lineno or node.lineno) - node.lineno + 1 <= 49, f"{tname}:{node.name}"


def test_cli_help_lists_all_eight_b2_subcommands() -> None:
    proc = _run_cli("--help")
    assert proc.returncode == 0, proc.stderr
    for cmd in _B2_SUBCOMMANDS:
        assert cmd in proc.stdout


def test_cli_d4_config_bootstrap_sign_verify_and_runtime_advance(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    anchor_pub = base64.b64encode(world["anchor_key"][1]).decode("ascii")
    cfg_params = _write_json(tmp_path / "cfg_params.json", {
        "trust_anchor_id": world["config"]["trust_anchor_id"], "public_key_base64": anchor_pub,
        "public_key_sha256": world["config"]["public_key_sha256"], "validity": world["config"]["validity"],
        "cell_id": world["config"]["cell_id"], "head_register": world["config"]["head_register"],
        "checkpoint_register": world["config"]["checkpoint_register"], "installation_authority": world["config"]["installation_authority"],
    })
    cfg_out = tmp_path / "built_cfg.json"
    assert _run_cli("build-d4-trust-anchor-config", "--params", str(cfg_params), "--adr", str(files["adr"]), "--out", str(cfg_out)).returncode == 0
    assert loads_strict(cfg_out.read_text()) == world["config"]
    assert _run_cli("build-d4-trust-anchor-config", "--params", str(cfg_params), "--adr", str(files["adr"]), "--out", str(cfg_out)).returncode == 1
    bad_params = _write_json(tmp_path / "bad_cfg_params.json", {**loads_strict(cfg_params.read_text()), "private_key_pem": "secret"})
    assert _run_cli("build-d4-trust-anchor-config", "--params", str(bad_params), "--adr", str(files["adr"]), "--out", str(tmp_path / "x.json")).returncode == 1

    d4 = _build_bootstrap_d4_via_cli(tmp_path, world, files)
    rt_dir = tmp_path / "runtime-state"
    p_init = _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--config", str(cfg_out), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--out", str(tmp_path / "init.json"),
    )
    assert p_init.returncode == 0 and loads_strict((tmp_path / "init.json").read_text())["decomposition_floor_epoch"] == 0
    p_adv = _run_cli(
        "advance-d4-key-state", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(d4["ck2_loc"]), "--head-locator", str(d4["kh2_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--out", str(tmp_path / "adv.json"),
    )
    assert p_adv.returncode == 0 and loads_strict((tmp_path / "adv.json").read_text())["floor"] == {"epoch": 2, "head_digest": loads_strict(d4["kh2_loc"].read_text())["content_digest"], "version": "v:2"}
    assert _run_cli("sign", "--schema", CHECKPOINT, "--key", str(world["anchor_key"][0]), "--in", str(d4["inv2_u"]), "--out", str(tmp_path / "bad.json")).returncode == 1
    assert _run_cli("verify", "--schema", CHECKPOINT, "--pubkey-raw-base64", anchor_pub, "--in", str(tmp_path / "inv2_signed.json")).returncode == 1
    assert _run_cli("sign", "--schema", "smart_ads/unknown/v99", "--key", str(world["anchor_key"][0]), "--in", str(d4["inv2_u"]), "--out", str(tmp_path / "bad.json")).returncode == 2


def test_cli_subprocess_head_genesis_correction_signature_and_chain(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    source, entries = make_sample_source_and_entries()
    m1_u = build_decomposition_manifest_envelope(
        source, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    owner_pub = base64.b64encode(world["owner_key"][1]).decode("ascii")
    svc_pub = base64.b64encode(world["head_service_key"][1]).decode("ascii")
    _, m1_loc_p, m1_loc = _sign_and_store_via_cli(tmp_path, tag="sub_m1", schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=_write_json(tmp_path / "sub_m1_u.json", m1_u), store_root=world["store_root"], pub_b64=owner_pub)
    h1_u = tmp_path / "sub_h1_u.json"
    assert _run_cli("build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m1_loc_p), "--updated-at-utc", DEFAULT_ISSUED, "--update-kind", "genesis", "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--out", str(h1_u)).returncode == 0
    _, h1_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="sub_h1", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h1_u, store_root=world["store_root"], pub_b64=svc_pub)
    p_sig = _run_cli("verify-decomposition-head", "--mode", "signature", "--store-root", str(world["store_root"]), "--head-locator", str(h1_loc_p), "--pubkey-raw-base64", svc_pub)
    assert p_sig.returncode == 0 and loads_strict(p_sig.stdout)["authority_mode"] == "standalone_signature_non_authoritative"

    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    m2_u = build_decomposition_manifest_envelope(
        source, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries2},
        generated_at=DEFAULT_NOW, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1],
        store=world["store"], supersedes_manifest_locator=m1_loc, correction_reason="sub_corr", allow_synthetic_dispositions=True,
    )
    _, m2_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="sub_m2", schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=_write_json(tmp_path / "sub_m2_u.json", m2_u), store_root=world["store_root"], pub_b64=owner_pub)
    h2_u = tmp_path / "sub_h2_u.json"
    assert _run_cli("build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m2_loc_p), "--updated-at-utc", DEFAULT_NOW, "--update-kind", "correction", "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--previous-head-locator", str(h1_loc_p), "--out", str(h2_u)).returncode == 0
    _, h2_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="sub_h2", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h2_u, store_root=world["store_root"], pub_b64=svc_pub)
    p_chain = _run_cli("verify-decomposition-head", "--mode", "chain", "--store-root", str(world["store_root"]), "--head-locator", str(h2_loc_p), "--expected-active-head-locator", str(h2_loc_p), "--allow-synthetic-dispositions")
    assert p_chain.returncode == 0 and loads_strict(p_chain.stdout)["head_chain_length"] == 2


def _run_stage45_genesis_cli(
    tmp_path: Path, world: dict[str, Any], files: dict[str, Path],
    repo: Path, rt_dir: Path, entries: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> tuple[Path, Path, dict[str, Any]]:
    owner_pub = base64.b64encode(world["owner_key"][1]).decode("ascii")
    svc_pub = base64.b64encode(world["head_service_key"][1]).decode("ascii")
    inv_draft = dec.resolve_inventory(scope.resolve_scope(repo))
    m1_p = _write_json(tmp_path / "m1_p.json", {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv_draft, "entries": entries})
    m1_u = tmp_path / "m1_u.json"
    m1_meta = _cli_json(capsys, [
        "build-decomposition-manifest-envelope", "--legacy-repo", str(repo), "--params", str(m1_p),
        "--generated-at", DEFAULT_ISSUED, "--signer-key-id", world["owner_key"][2], "--registry-locator", str(files["reg_loc"]),
        "--store-root", str(world["store_root"]), "--allow-synthetic-dispositions", "--out", str(m1_u),
    ])
    assert m1_meta["dispositions_mode"] == "synthetic_non_authoritative"
    m1_signed, m1_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="m1", schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=m1_u, store_root=world["store_root"], pub_b64=owner_pub)
    assert _run_cli("sign", "--schema", DECOMPOSITION_HEAD_SCHEMA, "--key", str(world["owner_key"][0]), "--in", str(m1_signed), "--out", str(tmp_path / "x.json")).returncode == 1
    adm1 = _cli_json(capsys, [
        "verify-decomposition-admission", "--legacy-repo", str(repo), "--store-root", str(world["store_root"]),
        "--runtime-state-dir", str(rt_dir), "--pins", str(files["pins"]), "--adr", str(files["adr"]),
        "--inventory-locator", str(files["inv_loc"]), "--manifest-locator", str(m1_loc_p),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--allow-synthetic-dispositions",
    ])
    assert adm1["verification_status"] == "VERIFIED" and adm1["update_kind"] == "genesis"
    h1_u = tmp_path / "h1_u.json"
    _cli_json(capsys, ["build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m1_loc_p), "--updated-at-utc", DEFAULT_ISSUED, "--update-kind", "genesis", "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--out", str(h1_u)])
    _, h1_loc_p, h1_loc = _sign_and_store_via_cli(tmp_path, tag="h1", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h1_u, store_root=world["store_root"], pub_b64=svc_pub)
    assert _cli_json(capsys, ["verify-decomposition-head", "--mode", "signature", "--store-root", str(world["store_root"]), "--head-locator", str(h1_loc_p), "--pubkey-raw-base64", svc_pub])["verification_status"] == "VERIFIED"
    assert _cli_json(capsys, ["verify-decomposition-head", "--mode", "chain", "--store-root", str(world["store_root"]), "--head-locator", str(h1_loc_p), "--expected-active-head-locator", str(h1_loc_p), "--allow-synthetic-dispositions"])["head_epoch"] == 1
    tip1 = _cli_json(capsys, [
        "verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(world["store_root"]), "--head-locator", str(h1_loc_p),
        "--expected-active-head-locator", str(h1_loc_p), "--legacy-repo", str(repo), "--pins", str(files["pins"]),
        "--runtime-state-dir", str(rt_dir), "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--advance-cas", "--allow-synthetic-dispositions",
    ])
    assert tip1["cas_swapped"] is True and tip1["decomposition_floor_epoch"] == 1
    return m1_loc_p, h1_loc_p, h1_loc


def test_cli_end_to_end_stage4_and_stage5_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    repo, entries = _make_44_path_git_repo(tmp_path, monkeypatch)
    rt_dir = tmp_path / "runtime-state"
    assert _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--config", str(files["cfg"]), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
    ).returncode == 0
    m1_loc_p, h1_loc_p, h1_loc = _run_stage45_genesis_cli(tmp_path, world, files, repo, rt_dir, entries, capsys)

    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    inv_draft = dec.resolve_inventory(scope.resolve_scope(repo))
    m2_p = _write_json(tmp_path / "m2_p.json", {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv_draft, "entries": entries2})
    m2_u = tmp_path / "m2_u.json"
    _cli_json(capsys, [
        "build-decomposition-manifest-envelope", "--legacy-repo", str(repo), "--params", str(m2_p),
        "--generated-at", DEFAULT_NOW, "--signer-key-id", world["owner_key"][2], "--registry-locator", str(files["reg_loc"]),
        "--store-root", str(world["store_root"]), "--supersedes-manifest-locator", str(m1_loc_p),
        "--correction-reason", "cli_corr_2", "--allow-synthetic-dispositions", "--out", str(m2_u),
    ])
    owner_pub = base64.b64encode(world["owner_key"][1]).decode("ascii")
    svc_pub = base64.b64encode(world["head_service_key"][1]).decode("ascii")
    _, m2_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="m2", schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=m2_u, store_root=world["store_root"], pub_b64=owner_pub)
    h2_u = tmp_path / "h2_u.json"
    _cli_json(capsys, ["build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m2_loc_p), "--updated-at-utc", DEFAULT_NOW, "--update-kind", "correction", "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--previous-head-locator", str(h1_loc_p), "--out", str(h2_u)])
    _, h2_loc_p, h2_loc = _sign_and_store_via_cli(tmp_path, tag="h2", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h2_u, store_root=world["store_root"], pub_b64=svc_pub)
    assert _cli_json(capsys, ["verify-decomposition-head", "--mode", "chain", "--store-root", str(world["store_root"]), "--head-locator", str(h2_loc_p), "--allow-synthetic-dispositions"])["head_chain_length"] == 2
    tip2 = _cli_json(capsys, [
        "verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(world["store_root"]), "--head-locator", str(h2_loc_p),
        "--legacy-repo", str(repo), "--pins", str(files["pins"]), "--runtime-state-dir", str(rt_dir), "--adr", str(files["adr"]),
        "--inventory-locator", str(files["inv_loc"]), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
        "--advance-cas", "--allow-synthetic-dispositions",
    ])
    assert tip2["cas_swapped"] is True and tip2["decomposition_floor_epoch"] == 2 and tip2["head_chain_length"] == 2
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    assert rt.read_decomposition_head(world["pins"].decomposition_head_register) == (h2_loc, 2) and h1_loc != h2_loc


def test_cli_fail_closed_rebase_protected_out_and_stale_head(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    rt_dir = tmp_path / "runtime-state"
    assert _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--config", str(files["cfg"]), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
    ).returncode == 0
    man_loc_p, head_loc_p, head_loc = _seed_sample_head(tmp_path, world)

    p_reb = _run_cli(
        "build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(man_loc_p),
        "--updated-at-utc", DEFAULT_NOW, "--update-kind", "rebase", "--signer-key-id", world["head_service_key"][2],
        "--registry-locator", str(files["reg_loc"]), "--previous-head-locator", str(head_loc_p), "--out", str(tmp_path / "reb.json"),
    )
    assert p_reb.returncode == 1 and "rebase" in p_reb.stderr

    svc_pub = base64.b64encode(world["head_service_key"][1]).decode("ascii")
    assert _run_cli("verify-decomposition-head", "--mode", "signature", "--store-root", str(world["store_root"]), "--head-locator", str(head_loc_p), "--pubkey-raw-base64", svc_pub, "--out", str(world["store_root"] / "leak.json")).returncode == 1
    assert _run_cli("advance-d4-key-state", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]), "--pins", str(files["pins"]), "--adr", str(files["adr"]), "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--out", str(rt_dir / "leak.json")).returncode == 1

    stale_loc_p = _write_json(tmp_path / "stale_loc.json", dict(head_loc, content_digest="sha256:" + "0" * 64))
    assert _run_cli("verify-decomposition-head", "--mode", "chain", "--store-root", str(world["store_root"]), "--head-locator", str(head_loc_p), "--expected-active-head-locator", str(stale_loc_p), "--allow-synthetic-dispositions").returncode == 1


def test_cli_fail_closed_expired_epoch4_and_post_cas_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    repo, entries = _make_44_path_git_repo(tmp_path, monkeypatch)
    rt_dir = tmp_path / "runtime-state"
    assert _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--config", str(files["cfg"]), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
    ).returncode == 0
    inv44 = dec.resolve_inventory(scope.resolve_scope(repo))
    m44_p = _write_json(tmp_path / "m44_p.json", {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv44, "entries": entries})
    m44_u = tmp_path / "m44_u.json"
    _cli_json(capsys, ["build-decomposition-manifest-envelope", "--legacy-repo", str(repo), "--params", str(m44_p), "--generated-at", DEFAULT_ISSUED, "--signer-key-id", world["owner_key"][2], "--registry-locator", str(files["reg_loc"]), "--allow-synthetic-dispositions", "--out", str(m44_u)])
    _, m44_loc_p, _ = _sign_and_store_via_cli(tmp_path, tag="m44", schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=m44_u, store_root=world["store_root"], pub_b64=base64.b64encode(world["owner_key"][1]).decode("ascii"))
    h44_u = tmp_path / "h44_u.json"
    _cli_json(capsys, ["build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m44_loc_p), "--updated-at-utc", DEFAULT_ISSUED, "--update-kind", "genesis", "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--out", str(h44_u)])
    _, h44_loc_p, h44_loc = _sign_and_store_via_cli(tmp_path, tag="h44", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h44_u, store_root=world["store_root"], pub_b64=base64.b64encode(world["head_service_key"][1]).decode("ascii"))
    assert cli.main(["verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(world["store_root"]), "--head-locator", str(h44_loc_p), "--legacy-repo", str(repo), "--pins", str(files["pins"]), "--runtime-state-dir", str(rt_dir), "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]), "--clock-lower-utc", "2026-09-07T10:06:00Z", "--clock-upper-utc", "2026-09-07T10:06:00Z", "--advance-cas", "--allow-synthetic-dispositions"]) == 1

    w4 = build_ephemeral_b2_world(tmp_path / "ep4", head_service_in_registry=False, start_registry_epoch=4)
    _, h4_loc_p, _ = _seed_sample_head(tmp_path / "ep4_s", w4)
    assert _run_cli("verify-decomposition-head", "--mode", "chain", "--store-root", str(w4["store_root"]), "--head-locator", str(h4_loc_p), "--allow-synthetic-dispositions").returncode == 1

    from tools.governance import decomposition_b2_cli as b2_cli
    monkeypatch.setattr(b2_cli, "emit_b2_cli_json_result", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")))
    assert cli.main(["verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(world["store_root"]), "--head-locator", str(h44_loc_p), "--legacy-repo", str(repo), "--pins", str(files["pins"]), "--runtime-state-dir", str(rt_dir), "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--advance-cas", "--allow-synthetic-dispositions", "--out", str(tmp_path / "post_cas.json")]) == 1
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    assert rt.read_decomposition_head(world["pins"].decomposition_head_register) == (h44_loc, 1)


def test_cli_epoch4_d4_tip_and_clock_flag_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, entries = _make_44_path_git_repo(tmp_path, monkeypatch)
    w4 = build_ephemeral_b2_world(tmp_path / "ep4", head_service_in_registry=False, start_registry_epoch=4)
    f4 = _write_world_files(tmp_path / "ep4", w4)
    rt4_dir = tmp_path / "ep4_rt"
    assert _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt4_dir), "--store-root", str(w4["store_root"]),
        "--pins", str(f4["pins"]), "--config", str(f4["cfg"]), "--adr", str(f4["adr"]),
        "--checkpoint-locator", str(f4["ckpt_loc"]), "--head-locator", str(f4["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
    ).returncode == 0
    assert _run_cli(
        "advance-d4-key-state", "--runtime-state-dir", str(rt4_dir), "--store-root", str(w4["store_root"]),
        "--pins", str(f4["pins"]), "--adr", str(f4["adr"]),
        "--checkpoint-locator", str(f4["ckpt_loc"]), "--head-locator", str(f4["head_loc"]),
        "--clock-provider", "system-utc", "--clock-lower-utc", DEFAULT_NOW,
    ).returncode == 1
    src44 = scope.resolve_scope(repo)
    m4_u = build_decomposition_manifest_envelope(
        src44, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(src44), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=w4["owner_key"][2], registry_locator=w4["registry"][1], allow_synthetic_dispositions=True,
    )
    _, m4_loc = sign_and_put(w4["store"], m4_u, w4["profiles"][MANIFEST]["domain_prefix"], w4["owner_key"][0])
    h4_u = build_decomposition_head_envelope(
        w4["store"], active_manifest_locator=m4_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=w4["head_service_key"][2], registry_locator=w4["registry"][1],
    )
    _, h4_loc = sign_and_put(w4["store"], h4_u, DECOMPOSITION_HEAD_DOMAIN_PREFIX, w4["head_service_key"][0])
    h4_loc_p = _write_json(tmp_path / "ep4_h_loc.json", h4_loc)
    assert cli.main([
        "verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(w4["store_root"]), "--head-locator", str(h4_loc_p),
        "--legacy-repo", str(repo), "--pins", str(f4["pins"]), "--runtime-state-dir", str(rt4_dir), "--adr", str(f4["adr"]),
        "--inventory-locator", str(f4["inv_loc"]), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
        "--advance-cas", "--allow-synthetic-dispositions",
    ]) == 1
